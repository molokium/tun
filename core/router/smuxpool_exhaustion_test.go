package router

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/xtaci/smux"
)

// The pinned smux version has no public way to simulate ID exhaustion. Only
// test-owned sessions are changed, before any concurrent OpenStream call.
func exhaustTestSession(t *testing.T, s *smux.Session) {
	t.Helper()
	field := reflect.ValueOf(s).Elem().FieldByName("nextStreamID")
	if !field.IsValid() || field.Kind() != reflect.Uint32 || !field.CanAddr() {
		t.Fatal("pinned smux nextStreamID field changed; update exhaustion fixture")
	}
	*(*uint32)(unsafe.Pointer(field.UnsafeAddr())) = ^uint32(0)
}

func testExhaustionPool(t *testing.T, expected int, exhausted []bool) (*Pool, []*smux.Session) {
	t.Helper()
	p := NewPool(0)
	// Decoding into the pool keeps the test red against the original code,
	// where the proposed field does not exist and is ignored by encoding/json.
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"ResetOnExhaustionPoolSize":%d}`, expected)), p); err != nil {
		t.Fatal(err)
	}
	var sessions []*smux.Session
	for _, exhausted := range exhausted {
		a, b := net.Pipe()
		transport := &poolTransport{Conn: a}
		client, err := smux.Client(transport, smux.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		server, err := smux.Server(b, smux.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		if exhausted {
			exhaustTestSession(t, client)
		}
		p.addTracked(client, transport)
		sessions = append(sessions, client)
	}
	return p, sessions
}

func TestExhaustedPoolResetsOnlyAtConfiguredSize(t *testing.T) {
	for _, tc := range []struct {
		name      string
		expected  int
		exhausted []bool
		wantReset bool
	}{
		{"disabled", 0, []bool{true}, false},
		{"incomplete", 2, []bool{true}, false},
		{"too_many", 1, []bool{true, true}, false},
		{"one", 1, []bool{true}, true},
		{"two", 2, []bool{true, true}, true},
		{"thirty_two", 32, make([]bool, 32), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "thirty_two" {
				for i := range tc.exhausted {
					tc.exhausted[i] = true
				}
			}
			pool, sessions := testExhaustionPool(t, tc.expected, tc.exhausted)
			if s := pool.OpenStream(context.Background()); s != nil {
				_ = s.Close()
				t.Fatal("exhausted sessions opened a stream")
			}
			for i, session := range sessions {
				if session.IsClosed() != tc.wantReset {
					t.Errorf("session %d closed=%v, want %v", i, session.IsClosed(), tc.wantReset)
				}
			}
		})
	}
}

func TestConcurrentExhaustionRequestsResetOnlyExistingPool(t *testing.T) {
	exhausted := make([]bool, 32)
	for i := range exhausted {
		exhausted[i] = true
	}
	pool, sessions := testExhaustionPool(t, 32, exhausted)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if stream := pool.OpenStream(context.Background()); stream != nil {
				_ = stream.Close()
				t.Error("exhausted pool opened a stream")
			}
		}()
	}
	wg.Wait()
	pool.mu.Lock()
	remaining, reset := len(pool.SmuxSession), !pool.lastExhaustionReset.IsZero()
	pool.mu.Unlock()
	if remaining != 0 || !reset {
		t.Fatalf("remaining=%d reset=%v, expected empty reset pool", remaining, reset)
	}
	for i, session := range sessions {
		if !session.IsClosed() {
			t.Errorf("session %d was not closed", i)
		}
	}
}

func TestExhaustionResetHasCooldown(t *testing.T) {
	pool, first := testExhaustionPool(t, 1, []bool{true})
	pool.OpenStream(context.Background())
	if !first[0].IsClosed() {
		t.Fatal("first exhaustion did not reset")
	}
	other, second := testExhaustionPool(t, 0, []bool{true})
	pool.addTracked(second[0], other.transports[second[0]])
	pool.OpenStream(context.Background())
	if second[0].IsClosed() {
		t.Fatal("second reset was not rate-limited")
	}
	pool.mu.Lock()
	pool.lastExhaustionReset = time.Now().Add(-exhaustionResetCooldown - time.Second)
	pool.mu.Unlock()
	pool.OpenStream(context.Background())
	if !second[0].IsClosed() {
		t.Fatal("exhausted pool was not reset after cooldown elapsed")
	}
}

func TestExhaustedPoolDoesNotResetWhenAnotherSessionWorks(t *testing.T) {
	pool, sessions := testExhaustionPool(t, 2, []bool{true, false})
	stream := pool.OpenStream(context.Background())
	if stream == nil {
		t.Fatal("healthy session did not open a stream")
	}
	_ = stream.Close()
	for i, s := range sessions {
		if s.IsClosed() {
			t.Errorf("session %d was reset with a healthy peer present", i)
		}
	}
}

func TestExhaustedTransportDisconnectDoesNotTriggerReset(t *testing.T) {
	a, b := net.Pipe()
	transport := &poolTransport{Conn: a}
	client, err := smux.Client(transport, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	server, err := smux.Server(b, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer server.Close()
	exhaustTestSession(t, client)
	pool := NewPool(0)
	if err := json.Unmarshal([]byte(`{"ResetOnExhaustionPoolSize":1}`), pool); err != nil {
		t.Fatal(err)
	}
	pool.addTracked(client, transport)
	_ = server.Close()
	// Wait until the actual smux receive goroutine observes the transport error.
	deadline := time.Now().Add(time.Second)
	for !transport.failed.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !transport.failed.Load() {
		t.Fatal("smux did not observe the peer disconnect")
	}
	pool.OpenStream(context.Background())
	pool.mu.Lock()
	remaining, reset := len(pool.SmuxSession), !pool.lastExhaustionReset.IsZero()
	pool.mu.Unlock()
	if reset {
		t.Fatal("reset triggered on an exhausted but disconnected transport")
	}
	if remaining != 0 {
		t.Fatal("disconnected exhausted session was not evicted")
	}
}

func TestResetVetoedIfAnotherSessionFailsDuringScan(t *testing.T) {
	pool, sessions := testExhaustionPool(t, 1, []bool{false, true})
	_ = sessions[0].Close()
	if stream := pool.OpenStream(context.Background()); stream != nil {
		_ = stream.Close()
		t.Fatal("dead or exhausted session opened a stream")
	}
	if sessions[1].IsClosed() {
		t.Fatal("reset triggered after another session failed during the same scan")
	}
}

func TestExhaustedPoolDoesNotResetWhenAnotherSessionIsDead(t *testing.T) {
	pool, sessions := testExhaustionPool(t, 2, []bool{true, false})
	_ = sessions[1].Close()
	if stream := pool.OpenStream(context.Background()); stream != nil {
		_ = stream.Close()
		t.Fatal("dead or exhausted session opened a stream")
	}
	if sessions[0].IsClosed() {
		t.Fatal("exhausted session reset although another session was dead, not exhausted")
	}
}

func TestExhaustionResetDoesNotCloseNewSessionAddedDuringClose(t *testing.T) {
	a, b := net.Pipe()
	transport := &blockingCloseConn{Conn: a, closing: make(chan struct{}), release: make(chan struct{})}
	tracked := &poolTransport{Conn: transport}
	defer b.Close()
	old, err := smux.Client(tracked, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	exhaustTestSession(t, old)
	pool := NewPool(0)
	if err := json.Unmarshal([]byte(`{"ResetOnExhaustionPoolSize":1}`), pool); err != nil {
		t.Fatal(err)
	}
	pool.addTracked(old, tracked)
	done := make(chan struct{})
	go func() { pool.OpenStream(context.Background()); close(done) }()
	select {
	case <-transport.closing:
	case <-time.After(time.Second):
		t.Fatal("reset did not begin closing old session")
	}
	defer func() {
		close(transport.release)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("reset did not finish")
		}
	}()
	x, y := net.Pipe()
	fresh, err := smux.Client(x, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	peer, err := smux.Server(y, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	defer peer.Close()
	pool.Add(fresh)
	stream := pool.OpenStream(context.Background())
	if stream == nil {
		t.Fatal("new session could not open stream during old session close")
	}
	_ = stream.Close()
	if fresh.IsClosed() {
		t.Fatal("reset closed the newly added session")
	}
}

func TestResetDisconnectsExistingStreams(t *testing.T) {
	a, b := net.Pipe()
	transport := &poolTransport{Conn: a}
	client, err := smux.Client(transport, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	server, err := smux.Server(b, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer server.Close()
	active, err := client.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	peer, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	exhaustTestSession(t, client)
	pool := NewPool(0)
	if err := json.Unmarshal([]byte(`{"ResetOnExhaustionPoolSize":1}`), pool); err != nil {
		t.Fatal(err)
	}
	pool.addTracked(client, transport)
	if stream := pool.OpenStream(context.Background()); stream != nil {
		stream.Close()
		t.Fatal("exhausted pool opened a stream")
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("existing stream was not disconnected by reset")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("existing stream was not disconnected before deadline")
	}
}
