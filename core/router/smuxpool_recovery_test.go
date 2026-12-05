package router

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

type blockingCloseConn struct {
	net.Conn
	closing chan struct{}
	release chan struct{}
}

func (c *blockingCloseConn) Close() error {
	close(c.closing)
	<-c.release
	return c.Conn.Close()
}

func TestPoolAddNotBlockedByStalledSessionClose(t *testing.T) {
	a, b := net.Pipe()
	transport := &blockingCloseConn{Conn: a, closing: make(chan struct{}), release: make(chan struct{})}
	defer b.Close()
	session, err := smux.Client(transport, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	p := NewPool(1)
	p.Add(session)
	removed := make(chan struct{})
	go func() { p.Remove(session); close(removed) }()
	select {
	case <-transport.closing:
	case <-time.After(time.Second):
		t.Fatal("session close did not start")
	}
	defer func() {
		close(transport.release)
		select {
		case <-removed:
		case <-time.After(time.Second):
			t.Error("session removal did not finish")
		}
	}()
	x, y := net.Pipe()
	replacement, err := smux.Client(x, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	defer y.Close()
	added := make(chan struct{})
	go func() { p.Add(replacement); close(added) }()
	select {
	case <-added:
	case <-time.After(time.Second):
		t.Fatal("pool add blocked behind session close")
	}
}

type signalWriteConn struct {
	net.Conn
	once    sync.Once
	writing chan struct{}
}

func (c *signalWriteConn) Write(b []byte) (int, error) {
	c.once.Do(func() { close(c.writing) })
	return c.Conn.Write(b)
}

// A transport that stops consuming frames must not prevent a replacement
// session from being added to the pool while OpenStream is blocked.
func TestPoolAddNotBlockedByStalledStreamOpen(t *testing.T) {
	a, b := net.Pipe()
	transport := &signalWriteConn{Conn: a, writing: make(chan struct{})}
	stalled, err := smux.Client(transport, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	defer b.Close()
	p := NewPool(1)
	p.Add(stalled)
	opened := make(chan struct{})
	go func() {
		if stream := p.OpenStream(context.Background()); stream != nil {
			stream.Close()
		}
		close(opened)
	}()
	// net.Pipe cannot write the smux SYN while the peer is not reading.
	select {
	case <-transport.writing:
	case <-time.After(time.Second):
		t.Fatal("stream open did not reach the stalled transport")
	}
	x, y := net.Pipe()
	replacement, err := smux.Client(x, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	defer y.Close()
	added := make(chan struct{})
	go func() { p.Add(replacement); close(added) }()
	select {
	case <-added:
	case <-time.After(time.Second):
		t.Fatal("pool add blocked behind stalled stream open")
	}
	_ = replacement.Close()
	_ = stalled.Close()
	select {
	case <-opened:
	case <-time.After(time.Second):
		t.Fatal("stalled stream open did not stop after session closed")
	}
}

// Exercise the request-while-dead trigger before adding a replacement session.
// A separate process watchdog should be used when running against older code:
// that implementation can spawn unbounded goroutines before a test timeout.
func TestPoolRecoversAfterRequestOnDeadSessions(t *testing.T) {
	for _, size := range []int{1, 2, 32} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			p := NewPool(size)
			for i := 0; i < size; i++ {
				a, b := net.Pipe()
				s, err := smux.Client(a, smux.DefaultConfig())
				if err != nil {
					t.Fatal(err)
				}
				_ = s.Close()
				_ = b.Close()
				p.Add(s)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			done := make(chan *smux.Stream, 1)
			go func() { done <- p.OpenStream(ctx) }()
			select {
			case s := <-done:
				if s != nil {
					_ = s.Close()
					t.Fatal("dead pool unexpectedly opened a stream")
				}
			case <-time.After(time.Second):
				t.Fatal("request on dead pool did not return")
			}
			a, b := net.Pipe()
			client, err := smux.Client(a, smux.DefaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			server, err := smux.Server(b, smux.DefaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			defer server.Close()
			added := make(chan struct{})
			go func() { p.Add(client); close(added) }()
			select {
			case <-added:
			case <-time.After(time.Second):
				t.Fatal("replacement session could not be added")
			}
			go func() { done <- p.OpenStream(context.Background()) }()
			var stream *smux.Stream
			select {
			case stream = <-done:
				if stream == nil {
					t.Fatal("replacement session was not usable")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("opening replacement session blocked")
			}
			defer stream.Close()
			accepted := make(chan *smux.Stream, 1)
			go func() { s, _ := server.AcceptStream(); accepted <- s }()
			var peer *smux.Stream
			select {
			case peer = <-accepted:
				if peer == nil {
					t.Fatal("peer did not accept replacement stream")
				}
			case <-time.After(time.Second):
				t.Fatal("peer accept blocked")
			}
			defer peer.Close()
			if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			go stream.Write([]byte("recovered"))
			data := make([]byte, len("recovered"))
			if _, err := io.ReadFull(peer, data); err != nil || string(data) != "recovered" {
				t.Fatalf("replacement stream payload = %q, err=%v", data, err)
			}
		})
	}
}
