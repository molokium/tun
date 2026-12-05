package router

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

type qaRouterAddr string

func (a qaRouterAddr) Network() string { return "tcp" }
func (a qaRouterAddr) String() string  { return string(a) }

type qaRouterConn struct {
	reader  *bytes.Reader
	remote  net.Addr
	maxRead int
}

func (c *qaRouterConn) Read(p []byte) (int, error) {
	if c.maxRead > 0 && len(p) > c.maxRead {
		p = p[:c.maxRead]
	}
	return c.reader.Read(p)
}
func (c *qaRouterConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *qaRouterConn) Close() error                     { return nil }
func (c *qaRouterConn) LocalAddr() net.Addr              { return qaRouterAddr("127.0.0.1:99") }
func (c *qaRouterConn) RemoteAddr() net.Addr             { return c.remote }
func (c *qaRouterConn) SetDeadline(time.Time) error      { return nil }
func (c *qaRouterConn) SetReadDeadline(time.Time) error  { return nil }
func (c *qaRouterConn) SetWriteDeadline(time.Time) error { return nil }

func TestQARouterAddressFilter(t *testing.T) {
	filter := FilterAddr{AddrMap: map[string]string{"127.0.0.1": "loopback", "::1": "ipv6"}, DefaultRouter: "other"}
	for _, tc := range []struct {
		name, remote, want string
		ipv6               bool
	}{
		{"ipv4 matched", "127.0.0.1:1234", "loopback", false},
		{"ipv4 default", "192.0.2.1:1234", "other", false},
		{"ipv6 matched", "[::1]:1234", "ipv6", true},
		{"ipv6 default", "[2001:db8::1]:1234", "other", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.ipv6 && os.Getenv("TUN_QA_IPV6") != "1" {
				t.Skip("IPv6 is outside the release scope; set TUN_QA_IPV6=1 to run")
			}
			c := &qaRouterConn{reader: bytes.NewReader(nil), remote: qaRouterAddr(tc.remote)}
			got, next := filter.GetRouter(c)
			if got != tc.want || next != c {
				t.Fatalf("got tag %q, want %q", got, tc.want)
			}
		})
	}
}

func TestQARouterHostFilterPreservesBytes(t *testing.T) {
	input := []byte("GET / HTTP/1.1\r\nHost: service.test\r\nX-Test: value\r\n\r\nbody")
	c := &qaRouterConn{reader: bytes.NewReader(input), remote: qaRouterAddr("127.0.0.1:1234")}
	filter := FilterHostHeader{HostHeaderMap: map[string]string{"service.test": "route"}, DefaultRouter: "fallback"}
	tag, wrapped := filter.GetRouter(c)
	if tag != "route" {
		t.Fatalf("tag %q", tag)
	}
	got, err := io.ReadAll(wrapped)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("replay=%q err=%v", got, err)
	}
}

func TestQARouterHostFilterHandlesFragmentation(t *testing.T) {
	if os.Getenv("TUN_QA_SECONDARY") != "1" {
		t.Skip("secondary test; set TUN_QA_SECONDARY=1 to run")
	}
	input := []byte("GET / HTTP/1.1\r\nHost: service.test\r\n\r\n")
	c := &qaRouterConn{reader: bytes.NewReader(input), remote: qaRouterAddr("127.0.0.1:1234"), maxRead: 10}
	filter := FilterHostHeader{HostHeaderMap: map[string]string{"service.test": "route"}, DefaultRouter: "fallback"}
	tag, wrapped := filter.GetRouter(c)
	got, err := io.ReadAll(wrapped)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("replay=%q err=%v", got, err)
	}
	if tag != "route" {
		t.Fatalf("fragmented HTTP header routed to %q; want route", tag)
	}
}

func TestQARouterRoundRobinAcrossBackends(t *testing.T) {
	if os.Getenv("TUN_QA_SECONDARY") != "1" {
		t.Skip("secondary test; set TUN_QA_SECONDARY=1 to run")
	}
	var listeners []net.Listener
	var wg sync.WaitGroup
	for _, label := range []string{"A", "B"} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, ln)
		wg.Add(1)
		go func(ln net.Listener, label string) {
			defer wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte(label))
				_ = c.Close()
			}
		}(ln, label)
	}
	defer func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
		wg.Wait()
	}()
	r := RForwarderTcp{BackAddrs: []string{listeners[0].Addr().String(), listeners[1].Addr().String()}}
	var got strings.Builder
	for i := 0; i < 4; i++ {
		client, server := net.Pipe()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		done := make(chan struct{})
		go func() { r.Route(server); close(done) }()
		b := make([]byte, 1)
		_, err := io.ReadFull(client, b)
		_ = client.Close()
		if err != nil {
			t.Fatal(err)
		}
		got.Write(b)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("router did not stop")
		}
	}
	if got.String() != "ABAB" {
		t.Fatalf("round robin returned %q; want ABAB", got.String())
	}
}

func TestQARouterDeadPoolHelper(t *testing.T) {
	if os.Getenv("TUN_QA_DEAD_POOL") != "1" {
		return
	}
	a, b := net.Pipe()
	session, err := smux.Client(a, smux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	_ = session.Close()
	_ = b.Close()
	p := NewPool(0)
	p.Add(session)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if stream := p.OpenStream(ctx); stream != nil {
		_ = stream.Close()
		t.Fatal("opened a closed session")
	}
}

func TestQARouterDeadPoolDoesNotHang(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestQARouterDeadPoolHelper$")
	cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0", "TUN_QA_DEAD_POOL=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal("OpenStream blocked on closed session past context deadline")
	}
	if err != nil {
		t.Fatal(fmt.Sprintf("closed pool helper: %v: %s", err, output))
	}
}
