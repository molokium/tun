package utils

import (
	"errors"
	"net"
	"testing"
	"time"
)

// A wrapper must not claim to half-close a transport that cannot do so;
// otherwise the reverse copier can wait forever for an EOF never sent.
func TestWrapperConnReportsUnsupportedCloseWrite(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	wrapped := WrapperConn{Conn: a, Reader: a}
	if err := wrapped.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CloseWrite = %v; want unsupported", err)
	}
}

type gatedCloseConn struct {
	net.Conn
	started chan struct{}
	release chan struct{}
}

func (c *gatedCloseConn) Close() error {
	close(c.started)
	<-c.release
	return c.Conn.Close()
}

type notifyCloseConn struct {
	net.Conn
	started chan struct{}
}

func (c *notifyCloseConn) Close() error {
	close(c.started)
	return c.Conn.Close()
}

func TestCopyAttemptsBothClosesIfOneBlocks(t *testing.T) {
	a, aPeer := net.Pipe()
	b, bPeer := net.Pipe()
	defer aPeer.Close()
	defer bPeer.Close()
	first := &gatedCloseConn{Conn: a, started: make(chan struct{}), release: make(chan struct{})}
	second := &notifyCloseConn{Conn: b, started: make(chan struct{})}
	done := make(chan struct{})
	go func() { Copy(first, second); close(done) }()
	defer func() {
		close(first.release)
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("copy did not finish after releasing close")
		}
	}()
	_ = aPeer.Close()
	select {
	case <-first.started:
	case <-time.After(time.Second):
		t.Fatal("first close did not start")
	}
	select {
	case <-second.started:
	case <-time.After(time.Second):
		t.Fatal("second close was blocked by the first")
	}
}

type failWriteConn struct{ net.Conn }

func (c failWriteConn) Write([]byte) (int, error) { return 0, errors.New("test write failure") }

func TestCopyClosesBothOnWriteFailure(t *testing.T) {
	left, leftPeer := net.Pipe()
	right, rightPeer := net.Pipe()
	defer leftPeer.Close()
	defer rightPeer.Close()
	done := make(chan struct{})
	go func() { Copy(failWriteConn{left}, right); close(done) }()
	written := make(chan struct{})
	go func() { _, _ = rightPeer.Write([]byte("trigger")); close(written) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("copy did not stop after write failure")
	}
	select {
	case <-written:
	case <-time.After(time.Second):
		t.Fatal("source write remained blocked")
	}
}

func TestCopyClosesWrappedUnsupportedTransportAfterEOF(t *testing.T) {
	left, leftPeer := net.Pipe()
	right, rightPeer := net.Pipe()
	defer leftPeer.Close()
	defer rightPeer.Close()
	done := make(chan struct{})
	go func() { Copy(WrapperConn{Conn: left, Reader: left}, right); close(done) }()
	_ = rightPeer.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("copy did not stop after wrapped unsupported CloseWrite")
	}
}

// For transports with no half-close API, retain bounded full-close fallback.
func TestCopyClosesUnsupportedTransportsAfterEOF(t *testing.T) {
	left, leftPeer := net.Pipe()
	right, rightPeer := net.Pipe()
	defer leftPeer.Close()
	defer rightPeer.Close()
	done := make(chan struct{})
	go func() { Copy(left, right); close(done) }()
	_ = leftPeer.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("copy did not stop after EOF on non-half-close transport")
	}
}
