package router

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

// A reader may return bytes and EOF together. This adapter does so once while
// leaving writes available to carry the backend's response to the requester.
type dataAndEOFConn struct {
	net.Conn
	data []byte
}

func (c *dataAndEOFConn) Read(p []byte) (int, error) {
	n := copy(p, c.data)
	c.data = c.data[n:]
	if len(c.data) == 0 {
		return n, io.EOF
	}
	return n, nil
}
func (c *dataAndEOFConn) CloseWrite() error { return nil }

func TestSmuxInitialReadWithDataAndEOFPreservesResponse(t *testing.T) {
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
	p := NewPool(1)
	p.Add(client)
	route := &SmuxS2C{SmuxPool: p, RetryOnWrite: 1}
	ingress, app := net.Pipe()
	defer app.Close()
	_ = app.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	go func() { route.Route(&dataAndEOFConn{Conn: ingress, data: []byte("request")}); close(done) }()
	if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	stream, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	result := make(chan error, 1)
	go func() {
		data, err := io.ReadAll(stream)
		if err != nil {
			result <- err
			return
		}
		if string(data) != "request" {
			result <- io.ErrUnexpectedEOF
			return
		}
		if _, err = stream.Write([]byte("response")); err != nil {
			result <- err
			return
		}
		result <- stream.CloseWrite()
	}()
	buf := make([]byte, len("response"))
	if _, err := io.ReadFull(app, buf); err != nil || string(buf) != "response" {
		t.Fatalf("response = %q, err=%v", buf, err)
	}
	if err := <-result; err != nil {
		t.Fatalf("backend: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("route did not stop after both directions ended")
	}
}
