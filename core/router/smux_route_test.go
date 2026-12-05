package router

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtaci/smux"
)

// If the ingress closes before sending data, the stream already opened for it
// must be closed as well; otherwise the backend connection is left orphaned.
func TestSmuxRouteClosesStreamWhenIngressEndsBeforeData(t *testing.T) {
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
	pool := NewPool(1)
	pool.Add(client)
	route := &SmuxS2C{SmuxPool: pool, RetryOnWrite: 1}
	ingress, app := net.Pipe()
	done := make(chan struct{})
	go func() { route.Route(ingress); close(done) }()
	if err := server.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	stream, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = app.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("route did not stop after ingress closed")
	}
	if err := stream.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = stream.Read(make([]byte, 1))
	if err != io.EOF {
		t.Fatalf("backend stream remained open; read error = %v, want EOF", err)
	}
}
