package proto

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// qaWebSocketPair exercises WsConn against a real WebSocket peer over loopback.
// The handler stays alive until cleanup so the HTTP server owns the connection.
func qaWebSocketPair(t *testing.T) (*WsConn, *websocket.Conn) {
	t.Helper()
	accepted := make(chan *websocket.Conn, 1)
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		accepted <- c
		<-done
		_ = c.Close()
	}))
	peer, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		close(done)
		server.Close()
		t.Fatalf("dial websocket: %v", err)
	}
	var raw *websocket.Conn
	select {
	case raw = <-accepted:
	case <-time.After(3 * time.Second):
		_ = peer.Close()
		close(done)
		server.Close()
		t.Fatal("server did not accept websocket")
	}
	conn := &WsConn{conn: raw}
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		_ = peer.Close()
		close(done)
		server.Close()
	})
	return conn, peer
}

func TestQATransportWebSocketReadAcrossMessages(t *testing.T) {
	conn, peer := qaWebSocketPair(t)
	for _, frame := range []struct {
		kind int
		body string
	}{
		{websocket.BinaryMessage, "abc"},
		{websocket.BinaryMessage, ""},
		{websocket.TextMessage, "DEFG"},
		{websocket.BinaryMessage, "hijkl"},
	} {
		if err := peer.WriteMessage(frame.kind, []byte(frame.body)); err != nil {
			t.Fatal(err)
		}
	}
	// Reads smaller than messages must retain the remainder, and empty frames
	// must not appear as EOF between nonempty messages.
	got := make([]byte, len("abcDEFGhijkl"))
	for offset := 0; offset < len(got); {
		end := min(offset+2, len(got))
		n, err := conn.Read(got[offset:end])
		if err != nil {
			t.Fatalf("read at offset %d: %v", offset, err)
		}
		if n == 0 {
			t.Fatalf("read made no progress at offset %d", offset)
		}
		offset += n
	}
	if string(got) != "abcDEFGhijkl" {
		t.Fatalf("stream = %q", got)
	}
}

func TestQATransportWebSocketWriteBinaryFrames(t *testing.T) {
	conn, peer := qaWebSocketPair(t)
	for _, body := range [][]byte{[]byte("hello"), {}, bytes.Repeat([]byte{0, 0xff, 1, 2}, 16384)} {
		n, err := conn.Write(body)
		if err != nil || n != len(body) {
			t.Fatalf("Write(%d bytes) = %d, %v", len(body), n, err)
		}
		kind, got, err := peer.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		if kind != websocket.BinaryMessage || !bytes.Equal(got, body) {
			t.Fatalf("frame type = %d, body length = %d; want binary length %d", kind, len(got), len(body))
		}
	}
}

func TestQATransportWebSocketLargeFramePartialReads(t *testing.T) {
	conn, peer := qaWebSocketPair(t)
	payload := bytes.Repeat([]byte("0123456789abcdef"), 8192)
	writeErr := make(chan error, 1)
	go func() { writeErr <- peer.WriteMessage(websocket.BinaryMessage, payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("large frame content changed")
	}
}

func TestQATransportWebSocketAddressesAndDeadlines(t *testing.T) {
	conn, peer := qaWebSocketPair(t)
	if conn.LocalAddr().String() != peer.RemoteAddr().String() || conn.RemoteAddr().String() != peer.LocalAddr().String() {
		t.Fatalf("address mismatch: local=%v remote=%v peer local=%v peer remote=%v", conn.LocalAddr(), conn.RemoteAddr(), peer.LocalAddr(), peer.RemoteAddr())
	}
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, err := conn.Read(make([]byte, 1))
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("idle read error = %v, want timeout", err)
	}
}

func TestQATransportWebSocketCloseUnblocksPeer(t *testing.T) {
	conn, peer := qaWebSocketPair(t)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := peer.ReadMessage(); err == nil {
		t.Fatal("peer read succeeded after transport closed")
	}
}

type qaTransportHandler func(net.Conn)

func (h qaTransportHandler) Handle(c net.Conn) { h(c) }

func TestQATransportWebSocketDialerPathAndDuplex(t *testing.T) {
	const path = "/tunnel/test"
	requestPath := make(chan string, 1)
	serverErr := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath <- r.URL.Path
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			serverErr <- err
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		kind, message, err := c.ReadMessage()
		if err == nil && (kind != websocket.BinaryMessage || string(message) != "request") {
			err = errors.New("unexpected request frame")
		}
		if err == nil {
			err = c.WriteMessage(websocket.BinaryMessage, []byte("response"))
		}
		serverErr <- err
	}))
	defer server.Close()
	result := make(chan error, 1)
	go func() {
		Ws{Addr: strings.TrimPrefix(server.URL, "http://"), Path: path}.StartDialer(qaTransportHandler(func(c net.Conn) {
			defer c.Close()
			if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				result <- err
				return
			}
			if _, err := c.Write([]byte("request")); err != nil {
				result <- err
				return
			}
			got := make([]byte, len("response"))
			_, err := io.ReadFull(c, got)
			if err == nil && string(got) != "response" {
				err = errors.New("unexpected response")
			}
			result <- err
		}))
	}()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("dialer handler did not complete")
	}
	if got := <-requestPath; got != path {
		t.Fatalf("path = %q, want %q", got, path)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestQATransportWebSocketDialerRejectsNonUpgrade(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no upgrade", http.StatusForbidden)
	}))
	defer server.Close()
	called := false
	Ws{Addr: strings.TrimPrefix(server.URL, "http://"), Path: "/"}.StartDialer(qaTransportHandler(func(c net.Conn) {
		called = true
		_ = c.Close()
	}))
	if called {
		t.Fatal("handler called after failed handshake")
	}
}

func TestQATransportTCPDialerDuplexAndFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	serverErr := make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		request := make([]byte, 4)
		_, err = io.ReadFull(c, request)
		if err == nil && string(request) != "ping" {
			err = errors.New("unexpected TCP request")
		}
		if err == nil {
			_, err = c.Write([]byte("pong"))
		}
		serverErr <- err
	}()
	called := false
	Tcp{Addr: addr}.StartDialer(qaTransportHandler(func(c net.Conn) {
		called = true
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Error(err)
			return
		}
		response := make([]byte, 4)
		if _, err := io.ReadFull(c, response); err != nil {
			t.Error(err)
			return
		}
		if string(response) != "pong" {
			t.Errorf("response = %q", response)
		}
	}))
	if !called {
		t.Error("handler was not called")
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	_ = listener.Close()
	called = false
	Tcp{Addr: addr}.StartDialer(qaTransportHandler(func(c net.Conn) { called = true; _ = c.Close() }))
	if called {
		t.Fatal("handler called after failed TCP dial")
	}
}
