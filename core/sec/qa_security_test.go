package sec

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// qaSecurityPKI creates a fresh root and distinct server certificates on disk;
// no external service, system trust store, or long-lived private key is used.
type qaSecurityPKI struct {
	root *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
	dir  string
}

func qaNewSecurityPKI(t *testing.T) *qaSecurityPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "QA root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &qaSecurityPKI{root: root, key: key, pool: pool, dir: t.TempDir()}
}

func (p *qaSecurityPKI) server(t *testing.T, name string, serial int64, expired bool, dns ...string) TlsServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	before, after := now.Add(-time.Hour), now.Add(time.Hour)
	if expired {
		before, after = now.Add(-2*time.Hour), now.Add(-time.Hour)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: dns, NotBefore: before, NotAfter: after, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.root, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(p.dir, name+".crt")
	keyPath := filepath.Join(p.dir, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return BuildTlsServer(keyPath, certPath)
}

type qaSecurityResult struct{ err error }

// qaSecurityExchange runs both actual wrappers over a local, deadline-bounded
// full-duplex connection and verifies the stream after the handshake.
func qaSecurityExchange(t *testing.T, server Sec, client TlsClient, wantOK bool, wantCert string, fragmented bool) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientRaw, err := net.DialTimeout("tcp", listener.Addr().String(), 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	serverRaw, err := listener.Accept()
	if err != nil {
		clientRaw.Close()
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	_ = clientRaw.SetDeadline(deadline)
	_ = serverRaw.SetDeadline(deadline)
	defer clientRaw.Close()
	defer serverRaw.Close()
	result := make(chan qaSecurityResult, 1)
	payload := []byte("authenticated application data\x00\xff")
	go func() {
		c := server.WrapConn(serverRaw)
		tlsConn, ok := c.(*tls.Conn)
		if !ok {
			result <- qaSecurityResult{fmt.Errorf("server returned %T, not TLS", c)}
			return
		}
		if err := tlsConn.Handshake(); err != nil {
			result <- qaSecurityResult{err}
			return
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(c, got); err != nil {
			result <- qaSecurityResult{err}
			return
		}
		if !bytes.Equal(got, payload) {
			result <- qaSecurityResult{fmt.Errorf("server plaintext = %x", got)}
			return
		}
		_, err := c.Write(got)
		result <- qaSecurityResult{err}
	}()
	var wire net.Conn = clientRaw
	if fragmented {
		wire = qaFragmentedSecurityConn{Conn: clientRaw}
	}
	conn := client.WrapConn(wire).(*tls.Conn)
	err = conn.Handshake()
	if !wantOK {
		if err == nil {
			t.Error("TLS handshake unexpectedly succeeded")
		} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			t.Errorf("handshake timed out rather than rejecting the peer: %v", err)
		} else if client.Config.ServerName != "" && !client.Config.InsecureSkipVerify {
			var verifyErr *tls.CertificateVerificationError
			if !errors.As(err, &verifyErr) {
				t.Errorf("expected certificate verification failure, got %T: %v", err, err)
			}
		}
		_ = clientRaw.Close()
		select {
		case <-result:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop after rejected handshake")
		}
		return
	}
	if err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		t.Errorf("peer supplied no certificate; want %q", wantCert)
	} else if gotCert := state.PeerCertificates[0].Subject.CommonName; gotCert != wantCert {
		t.Errorf("peer certificate = %q; want %q", gotCert, wantCert)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("TLS write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("TLS read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("client plaintext = %x, want %x", got, payload)
	}
	select {
	case r := <-result:
		if r.err != nil {
			t.Errorf("server exchange: %v", r.err)
		}
	case <-time.After(5 * time.Second):
		t.Error("server exchange timed out")
	}
}

// Fragment the ClientHello into tiny writes to exercise stream rather than
// packet-based parsing in the SNI peeker.
type qaFragmentedSecurityConn struct{ net.Conn }

func (c qaFragmentedSecurityConn) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n := min(7, len(b))
		written, err := c.Conn.Write(b[:n])
		total += written
		b = b[written:]
		if err != nil {
			return total, err
		}
		if written == 0 {
			return total, io.ErrNoProgress
		}
	}
	return total, nil
}

func TestQASecurityTLSVerification(t *testing.T) {
	p := qaNewSecurityPKI(t)
	valid := p.server(t, "valid", 2, false, "service.test")
	expired := p.server(t, "expired", 3, true, "service.test")
	for _, tc := range []struct {
		name                     string
		server                   TlsServer
		hostname                 string
		trust, insecure, success bool
	}{
		{"trusted matching certificate", valid, "service.test", true, false, true},
		{"untrusted certificate", valid, "service.test", false, false, false},
		{"hostname mismatch", valid, "other.test", true, false, false},
		{"expired certificate", expired, "service.test", true, false, false},
		{"explicit insecure permits untrusted and wrong hostname", valid, "other.test", false, true, true},
		{"no verification name", valid, "", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := BuildTlsClient(tc.insecure, tc.hostname)
			if tc.trust {
				client.Config.RootCAs = p.pool
			} else {
				client.Config.RootCAs = x509.NewCertPool()
			}
			qaSecurityExchange(t, tc.server, client, tc.success, "valid", false)
		})
	}
}

func TestQASecuritySNIMultiplex(t *testing.T) {
	p := qaNewSecurityPKI(t)
	a := p.server(t, "route-a", 2, false, "a.test")
	b := p.server(t, "route-b", 3, false, "b.test")
	fallback := p.server(t, "fallback", 4, false, "unknown.test", "a.test")
	mux := &MultiplexServer{SniMap: map[string]Sec{"a.test": a, "b.test": b}, Default: fallback}
	for _, tc := range []struct {
		name, sni, cert      string
		insecure, fragmented bool
	}{
		{"first route", "a.test", "route-a", false, false},
		{"second route", "b.test", "route-b", false, false},
		{"unknown route uses default", "unknown.test", "fallback", false, false},
		{"missing SNI uses default", "", "fallback", true, false},
		{"fragmented ClientHello", "a.test", "route-a", false, true},
		{"case-sensitive route uses default", "A.TEST", "fallback", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := BuildTlsClient(tc.insecure, tc.sni)
			client.Config.RootCAs = p.pool
			qaSecurityExchange(t, mux, client, true, tc.cert, tc.fragmented)
		})
	}
}

func TestQASecurityMultiplexFallbackReplaysInput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input []byte
	}{
		{"plaintext", []byte("GET / HTTP/1.1\r\nHost: local\r\n\r\n")},
		{"invalid TLS record", []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0xff, 0x00, 0x00, 0x00}},
		{"truncated TLS header", []byte{0x16, 0x03, 0x03}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			_ = client.SetDeadline(time.Now().Add(4 * time.Second))
			_ = server.SetDeadline(time.Now().Add(4 * time.Second))
			defer client.Close()
			defer server.Close()
			result := make(chan error, 1)
			go func() {
				mux := &MultiplexServer{Default: None{}, SniMap: map[string]Sec{}}
				wrapped := mux.WrapConn(server)
				got := make([]byte, len(tc.input))
				_, err := io.ReadFull(wrapped, got)
				if err == nil && !bytes.Equal(got, tc.input) {
					err = fmt.Errorf("replayed %x, want %x", got, tc.input)
				}
				result <- err
			}()
			if _, err := client.Write(tc.input); err != nil {
				t.Fatal(err)
			}
			// Closing the write side makes an incomplete header terminate rather
			// than waiting forever; net.Pipe has no half-close.
			if strings.HasPrefix(tc.name, "truncated") {
				_ = client.Close()
			}
			select {
			case err := <-result:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("fallback stalled")
			}
		})
	}
}
