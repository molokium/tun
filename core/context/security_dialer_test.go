package context

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"tun/core"
)

// A dialer with an unsupported mode must stop before making any outbound
// connection. The valid TLS control proves that the listener can detect a dial.
func TestSecurityDialerRejectsUnknownModeBeforeConnecting(t *testing.T) {
	for _, tc := range []struct {
		name, mode, diagnostic string
		wantDial, wrongField   bool
	}{
		{"valid TLS client control", "tls-client", "", true, false},
		{"misspelled TLS client", "tls-clinet", "tls-clinet", false, false},
		{"misspelled handler security field", "tls-client", "secc", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			conf := core.Conf{
				RouterMap: map[string]core.RouterConf{"xray": {Mode: "fwtcp", BackAddr: "127.0.0.1:1"}},
				HandlerMap: map[string]core.HandlerConf{"dialerHandler": {
					Mode: "dialersmux", SecObj: core.SecConf{SecMode: tc.mode, ServerName: "bruh.com"},
					RouterList: []string{"xray"},
				}},
				Dialers: []core.DialerConf{{Addr: ln.Addr().String(), NetworkType: "fssh",
					FsshVersion: "SSH-2.0-OpenSSH_5.8\r\n", HandlerTag: "dialerHandler", DialSize: 32}},
			}
			encoded, err := json.Marshal(conf)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wrongField {
				// Misspelling the entire security object previously caused the
				// handler's absent security config to default to plaintext.
				encoded = bytes.Replace(encoded, []byte(`"sec":`), []byte(`"secc":`), 1)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestQAConfigSubprocess$")
			cmd.Env = append(os.Environ(), "TUN_QA_CONFIG_ACTION=build", "TUN_QA_CONFIG_JSON="+string(encoded), "GORACE=atexit_sleep_ms=0")
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			finished := make(chan error, 1)
			go func() { finished <- cmd.Wait() }()
			reaped := false
			defer func() {
				if !reaped {
					_ = cmd.Process.Kill()
					<-finished
				}
			}()
			accepted := make(chan net.Conn, 1)
			go func() {
				conn, err := ln.Accept()
				if err == nil {
					accepted <- conn
				}
			}()
			select {
			case conn := <-accepted:
				conn.Close()
				if !tc.wantDial {
					t.Fatal("dialer connected with an unsupported security mode")
				}
			case err := <-finished:
				reaped = true
				if tc.wantDial || err == nil || !strings.Contains(output.String(), tc.diagnostic) || strings.Contains(output.String(), "panic:") {
					t.Fatalf("unexpected process exit %v: %s", err, output.String())
				}
				// Check the accept queue after exit, too, so a connection racing
				// with process termination cannot be mistaken for rejection.
				select {
				case conn := <-accepted:
					conn.Close()
					t.Fatal("dialer connected before rejecting its security mode")
				case <-time.After(100 * time.Millisecond):
				}
			case <-time.After(3 * time.Second):
				t.Fatal("dialer neither connected nor exited promptly")
			}
		})
	}
}
