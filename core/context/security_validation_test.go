package context

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tun/core"
	"tun/core/sec"
)

// Exercise the real config loading and startup in a child because the current
// API terminates the process on configuration errors and otherwise serves.
func TestSecurityValidationSubprocess(t *testing.T) {
	path := os.Getenv("TUN_TEST_SECURITY_CONFIG")
	if path == "" {
		return
	}
	BuildFromConf(GetConfig(path))
}

func securityTestConfig(t *testing.T, invalidSecurity string) (string, string) {
	t.Helper()
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	// The valid listener belongs to a different handler, so the test detects
	// partial startup even when the bad handler is not used by that listener.
	raw := fmt.Sprintf(`{"handler_map":{"safe":{"mode":"serversmux","sec":{"sec_mode":"none"}},"bad":{"mode":"serversmux","sec":%s}},"listeners":[{"addr":%q,"network_type":"tcp","handler_tag":"safe"}]}`, invalidSecurity, addr)
	if !json.Valid([]byte(raw)) {
		t.Fatalf("test fixture is not JSON: %s", raw)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	return path, addr
}

func TestSecurityValidModesRemainAccepted(t *testing.T) {
	cases := []struct{ name, security string }{
		{"explicit none", `{"sec_mode":"none"}`},
		{"legacy empty mode", `{"sec_mode":""}`},
		{"legacy omitted mode", `{}`},
		{"TLS client", `{"sec_mode":"tls-client"}`},
		{"TLS server", `{"sec_mode":"tls-server"}`},
		{"utls", `{"sec_mode":"utls"}`},
		{"user multiplex configuration", `{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"bruh.com":{"sec_mode":"tls-server"}}}`},
		{"multiplex legacy empty default", `{"sec_mode":"multiplex","default_sec":{}}`},
		{"multiplex explicit none SNI", `{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"example.test":{"sec_mode":"none"}}}`},
		{"multiplex utls SNI", `{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"example.test":{"sec_mode":"utls"}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var s core.SecConf
			if err := json.Unmarshal([]byte(tc.security), &s); err != nil {
				t.Fatalf("valid security configuration did not parse: %v", err)
			}
			conf := core.Conf{HandlerMap: map[string]core.HandlerConf{"h": {SecObj: s}}}
			if err := validateSecurityModes(conf); err != nil {
				t.Fatalf("valid security configuration rejected: %v", err)
			}
		})
	}
	for _, mode := range []string{"", "none"} {
		selected, err := build_tls_utls_server(core.SecConf{SecMode: mode})
		if _, ok := selected.(sec.None); err != nil || !ok {
			t.Errorf("intentional plaintext mode %q: got %T, %v", mode, selected, err)
		}
	}
}

func TestSecurityDuplicateHandlerDefinitionsAreRejected(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"duplicate handler", `{"handler_map":{"h":{"sec":{"sec_mode":"tls-clinet"}},"h":{"sec":{"sec_mode":"none"}}}}`},
		{"duplicate handler map", `{"handler_map":{"h":{"sec":{"sec_mode":"tls-clinet"}}},"handler_map":{"h":{"sec":{"sec_mode":"none"}}}}`},
		{"case variant handler map", `{"handler_map":{"h":{"sec":{"sec_mode":"tls-clinet"}}},"HANDLER_MAP":{"h":{"sec":{"sec_mode":"none"}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var config core.Conf
			err := json.Unmarshal([]byte(tc.raw), &config)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "duplicate") {
				t.Fatalf("expected duplicate-security configuration error; got %v", err)
			}
		})
	}
}

func TestSecurityInvalidModesAreRejectedBeforeAnyListenerStarts(t *testing.T) {
	cases := []struct {
		name, security, diagnostic string
	}{
		{"handler typo", `{"sec_mode":"tls-clinet"}`, "tls-clinet"},
		{"unsupported handler mode", `{"sec_mode":"chacha"}`, "chacha"},
		{"multiplex default typo", `{"sec_mode":"multiplex","default_sec":{"sec_mode":"tls-servr"}}`, "tls-servr"},
		{"multiplex SNI typo", `{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"bruh.com":{"sec_mode":"tls-servr"}}}`, "tls-servr"},
		{"multiplex client mode", `{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"bruh.com":{"sec_mode":"tls-client"}}}`, "tls-client"},
		{"missing multiplex default", `{"sec_mode":"multiplex"}`, "default"},
		{"null multiplex SNI", `{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"bruh.com":null}}`, "bruh.com"},
		{"non-string mode", `{"sec_mode":17}`, "unmarshal"},
		{"null mode", `{"sec_mode":null}`, "sec_mode"},
		{"null security configuration", `null`, "security"},
		{"misspelled security field", `{"sec_mod":"tls-client"}`, "sec_mod"},
		{"misspelled nested security field", `{"sec_mode":"multiplex","default_sec":{"sec_mod":"tls-server"}}`, "sec_mod"},
		{"duplicate mode hides typo", `{"sec_mode":"tls-clinet","sec_mode":"none"}`, "duplicate"},
		{"duplicate mode hides null", `{"sec_mode":null,"sec_mode":"none"}`, "duplicate"},
		{"case variant duplicate mode", `{"sec_mode":"tls-clinet","SEC_MODE":"none"}`, "duplicate"},
		{"duplicate SNI hides typo", `{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"bruh.com":{"sec_mode":"tls-servr"},"bruh.com":{"sec_mode":"none"}}}`, "duplicate"},
		{"duplicate handler sec hides typo", `{"sec_mode":"tls-clinet"},"SEC":{"sec_mode":"none"}`, "duplicate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, addr := securityTestConfig(t, tc.security)
			cmd := exec.Command(os.Args[0], "-test.run=^TestSecurityValidationSubprocess$")
			cmd.Env = append(os.Environ(), "TUN_TEST_SECURITY_CONFIG="+path, "GORACE=atexit_sleep_ms=0")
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
			deadline := time.NewTimer(3 * time.Second)
			defer deadline.Stop()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case err := <-finished:
					reaped = true
					if err == nil {
						t.Fatalf("invalid security mode exited successfully: %s", output.String())
					}
					if strings.Contains(output.String(), "panic:") {
						t.Fatalf("invalid security mode caused a panic: %s", output.String())
					}
					if !strings.Contains(strings.ToLower(output.String()), strings.ToLower(tc.diagnostic)) {
						t.Fatalf("invalid security mode was rejected without relevant %q diagnostic: %s", tc.diagnostic, output.String())
					}
					return
				case <-ticker.C:
					conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
					if err == nil {
						conn.Close()
						t.Fatal("an unrelated listener started despite invalid security configuration")
					}
				case <-deadline.C:
					t.Fatal("invalid security configuration did not exit promptly")
				}
			}
		})
	}
}
