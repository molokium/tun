package context

import (
	stdcontext "context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"tun/core"
)

// Run potentially fatal configuration operations in an isolated process. In
// particular, GetConfig calls log.Fatal for a missing file and BuildFromConf
// can block forever or start background listeners.
func TestQAConfigSubprocess(t *testing.T) {
	switch os.Getenv("TUN_QA_CONFIG_ACTION") {
	case "parse":
		GetConfig(os.Getenv("TUN_QA_CONFIG_PATH"))
	case "build":
		var conf core.Conf
		if err := json.Unmarshal([]byte(os.Getenv("TUN_QA_CONFIG_JSON")), &conf); err != nil {
			t.Fatalf("test fixture: %v", err)
		}
		BuildFromConf(conf)
	}
}

func qaConfigFile(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func qaConfigRun(t *testing.T, action, input string) (string, error, bool) {
	t.Helper()
	ctx, cancel := stdcontext.WithTimeout(stdcontext.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestQAConfigSubprocess$")
	cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0", "TUN_QA_CONFIG_ACTION="+action)
	if action == "parse" {
		cmd.Env = append(cmd.Env, "TUN_QA_CONFIG_PATH="+input)
	} else {
		cmd.Env = append(cmd.Env, "TUN_QA_CONFIG_JSON="+input)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err, ctx.Err() != nil
}

func TestQAConfigParseFull(t *testing.T) {
	path := qaConfigFile(t, `{
  "router_map":{"forward":{"mode":"rfwtcp","back_addrs":["127.0.0.1:80","127.0.0.2:443"],"retry_on_write":7}},
  "handler_map":{"main":{"mode":"serversmux","sec":{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"example.test":{"sec_mode":"tls-server","key":"key.pem","cert":"cert.pem"}}},"filters":[{"mode":"addr","default_tag":"next","map":{"127.0.0.1":"forward"}}],"routers":["forward"]}},
  "listeners":[{"addr":"127.0.0.2:443","network_type":"fssh","handler_tag":"main","fssh_version":"SSH-2.0-test\r\n","fssh_trusted_addr":["127.0.0.1","127.0.0.2"]}],
  "dialers":[{"addr":"example.test:443","network_type":"ws","handler_tag":"main","ws_path":"/tunnel?q=1","dial_size":32}]
}`)
	got := GetConfig(path)
	if r := got.RouterMap["forward"]; r.Mode != "rfwtcp" || !reflect.DeepEqual(r.BackAddrs, []string{"127.0.0.1:80", "127.0.0.2:443"}) || r.RetryOnWrite != 7 {
		t.Errorf("router: %+v", r)
	}
	h := got.HandlerMap["main"]
	if h.Mode != "serversmux" || h.SecObj.SecMode != "multiplex" || h.SecObj.DefaultSec == nil || h.SecObj.DefaultSec.SecMode != "none" {
		t.Fatalf("handler security: %+v", h.SecObj)
	}
	if s := h.SecObj.SniMapp["example.test"]; s == nil || s.SecMode != "tls-server" || s.Key != "key.pem" || s.Cert != "cert.pem" {
		t.Errorf("SNI security: %+v", s)
	}
	if len(h.Filters) != 1 || h.Filters[0].DefaultTag != "next" || h.Filters[0].Map["127.0.0.1"] != "forward" || !reflect.DeepEqual(h.RouterList, []string{"forward"}) {
		t.Errorf("handler routing: %+v", h)
	}
	if len(got.Listeners) != 1 || got.Listeners[0].Addr != "127.0.0.2:443" || got.Listeners[0].FsshVersion != "SSH-2.0-test\r\n" || !reflect.DeepEqual(got.Listeners[0].FsshTrustedAddr, []string{"127.0.0.1", "127.0.0.2"}) {
		t.Errorf("listeners: %+v", got.Listeners)
	}
	if len(got.Dialers) != 1 || got.Dialers[0].NetworkType != "ws" || got.Dialers[0].WsPath != "/tunnel?q=1" || got.Dialers[0].DialSize != 32 {
		t.Errorf("dialers: %+v", got.Dialers)
	}
}

func TestQAConfigParseSecurityValues(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		insecure  bool
	}{
		{"secure default", `{"sec_mode":"tls-client","server_name":"example.test"}`, false},
		{"explicit secure", `{"sec_mode":"tls-client","allow_insecure":false,"server_name":"example.test"}`, false},
		{"explicit insecure", `{"sec_mode":"tls-client","allow_insecure":true,"server_name":"example.test"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := GetConfig(qaConfigFile(t, fmt.Sprintf(`{"handler_map":{"h":{"sec":%s}}}`, tc.raw)))
			s := conf.HandlerMap["h"].SecObj
			if s.SecMode != "tls-client" || s.ServerName != "example.test" || s.AllowInsecure != tc.insecure {
				t.Errorf("security settings: %+v", s)
			}
		})
	}
}

func TestQAConfigParseEmptyObject(t *testing.T) {
	if got := GetConfig(qaConfigFile(t, `{}`)); !reflect.DeepEqual(got, core.Conf{}) {
		t.Fatalf("empty object: %+v", got)
	}
}

func TestQAConfigExampleFiles(t *testing.T) {
	for _, name := range []string{"config.json", "fssh_config_dialer.json"} {
		t.Run(name, func(t *testing.T) {
			conf := GetConfig(filepath.Join("..", "..", "example", name))
			if len(conf.HandlerMap) == 0 || len(conf.RouterMap) == 0 {
				t.Fatalf("example did not parse: %+v", conf)
			}
		})
	}
}

func TestQAConfigMissingFileExits(t *testing.T) {
	out, err, timedOut := qaConfigRun(t, "parse", filepath.Join(t.TempDir(), "missing.json"))
	if timedOut || err == nil || !strings.Contains(out, "config parse err") {
		t.Fatalf("missing file must be rejected; err=%v timeout=%v output=%q", err, timedOut, out)
	}
}

func TestQAConfigExampleServerIsValidJSON(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "example", "fssh_config_server.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(data) {
		t.Error("the shipped server example is not valid JSON and cannot be decoded")
	}
}

func TestQAConfigUnknownMultiplexSecurityDoesNotDowngrade(t *testing.T) {
	for _, mode := range []string{"tls-clinet", "chacha", "tls-client"} {
		t.Run(mode, func(t *testing.T) {
			selected, err := build_tls_utls_server(core.SecConf{SecMode: mode})
			if err == nil || selected != nil {
				t.Errorf("unsupported multiplex security mode %q must return an error and no security wrapper, got %T, %v", mode, selected, err)
			}
		})
	}
}

// Invalid input must not silently proceed with an empty or partially decoded
// configuration. These regression tests intentionally expose existing bugs.
func TestQAConfigRejectInvalidJSON(t *testing.T) {
	if os.Getenv("TUN_QA_SECONDARY") != "1" {
		t.Skip("secondary test; set TUN_QA_SECONDARY=1 to run")
	}
	for _, tc := range []struct{ name, data string }{
		{"empty", ""},
		{"truncated", `{"handler_map":{"h":{"mode":"serversmux"}`},
		{"wrong field type", `{"dialers":[{"dial_size":"3"}]}`},
		{"comment", "{\n// comment\n\"listeners\":[]}"},
		{"trailing garbage", `{} garbage`},
		{"second JSON value", `{} {"dialers":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err, timedOut := qaConfigRun(t, "parse", qaConfigFile(t, tc.data))
			lower := strings.ToLower(out)
			jsonDiagnostic := strings.Contains(lower, "json") || strings.Contains(lower, "syntax") || strings.Contains(lower, "unexpected eof") || strings.Contains(lower, "unexpected end") || strings.Contains(lower, "cannot unmarshal") || strings.Contains(lower, "invalid character")
			if timedOut || err == nil || !jsonDiagnostic || strings.Contains(out, "panic:") {
				t.Errorf("invalid JSON was not cleanly rejected with a JSON diagnostic: err=%v timeout=%v output=%q", err, timedOut, out)
			}
		})
	}
}

// Security validation remains in the primary suite even though the broader
// invalid-build test is opt-in. Do not lose startup/fallback regression checks.
func TestQAConfigSecurityRejectInvalidBuild(t *testing.T) {
	for _, tc := range []struct{ name, data, diagnostic string }{
		{"missing multiplex default", `{"handler_map":{"h":{"mode":"serversmux","sec":{"sec_mode":"multiplex"}}}}`, "default"},
		{"null multiplex SNI", `{"handler_map":{"h":{"mode":"serversmux","sec":{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"example.test":null}}}}}`, "example.test"},
		{"unknown security mode", `{"handler_map":{"h":{"mode":"serversmux","sec":{"sec_mode":"tls-clinet"}}}}`, "tls-clinet"},
		{"unsupported chacha mode", `{"handler_map":{"h":{"mode":"serversmux","sec":{"sec_mode":"chacha","chacha_key":"secret"}}}}`, "chacha"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err, timedOut := qaConfigRun(t, "build", tc.data)
			if timedOut || err == nil || strings.Contains(out, "panic:") || !strings.Contains(strings.ToLower(out), tc.diagnostic) {
				t.Errorf("invalid security config was not cleanly rejected with a relevant %q diagnostic: err=%v timeout=%v output=%q", tc.diagnostic, err, timedOut, out)
			}
		})
	}
}

// Invalid configurations should be rejected promptly with a useful diagnostic,
// not silently accepted, blocked indefinitely, or allowed to panic.
func TestQAConfigRejectInvalidBuild(t *testing.T) {
	if os.Getenv("TUN_QA_SECONDARY") != "1" {
		t.Skip("secondary test; set TUN_QA_SECONDARY=1 to run")
	}
	for _, tc := range []struct{ name, data, diagnostic string }{
		{"missing multiplex default", `{"handler_map":{"h":{"mode":"serversmux","sec":{"sec_mode":"multiplex"}}}}`, "default"},
		{"null multiplex SNI", `{"handler_map":{"h":{"mode":"serversmux","sec":{"sec_mode":"multiplex","default_sec":{"sec_mode":"none"},"sni_map":{"example.test":null}}}}}`, "example.test"},
		{"dialer handler without router", `{"handler_map":{"h":{"mode":"dialersmux"}}}`, "router"},
		{"unknown security mode", `{"handler_map":{"h":{"mode":"serversmux","sec":{"sec_mode":"tls-clinet"}}}}`, "tls-clinet"},
		{"unsupported chacha mode", `{"handler_map":{"h":{"mode":"serversmux","sec":{"sec_mode":"chacha","chacha_key":"secret"}}}}`, "chacha"},
		{"missing router reference", `{"handler_map":{"h":{"mode":"serversmux","routers":["absent"]}}}`, "absent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err, timedOut := qaConfigRun(t, "build", tc.data)
			if timedOut || err == nil || strings.Contains(out, "panic:") || !strings.Contains(strings.ToLower(out), tc.diagnostic) {
				t.Errorf("invalid config was not cleanly rejected with a relevant %q diagnostic: err=%v timeout=%v output=%q", tc.diagnostic, err, timedOut, out)
			}
		})
	}
}
