package context

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"tun/core"
)

func TestExhaustionResetConfigParsedAndValidated(t *testing.T) {
	var conf core.Conf
	if err := json.Unmarshal([]byte(`{"router_map":{"main":{"mode":"smux","reset_on_exhaustion_pool_size":32}}}`), &conf); err != nil {
		t.Fatal(err)
	}
	field := reflect.ValueOf(conf.RouterMap["main"]).FieldByName("ResetOnExhaustionPoolSize")
	if !field.IsValid() || field.Kind() != reflect.Int || field.Int() != 32 {
		t.Fatal("reset_on_exhaustion_pool_size was not parsed as 32")
	}
	for _, raw := range []string{
		`{"mode":"smux","reset_on_exhaustion_pool_size":null}`,
		`{"mode":"smux","reset_on_exhaustion_pool_size":32,"reset_on_exhaustion_pool_size":0}`,
		`{"mode":"smux","reset_on_exhaustion_pool_size":0,"RESET_ON_EXHAUSTION_POOL_SIZE":32}`,
	} {
		var router core.RouterConf
		if err := json.Unmarshal([]byte(raw), &router); err == nil {
			t.Errorf("ambiguous or null reset setting was accepted: %s", raw)
		}
	}
	for _, tc := range []struct{ name, config string }{
		{"negative", `{"router_map":{"main":{"mode":"smux","reset_on_exhaustion_pool_size":-1}}}`},
		{"wrong router mode", `{"router_map":{"main":{"mode":"fwtcp","reset_on_exhaustion_pool_size":2}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err, timedOut := qaConfigRun(t, "build", tc.config)
			if timedOut || err == nil || !strings.Contains(out, "reset_on_exhaustion_pool_size") {
				t.Fatalf("invalid reset config was not rejected before startup: err=%v timeout=%v output=%q", err, timedOut, out)
			}
		})
	}
}
