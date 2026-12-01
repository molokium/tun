package utils

import (
	"strings"
	"testing"
)

// Exercise arbitrary bytes, invalid UTF-8, unusual lines and very large fields.
// This is an oracle for the current documented exact-prefix extraction, not a
// claim of complete HTTP parsing or fragmented-request correctness.
func FuzzQAGetHost(f *testing.F) {
	for _, seed := range []string{
		"", "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", "Host: ",
		"Host: one\r\nHost: two", "host: example.test", "\x00\xff\r\nHost: x\r\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		want, exists := "", false
		for _, line := range strings.Split(string(data), "\r\n") {
			if strings.HasPrefix(line, "Host: ") {
				want, exists = strings.TrimPrefix(line, "Host: "), true
				break
			}
		}
		got, ok := GetHost(data)
		if got != want || ok != exists {
			t.Fatalf("GetHost = %q,%t; want %q,%t", got, ok, want, exists)
		}
	})
}
