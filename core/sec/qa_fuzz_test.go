package sec

import (
	"bytes"
	"io"
	"testing"
)

// A peeker must never consume or alter the byte stream, regardless of whether
// ClientHello parsing succeeds. Bounded input ensures a fast CI fuzz target.
func FuzzQAPeekClientHelloReplay(f *testing.F) {
	for _, seed := range [][]byte{
		{}, []byte("GET / HTTP/1.1\r\n\r\n"),
		{0x16, 0x03, 0x03, 0x00, 0x04, 0xff, 0x00, 0x00, 0x00},
		{0x16, 0x03, 0x03}, bytes.Repeat([]byte{0xff}, 2048),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			t.Skip()
		}
		_, replay, _ := peekClientHello(bytes.NewReader(data))
		got, err := io.ReadAll(replay)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("peek did not preserve input: got %x want %x", got, data)
		}
	})
}
