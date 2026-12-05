package router

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"tun/core/utils"

	"github.com/xtaci/smux"
)

type SmuxS2S struct {
	//InAddrPeer []string
	SmuxPool *Pool
	SmuxConf *smux.Config
}

func (ss *SmuxS2S) Route(c net.Conn) {
	var transport *poolTransport
	if ss.SmuxPool.ResetOnExhaustionPoolSize > 0 {
		transport = &poolTransport{Conn: c}
		c = transport
	}
	session, err := smux.Client(c, ss.SmuxConf)
	if err != nil {
		fmt.Printf("err: %v\n", err)
		c.Close()
		return
	}

	ss.SmuxPool.addTracked(session, transport)

}

type SmuxS2C struct {
	SmuxPool     *Pool
	SmuxConf     *smux.Config
	RetryOnWrite int
}

func (ss *SmuxS2C) Route(c net.Conn) {

	defer c.Close()

	stream := ss.SmuxPool.OpenStream(context.Background())
	if stream == nil {
		return
	}
	defer stream.Close()

	var buff [4096]byte
	//buff := make([]byte, 4096)
	n, readErr := c.Read(buff[:])
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return
	}
	readbuff := buff[:n]

	// Keep using the stream opened for this ingress connection. Opening a
	// second one creates an unused connection to the backend.
	i := 0
	for i <= ss.RetryOnWrite {
		i++
		_, err := stream.Write(readbuff)
		if err != nil {
			return
		} else {
			break
		}

	}

	if errors.Is(readErr, io.EOF) {
		if _, ok := c.(interface{ CloseWrite() error }); !ok {
			// With no half-close capability, preserve the full-close fallback.
			return
		}
		// Preserve EOF from the initial read, including the empty-request case.
		c = utils.WrapperConn{Conn: c, Reader: bytes.NewReader(nil)}
	}
	utils.Copy(stream, c)
}
