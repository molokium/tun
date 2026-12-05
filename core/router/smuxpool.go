package router

import (
	"context"
	"sync"

	"github.com/xtaci/smux"
)

type Pool struct {
	mu sync.Mutex

	Size int
	Tls  bool
	Addr string

	Counter     int
	SmuxSession []*smux.Session
}

func NewPool(max_size int) *Pool {
	p := Pool{Size: max_size}
	return &p
}

func (p *Pool) Add(s *smux.Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.SmuxSession = append(p.SmuxSession, s)
}

func (p *Pool) Remove(session *smux.Session) bool {
	p.mu.Lock()
	for i, s := range p.SmuxSession {
		if s == session {
			p.SmuxSession = append(p.SmuxSession[:i], p.SmuxSession[i+1:]...)
			p.mu.Unlock()
			// Closing the transport may block; additions must remain possible.
			_ = session.Close()
			return true
		}
	}
	p.mu.Unlock()
	return false
}

// only should be called from OpenStream function
func (p *Pool) nextStream() int {
	if len(p.SmuxSession) == 0 {
		return -1
	}
	if p.Counter > len(p.SmuxSession)-1 {
		p.Counter = 1
		return 0
	} else {
		c := p.Counter
		p.Counter = p.Counter + 1
		return c
	}
}

func (p *Pool) OpenStream(ctx context.Context) *smux.Stream {
	tried := make(map[*smux.Session]bool)
	for {
		if ctx.Err() != nil {
			return nil
		}

		p.mu.Lock()
		var session *smux.Session
		for i := 0; i < len(p.SmuxSession); i++ {
			candidate := p.SmuxSession[p.nextStream()]
			if !tried[candidate] {
				session = candidate
				break
			}
		}
		p.mu.Unlock()
		if session == nil {
			return nil
		}
		tried[session] = true

		// Opening a stream can block on network I/O; never hold the pool lock.
		stream, err := session.OpenStream()
		if err == nil {
			return stream
		}
		if err != smux.ErrGoAway {
			p.Remove(session)
		}
		// An exhausted session cannot open more streams, but closing it here
		// would interrupt streams already in use. Try each session only once.
	}
}
