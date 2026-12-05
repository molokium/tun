package router

import (
	"context"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"
)

const exhaustionResetCooldown = time.Minute

// smux may return ErrGoAway even after its underlying transport has failed.
// Track errors seen by smux so disconnected sessions cannot justify a reset.
type poolTransport struct {
	net.Conn
	failed atomic.Bool
}

func (c *poolTransport) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.failed.Store(true)
	}
	return n, err
}

func (c *poolTransport) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.failed.Store(true)
	}
	return n, err
}

type Pool struct {
	mu                  sync.Mutex
	lastExhaustionReset time.Time

	Size int
	Tls  bool
	Addr string

	// Zero disables reset. Configure only for a dedicated pool of this size.
	ResetOnExhaustionPoolSize int

	Counter     int
	SmuxSession []*smux.Session
	transports  map[*smux.Session]*poolTransport
}

func NewPool(max_size int) *Pool {
	p := Pool{Size: max_size}
	return &p
}

func (p *Pool) Add(s *smux.Session) {
	p.addTracked(s, nil)
}

func (p *Pool) addTracked(s *smux.Session, transport *poolTransport) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.SmuxSession = append(p.SmuxSession, s)
	if transport != nil {
		if p.transports == nil {
			p.transports = make(map[*smux.Session]*poolTransport)
		}
		p.transports[s] = transport
	}
}

func (p *Pool) Remove(session *smux.Session) bool {
	p.mu.Lock()
	for i, s := range p.SmuxSession {
		if s == session {
			p.SmuxSession = append(p.SmuxSession[:i], p.SmuxSession[i+1:]...)
			delete(p.transports, session)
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
	hadFailure := false
	for {
		if ctx.Err() != nil {
			return nil
		}

		p.mu.Lock()
		var session *smux.Session
		var transport *poolTransport
		for i := 0; i < len(p.SmuxSession); i++ {
			candidate := p.SmuxSession[p.nextStream()]
			if _, attempted := tried[candidate]; !attempted {
				session = candidate
				transport = p.transports[candidate]
				break
			}
		}
		var reset []*smux.Session
		if session == nil && !hadFailure && ctx.Err() == nil && p.ResetOnExhaustionPoolSize > 0 && len(p.SmuxSession) == p.ResetOnExhaustionPoolSize && time.Since(p.lastExhaustionReset) >= exhaustionResetCooldown {
			allExhausted := true
			for _, current := range p.SmuxSession {
				transport := p.transports[current]
				if !tried[current] || current.IsClosed() || transport == nil || transport.failed.Load() {
					allExhausted = false
					break
				}
			}
			if allExhausted {
				// Detach exactly the verified pool under the mutex. Any new
				// sessions added after this point are never part of the reset.
				reset = p.SmuxSession
				p.SmuxSession = nil
				p.transports = nil
				p.Counter = 0
				p.lastExhaustionReset = time.Now()
			}
		}
		p.mu.Unlock()
		if session == nil {
			if len(reset) > 0 {
				log.Printf("smux pool: resetting %d sessions after stream ID exhaustion; active streams will disconnect", len(reset))
				for _, exhausted := range reset {
					_ = exhausted.Close()
				}
			}
			return nil
		}
		tried[session] = false
		if transport != nil && transport.failed.Load() {
			// ErrGoAway can mask a transport error; evict the dead session
			// rather than counting it as a connected exhausted session.
			hadFailure = true
			p.Remove(session)
			continue
		}

		// Opening a stream can block on network I/O; never hold the pool lock.
		stream, err := session.OpenStream()
		if err == nil {
			return stream
		}
		if err != smux.ErrGoAway {
			hadFailure = true
			p.Remove(session)
		} else {
			tried[session] = true
		}
		// An exhausted session cannot open more streams, but closing it here
		// would interrupt streams already in use. Try each session only once.
	}
}
