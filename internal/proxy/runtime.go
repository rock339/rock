package proxy

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/outbound"
)

// Runtime is one immutable generation of the outbound set: the compiled
// policy, the dialers and the groups built from one configuration. A reload
// builds a new Runtime and publishes it with a single pointer swap, so readers
// never see a half-built generation.
//
// In-flight flows hold a reference on their generation. Retiring a generation
// closes its dialers only after the last flow ends or the grace period
// expires, whichever comes first.
type Runtime struct {
	Artifact *compiler.Artifact
	byID     map[uint8]outbound.Dialer
	byName   map[string]outbound.Dialer
	groups   map[string]*outbound.Group
	// members records the configured member names per group so a reload can
	// decide whether probe state is still applicable.
	members map[string][]string

	refs     atomic.Int64
	draining atomic.Bool
	closed   chan struct{}
	closeOne sync.Once
}

func newRuntime(a *compiler.Artifact) *Runtime {
	return &Runtime{
		Artifact: a,
		byID:     map[uint8]outbound.Dialer{},
		byName:   map[string]outbound.Dialer{},
		groups:   map[string]*outbound.Group{},
		members:  map[string][]string{},
		closed:   make(chan struct{}),
	}
}

// Dialer returns a dialer by config name (outbound or group).
func (rt *Runtime) Dialer(name string) (outbound.Dialer, bool) {
	d, ok := rt.byName[name]
	return d, ok
}

// Session returns the dialer for an outbound id, wrapped so that every
// connection it produces keeps this generation alive.
func (rt *Runtime) Session(id uint8) (outbound.Dialer, bool) {
	d, ok := rt.byID[id]
	if !ok || d == nil {
		return nil, false
	}
	return &sessionDialer{rt: rt, d: d}, true
}

func (rt *Runtime) acquire() { rt.refs.Add(1) }

func (rt *Runtime) release() {
	if rt.refs.Add(-1) <= 0 && rt.draining.Load() {
		rt.close()
	}
}

// Drain retires the generation: its dialers are closed once no flow holds a
// reference, or unconditionally after grace.
func (rt *Runtime) Drain(grace time.Duration) {
	rt.draining.Store(true)
	if rt.refs.Load() <= 0 {
		rt.close()
		return
	}
	if grace <= 0 {
		grace = 30 * time.Second
	}
	go func() {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		<-timer.C
		rt.close()
	}()
}

func (rt *Runtime) close() {
	rt.closeOne.Do(func() {
		close(rt.closed)
		seen := map[outbound.Dialer]bool{}
		for _, d := range rt.byName {
			if d == nil || seen[d] {
				continue
			}
			seen[d] = true
			_ = d.Close()
		}
	})
}

// Done is closed when the generation's dialers are closed.
func (rt *Runtime) Done() <-chan struct{} { return rt.closed }

// sessionDialer keeps one Runtime referenced for the lifetime of each
// connection. Close is a no-op: the dialer belongs to the generation.
type sessionDialer struct {
	rt *Runtime
	d  outbound.Dialer
}

func (s *sessionDialer) Name() string { return s.d.Name() }

func (s *sessionDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := s.d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	s.rt.acquire()
	return &releaseConn{Conn: c, release: s.rt.release}, nil
}

func (s *sessionDialer) NewPacketConn(ctx context.Context) (outbound.PacketConn, error) {
	pc, err := s.d.NewPacketConn(ctx)
	if err != nil {
		return nil, err
	}
	s.rt.acquire()
	return &releasePacketConn{PacketConn: pc, release: s.rt.release}, nil
}

func (s *sessionDialer) Close() error { return nil }

type releaseConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *releaseConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// CloseWrite forwards the TCP half-close when the wrapped connection supports
// it: embedding net.Conn would otherwise hide it from relay.closeWrite.
func (c *releaseConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type releasePacketConn struct {
	outbound.PacketConn
	once    sync.Once
	release func()
}

func (c *releasePacketConn) Close() error {
	err := c.PacketConn.Close()
	c.once.Do(c.release)
	return err
}
