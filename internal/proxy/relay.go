// Package proxy implements the userspace half of the transparent proxy:
// accepting traffic handed over by the datapath and relaying it through an
// outbound dialer.
package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rockproxy/rock/internal/outbound"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// Resolver maps a flow to an outbound and the dial target. In production the
// target is the original destination; tests substitute it.
type Resolver interface {
	Resolve(client, dst netip.AddrPort, proto uint8) (outbound.Dialer, string, error)
}

// UDPSource reads client datagrams together with their original destination
// and writes replies back. Production uses IP_ORIGDSTADDR + IP_TRANSPARENT;
// tests use an in-memory implementation.
type UDPSource interface {
	ReadPacket() (payload []byte, src, dst netip.AddrPort, err error)
	// WriteBack sends a reply to src with dst as the packet source.
	WriteBack(payload []byte, src, dst netip.AddrPort) error
	Close() error
}

// DNSHandler is implemented by the DNS module.
type DNSHandler interface {
	HandleUDP(payload []byte, client, dst netip.AddrPort) []byte
	HandleTCP(ctx context.Context, conn net.Conn, client, dst netip.AddrPort)
}

type Relay struct {
	TCP  net.Listener
	TCP6 net.Listener
	UDP  UDPSource
	DNS  DNSHandler
	// Dst overrides how the original destination is obtained. Production
	// uses the accepted socket's LocalAddr (tproxy preserves it).
	Dst      func(net.Conn) netip.AddrPort
	Resolver Resolver
	IdleUDP  time.Duration
	Log      func(format string, args ...any)

	mu     sync.Mutex
	flows  map[udpKey]*udpFlow
	conns  map[net.Conn]struct{}
	closed atomic.Bool
	wg     sync.WaitGroup
}

type udpKey struct {
	src netip.AddrPort
	dst netip.AddrPort
}

type udpFlow struct {
	pc        outbound.PacketConn
	src       netip.AddrPort
	dst       netip.AddrPort
	target    string
	lastSeen  atomic.Int64
	closeOnce sync.Once
}

func (r *Relay) logf(format string, args ...any) {
	if r.Log != nil {
		r.Log(format, args...)
	}
}

func (r *Relay) idle() time.Duration {
	if r.IdleUDP <= 0 {
		return 60 * time.Second
	}
	return r.IdleUDP
}

// Serve runs both listeners until ctx is cancelled or a listener fails.
func (r *Relay) Serve(ctx context.Context) error {
	if r.flows == nil {
		r.flows = map[udpKey]*udpFlow{}
	}
	errCh := make(chan error, 2)
	if r.TCP != nil {
		r.wg.Add(1)
		go func() { defer r.wg.Done(); errCh <- r.serveTCP(ctx, r.TCP) }()
	}
	if r.TCP6 != nil {
		r.wg.Add(1)
		go func() { defer r.wg.Done(); errCh <- r.serveTCP(ctx, r.TCP6) }()
	}
	if r.UDP != nil {
		r.wg.Add(1)
		go func() { defer r.wg.Done(); errCh <- r.serveUDP(ctx) }()
	}
	go r.janitor(ctx)
	select {
	case <-ctx.Done():
		r.Close()
		r.wg.Wait()
		return nil
	case err := <-errCh:
		r.Close()
		r.wg.Wait()
		return err
	}
}

func (r *Relay) Close() {
	if !r.closed.CompareAndSwap(false, true) {
		return
	}
	if r.TCP != nil {
		_ = r.TCP.Close()
	}
	if r.TCP6 != nil {
		_ = r.TCP6.Close()
	}
	if r.UDP != nil {
		_ = r.UDP.Close()
	}
	r.mu.Lock()
	conns := make([]net.Conn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
		delete(r.conns, c)
	}
	for k, f := range r.flows {
		f.closeOnce.Do(func() { _ = f.pc.Close() })
		delete(r.flows, k)
	}
	r.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (r *Relay) trackConn(c net.Conn) {
	r.mu.Lock()
	if r.conns == nil {
		r.conns = map[net.Conn]struct{}{}
	}
	r.conns[c] = struct{}{}
	r.mu.Unlock()
}

func (r *Relay) untrackConn(c net.Conn) {
	r.mu.Lock()
	delete(r.conns, c)
	r.mu.Unlock()
}

func (r *Relay) serveTCP(ctx context.Context, ln net.Listener) error {
	backoff := 5 * time.Millisecond
	for {
		c, err := ln.Accept()
		if err != nil {
			if r.closed.Load() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, syscall.EMFILE) ||
				errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ECONNABORTED) {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(backoff):
				}
				if backoff < time.Second {
					backoff *= 2
					if backoff > time.Second {
						backoff = time.Second
					}
				}
				continue
			}
			return err
		}
		backoff = 5 * time.Millisecond
		go r.handleTCP(ctx, c)
	}
}

// enableKeepAlive reaps dead peers without closing healthy idle connections.
func enableKeepAlive(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}

func (r *Relay) handleTCP(ctx context.Context, client net.Conn) {
	r.trackConn(client)
	enableKeepAlive(client)
	defer func() {
		r.untrackConn(client)
		_ = client.Close()
	}()
	src := addrPort(client.RemoteAddr())
	dst := addrPort(client.LocalAddr())
	if r.Dst != nil {
		dst = r.Dst(client)
	}
	if dst.Port() == 53 && r.DNS != nil {
		r.DNS.HandleTCP(ctx, client, src, dst)
		return
	}
	d, target, err := r.Resolver.Resolve(src, dst, ebpfabi.L4ProtoTCP)
	if err != nil {
		r.logf("tcp %s -> %s: %v", src, dst, err)
		return
	}
	up, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		r.logf("tcp dial %s via %s: %v", target, d.Name(), err)
		return
	}
	r.trackConn(up)
	enableKeepAlive(up)
	defer func() {
		r.untrackConn(up)
		_ = up.Close()
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	first := make(chan struct{}, 2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, client)
		closeWrite(up)
		first <- struct{}{}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, up)
		closeWrite(client)
		first <- struct{}{}
	}()
	select {
	case <-first:
		// Half-close: let the opposite direction drain a pending response, but
		// bound how long a peer can hold the connection open after its FIN.
		select {
		case <-first:
		case <-time.After(30 * time.Second):
		case <-ctx.Done():
		}
	case <-ctx.Done():
	}
	_ = client.Close()
	_ = up.Close()
	wg.Wait()
}

// closeWrite propagates a TCP half-close when the connection supports it.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func (r *Relay) serveUDP(ctx context.Context) error {
	for {
		payload, src, dst, err := r.UDP.ReadPacket()
		if err != nil {
			if r.closed.Load() {
				return nil
			}
			return err
		}
		if dst.Port() == 53 && r.DNS != nil {
			// Upstream resolution may block for seconds; keep the single UDP
			// reader free so other DNS queries and proxied datagrams are not
			// starved behind a slow upstream.
			query := append([]byte(nil), payload...)
			go func() {
				if resp := r.DNS.HandleUDP(query, src, dst); resp != nil {
					_ = r.UDP.WriteBack(resp, src, dst)
				}
			}()
			continue
		}
		key := udpKey{src: src, dst: dst}
		f := r.flow(key, src, dst)
		if f == nil {
			continue
		}
		f.lastSeen.Store(time.Now().UnixNano())
		if err := f.pc.WriteTo(payload, f.target); err != nil {
			r.logf("udp write %s: %v", dst, err)
			r.drop(key, f)
		}
	}
}

func (r *Relay) flow(key udpKey, src, dst netip.AddrPort) *udpFlow {
	r.mu.Lock()
	if f, ok := r.flows[key]; ok {
		r.mu.Unlock()
		return f
	}
	r.mu.Unlock()

	d, target, err := r.Resolver.Resolve(src, dst, ebpfabi.L4ProtoUDP)
	if err != nil {
		r.logf("udp %s -> %s: %v", src, dst, err)
		return nil
	}
	// The resolver may rewrite the target; the flow key still uses the
	// original destination so replies are attributed correctly.
	pc, err := d.NewPacketConn(context.Background())
	if err != nil {
		r.logf("udp outbound %s: %v", d.Name(), err)
		return nil
	}
	f := &udpFlow{pc: pc, src: src, dst: dst, target: target}
	f.lastSeen.Store(time.Now().UnixNano())

	r.mu.Lock()
	if existing, ok := r.flows[key]; ok {
		r.mu.Unlock()
		_ = pc.Close()
		return existing
	}
	r.flows[key] = f
	r.mu.Unlock()

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		for {
			payload, _, err := pc.ReadFrom()
			if err != nil {
				return
			}
			if err := r.UDP.WriteBack(payload, src, dst); err != nil {
				r.logf("udp reply to %s: %v", src, err)
				return
			}
			f.lastSeen.Store(time.Now().UnixNano())
		}
	}()
	return f
}

func (r *Relay) drop(key udpKey, f *udpFlow) {
	r.mu.Lock()
	if cur, ok := r.flows[key]; ok && cur == f {
		delete(r.flows, key)
	}
	r.mu.Unlock()
	f.closeOnce.Do(func() { _ = f.pc.Close() })
}

func (r *Relay) janitor(ctx context.Context) {
	interval := r.idle() / 4
	if interval < time.Second {
		interval = time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			r.sweepIdleUDP(now)
		}
	}
}

// idleReplySweeper is implemented by the Linux tproxy UDP source, which caches
// transparent reply sockets per original destination.
type idleReplySweeper interface {
	SweepIdleReplies(now time.Time, ttl time.Duration) int
}

func (r *Relay) sweepIdleUDP(now time.Time) {
	idle := r.idle()
	deadline := now.Add(-idle).UnixNano()
	r.mu.Lock()
	var dead []struct {
		k udpKey
		f *udpFlow
	}
	for k, f := range r.flows {
		if f.lastSeen.Load() < deadline {
			dead = append(dead, struct {
				k udpKey
				f *udpFlow
			}{k, f})
		}
	}
	r.mu.Unlock()
	for _, d := range dead {
		r.drop(d.k, d.f)
	}
	if sw, ok := r.UDP.(idleReplySweeper); ok {
		sw.SweepIdleReplies(now, idle)
	}
}

func addrPort(a net.Addr) netip.AddrPort {
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.AddrPort()
	case *net.UDPAddr:
		return v.AddrPort()
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}
