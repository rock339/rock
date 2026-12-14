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
	"time"

	"github.com/rockproxy/rock/internal/outbound"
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
	dnsSem chan struct{}
	// nowNS is a coarse wall clock refreshed by clockLoop. Reading it avoids
	// time.Now on every datagram while keeping idle expiry accurate to one tick.
	nowNS atomic.Int64
	// dnsDrops counts queries dropped because every DNS worker was busy.
	dnsDrops atomic.Uint64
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
	replyHeld bool
}

type replyAcquirer interface {
	AcquireReply(netip.AddrPort) (*net.UDPConn, error)
	ReleaseReply(netip.AddrPort)
}

type packetReleaser interface {
	ReleasePacket([]byte)
}

func (r *Relay) releasePacket(payload []byte) {
	if pr, ok := r.UDP.(packetReleaser); ok {
		pr.ReleasePacket(payload)
	}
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
	r.mu.Lock()
	if r.flows == nil {
		r.flows = map[udpKey]*udpFlow{}
	}
	if r.conns == nil {
		r.conns = map[net.Conn]struct{}{}
	}
	if r.dnsSem == nil {
		r.dnsSem = make(chan struct{}, 32)
	}
	r.mu.Unlock()
	r.nowNS.Store(time.Now().UnixNano())
	errCh := make(chan error, 2)
	go r.clockLoop(ctx)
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
		r.TCP.Close()
	}
	if r.TCP6 != nil {
		r.TCP6.Close()
	}
	r.mu.Lock()
	for c := range r.conns {
		_ = c.Close()
		delete(r.conns, c)
	}
	for k, f := range r.flows {
		r.closeFlow(f)
		delete(r.flows, k)
	}
	r.mu.Unlock()
	if r.UDP != nil {
		r.UDP.Close()
	}
}

// closeFlow closes the outbound socket and releases the reply-socket
// reference. Caller holds r.mu.
func (r *Relay) closeFlow(f *udpFlow) {
	f.closeOnce.Do(func() { _ = f.pc.Close() })
	if f.replyHeld {
		if ra, ok := r.UDP.(replyAcquirer); ok {
			ra.ReleaseReply(f.dst)
		}
		f.replyHeld = false
	}
}

// clockLoop refreshes nowNS twice a second. Datagram handlers only read the
// atomic, so idle tracking costs no syscall-free clock reads on the hot path.
func (r *Relay) clockLoop(ctx context.Context) {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			r.nowNS.Store(time.Now().UnixNano())
		}
	}
}

func (r *Relay) serveTCP(ctx context.Context, ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if r.closed.Load() || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		r.mu.Lock()
		if r.closed.Load() {
			r.mu.Unlock()
			_ = c.Close()
			return nil
		}
		if r.conns == nil {
			r.conns = map[net.Conn]struct{}{}
		}
		r.conns[c] = struct{}{}
		r.wg.Add(1)
		r.mu.Unlock()
		go func() {
			defer r.wg.Done()
			defer r.unregisterConn(c)
			r.handleTCP(ctx, c)
		}()
	}
}

func (r *Relay) unregisterConn(c net.Conn) {
	r.mu.Lock()
	if r.conns != nil {
		delete(r.conns, c)
	}
	r.mu.Unlock()
}

func (r *Relay) handleTCP(ctx context.Context, client net.Conn) {
	defer client.Close()
	src := addrPort(client.RemoteAddr())
	dst := addrPort(client.LocalAddr())
	if r.Dst != nil {
		dst = r.Dst(client)
	}
	if dst.Port() == 53 && r.DNS != nil {
		r.DNS.HandleTCP(ctx, client, src, dst)
		return
	}
	d, target, err := r.Resolver.Resolve(src, dst, 6)
	if err != nil {
		r.logf("tcp %s -> %s: %v", src, dst, err)
		return
	}
	up, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		r.logf("tcp dial %s via %s: %v", target, d.Name(), err)
		return
	}
	defer up.Close()
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			client.Close()
			up.Close()
		})
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, client); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, up); done <- struct{}{} }()
	<-done
	closeBoth()
	<-done
}

func (r *Relay) serveUDP(ctx context.Context) error {
	if r.dnsSem == nil {
		r.mu.Lock()
		if r.dnsSem == nil {
			r.dnsSem = make(chan struct{}, 32)
		}
		r.mu.Unlock()
	}
	for {
		payload, src, dst, err := r.UDP.ReadPacket()
		if err != nil {
			if r.closed.Load() {
				return nil
			}
			return err
		}
		if dst.Port() == 53 && r.DNS != nil {
			dnsPayload := append([]byte(nil), payload...)
			r.releasePacket(payload)
			select {
			case r.dnsSem <- struct{}{}:
				go func() {
					defer func() { <-r.dnsSem }()
					if r.closed.Load() {
						return
					}
					resp := r.DNS.HandleUDP(dnsPayload, src, dst)
					if len(resp) > 0 {
						_ = r.UDP.WriteBack(resp, src, dst)
					}
				}()
			default:
				if n := r.dnsDrops.Add(1); n == 1 || n%1000 == 0 {
					r.logf("dns workers saturated: %d queries dropped, last for %s", n, dst)
				}
			}
			continue
		}
		key := udpKey{src: src, dst: dst}
		f := r.flow(key, src, dst)
		if f == nil {
			r.releasePacket(payload)
			continue
		}
		f.lastSeen.Store(r.nowNS.Load())
		if err := f.pc.WriteTo(payload, f.target); err != nil {
			r.logf("udp write %s: %v", dst, err)
			r.drop(key, f)
		}
		r.releasePacket(payload)
	}
}

// coarseNow returns the shared coarse timestamp, falling back to a real clock
// read when Serve has not started the clock loop yet.
func (r *Relay) coarseNow() int64 {
	if v := r.nowNS.Load(); v > 0 {
		return v
	}
	return time.Now().UnixNano()
}

func (r *Relay) flow(key udpKey, src, dst netip.AddrPort) *udpFlow {
	r.mu.Lock()
	if r.flows == nil {
		r.flows = map[udpKey]*udpFlow{}
	}
	if r.closed.Load() {
		r.mu.Unlock()
		return nil
	}
	if f, ok := r.flows[key]; ok {
		r.mu.Unlock()
		return f
	}
	r.mu.Unlock()

	d, target, err := r.Resolver.Resolve(src, dst, 17)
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
	f.lastSeen.Store(r.coarseNow())
	ra, hasReplies := r.UDP.(replyAcquirer)
	if hasReplies {
		if _, err := ra.AcquireReply(dst); err != nil {
			_ = pc.Close()
			return nil
		}
		f.replyHeld = true
	}

	r.mu.Lock()
	if r.closed.Load() {
		r.mu.Unlock()
		_ = pc.Close()
		if hasReplies {
			ra.ReleaseReply(dst)
		}
		return nil
	}
	if existing, ok := r.flows[key]; ok {
		r.mu.Unlock()
		_ = pc.Close()
		if hasReplies {
			ra.ReleaseReply(dst)
		}
		return existing
	}
	r.flows[key] = f
	r.wg.Add(1)
	r.mu.Unlock()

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
			f.lastSeen.Store(r.coarseNow())
		}
	}()
	return f
}

func (r *Relay) drop(key udpKey, f *udpFlow) {
	r.mu.Lock()
	if cur, ok := r.flows[key]; ok && cur == f {
		delete(r.flows, key)
		r.closeFlow(f)
	}
	r.mu.Unlock()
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
			deadline := now.Add(-r.idle()).UnixNano()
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
		}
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
