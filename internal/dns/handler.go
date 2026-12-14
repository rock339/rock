package dns

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/domain"
)

// Projector writes the domain bitmap for an answer IP into the datapath.
type Projector interface {
	UpdateDomainBitmap(ip netip.Addr, bitmap [32]uint32) error
}

type Handler struct {
	Routing    *Routing
	Cache      *Cache
	Matcher    *domain.Matcher
	Projector  Projector
	Upstreams  map[string]Upstream
	Optimistic time.Duration
	StaleReply uint32
	Log        func(format string, args ...any)
	Now        func() time.Time

	inflight  sync.Map
	matcherMu sync.RWMutex
}

func (h *Handler) SetMatcher(m *domain.Matcher) {
	h.matcherMu.Lock()
	h.Matcher = m
	h.matcherMu.Unlock()
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handler) logf(format string, args ...any) {
	if h.Log != nil {
		h.Log(format, args...)
	}
}

// Handle processes one query and returns the wire response. dst is the
// original destination (used by `asis`).
func (h *Handler) Handle(payload []byte, client, dst netip.AddrPort, tcp bool) []byte {
	if h.Routing == nil || h.Cache == nil {
		return nil
	}
	req := new(mdns.Msg)
	if err := req.Unpack(payload); err != nil || len(req.Question) == 0 {
		return nil
	}
	q := req.Question[0]
	qname := normalizeName(q.Name)

	optimistic := h.Optimistic
	if optimistic == 0 {
		optimistic = 60 * time.Second
	}
	staleReply := h.StaleReply
	if staleReply == 0 {
		staleReply = 30
	}
	if msg, stale, ok := h.Cache.Get(qname, q.Qtype, h.now(), optimistic, staleReply); ok {
		msg.Id = req.Id
		if stale && !h.Cache.Refreshing(qname, q.Qtype) {
			go h.refresh(qname, q.Qtype, dst, client)
		}
		return pack(msg, req, tcp)
	}

	resp, ttl, err := h.resolve(req, qname, q.Qtype, dst)
	if err != nil {
		return packError(req, tcp, mdns.RcodeServerFailure)
	}
	if resp == nil {
		return packError(req, tcp, mdns.RcodeRefused)
	}
	resp.Id = req.Id
	h.store(qname, q.Qtype, resp, ttl)
	return pack(resp, req, tcp)
}

func (h *Handler) refresh(qname string, qtype uint16, dst netip.AddrPort, client netip.AddrPort) {
	key := qname + "|" + fmt.Sprint(qtype)
	if _, loaded := h.inflight.LoadOrStore(key, struct{}{}); loaded {
		return
	}
	defer h.inflight.Delete(key)
	h.Cache.MarkRefreshing(qname, qtype, true)
	defer h.Cache.MarkRefreshing(qname, qtype, false)

	req := new(mdns.Msg)
	req.SetQuestion(mdns.Fqdn(qname), qtype)
	resp, ttl, err := h.resolve(req, qname, qtype, dst)
	if err != nil || resp == nil {
		return
	}
	h.store(qname, qtype, resp, ttl)
}

func (h *Handler) resolve(req *mdns.Msg, qname string, qtype uint16, dst netip.AddrPort) (*mdns.Msg, time.Duration, error) {
	pick := h.Routing.PickRequest(qname, qtype)
	if pick == "reject" {
		return nil, 0, nil
	}
	var up Upstream
	if pick == "asis" {
		if !dst.IsValid() || dst.Port() == 0 {
			return nil, 0, fmt.Errorf("asis without a destination")
		}
		up = asisUpstream(dst.String())
	} else {
		up = h.Upstreams[pick]
		if up == nil {
			return nil, 0, fmt.Errorf("dns upstream %q is not defined", pick)
		}
	}
	resp, err := up.Exchange(context.Background(), req)
	if err != nil {
		return nil, 0, err
	}
	// Response routing, bounded to avoid loops.
	for i := 0; i < 3; i++ {
		answers := answerIPs(resp)
		next := h.Routing.PickResponse(qname, qtype, up.Name(), answers)
		switch next {
		case "accept":
			return resp, minTTL(resp), nil
		case "reject":
			return nil, 0, nil
		case up.Name():
			return resp, minTTL(resp), nil
		default:
			nup := h.Upstreams[next]
			if nup == nil {
				return nil, 0, fmt.Errorf("dns response upstream %q is not defined", next)
			}
			resp, err = nup.Exchange(context.Background(), req)
			if err != nil {
				return nil, 0, err
			}
			up = nup
		}
	}
	return resp, minTTL(resp), nil
}

func (h *Handler) store(qname string, qtype uint16, msg *mdns.Msg, ttl time.Duration) {
	ips := answerIPs(msg)
	var bitmap []uint32
	h.matcherMu.RLock()
	matcher := h.Matcher
	h.matcherMu.RUnlock()
	if matcher != nil {
		bitmap = matcher.Bitmap(qname)
	}
	h.Cache.Put(qname, qtype, msg, bitmap, ips, ttl, h.now())
	if h.Projector != nil && len(bitmap) == 32 {
		var arr [32]uint32
		copy(arr[:], bitmap)
		for _, ip := range ips {
			if err := h.Projector.UpdateDomainBitmap(ip, arr); err != nil {
				h.logf("project bitmap for %s: %v", ip, err)
			}
		}
	}
}

// Reproject pushes the whole cache into the datapath; called after reload.
func (h *Handler) Reproject() {
	if h.Projector == nil || h.Cache == nil {
		return
	}
	for _, e := range h.Cache.Snapshot() {
		if len(e.Bitmap) != 32 {
			continue
		}
		var arr [32]uint32
		copy(arr[:], e.Bitmap)
		for _, ip := range e.IPs {
			_ = h.Projector.UpdateDomainBitmap(ip, arr)
		}
	}
}

func minTTL(msg *mdns.Msg) time.Duration {
	min := uint32(0)
	for _, rr := range msg.Answer {
		if rr.Header().Rrtype == mdns.TypeOPT {
			continue
		}
		if min == 0 || rr.Header().Ttl < min {
			min = rr.Header().Ttl
		}
	}
	if min == 0 {
		min = 10
	}
	return time.Duration(min) * time.Second
}

func answerIPs(msg *mdns.Msg) []netip.Addr {
	var out []netip.Addr
	for _, rr := range msg.Answer {
		switch v := rr.(type) {
		case *mdns.A:
			if ip, ok := netip.AddrFromSlice(v.A); ok {
				out = append(out, ip)
			}
		case *mdns.AAAA:
			if ip, ok := netip.AddrFromSlice(v.AAAA); ok {
				out = append(out, ip)
			}
		}
	}
	return out
}

func normalizeName(s string) string {
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

func pack(msg *mdns.Msg, req *mdns.Msg, tcp bool) []byte {
	size := 512
	if tcp {
		size = 65535
	} else if opt := req.IsEdns0(); opt != nil {
		if s := int(opt.UDPSize()); s > size {
			size = s
		}
	}
	msg.Truncate(size)
	wire, err := msg.Pack()
	if err != nil {
		return nil
	}
	return wire
}

func packError(req *mdns.Msg, tcp bool, rcode int) []byte {
	out := new(mdns.Msg)
	out.SetRcode(req, rcode)
	return pack(out, req, tcp)
}

// HandleUDP adapts Handle for the UDP relay.
func (h *Handler) HandleUDP(payload []byte, client, dst netip.AddrPort) []byte {
	return h.Handle(payload, client, dst, false)
}

// HandleTCP serves length-prefixed DNS over one accepted TCP connection.
func (h *Handler) HandleTCP(ctx context.Context, conn net.Conn, client, dst netip.AddrPort) {
	defer conn.Close()
	for {
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return
		}
		n := int(l[0])<<8 | int(l[1])
		if n == 0 || n > 65535 {
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return
		}
		resp := h.Handle(buf, client, dst, true)
		if resp == nil {
			return
		}
		if len(resp) > 65535 {
			return
		}
		out := []byte{byte(len(resp) >> 8), byte(len(resp))}
		out = append(out, resp...)
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}
