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
	Mark       uint32
	Upstreams  map[string]Upstream
	Optimistic time.Duration
	StaleReply uint32
	Log        func(format string, args ...any)
	Now        func() time.Time

	// DialerFor resolves a `via` outbound name (proxy.Router in production).
	DialerFor func(name string) (Dialer, bool)
	// Bootstrap is the direct resolver used for proxied upstream host names.
	Bootstrap *Bootstrap

	// OnQuery receives one record per client query (cache hits included).
	OnQuery func(QueryEvent)

	upstreamMu  sync.RWMutex
	upstreamVia map[string]string
	routingMu   sync.RWMutex
	inflight    sync.Map
	matcherMu   sync.RWMutex
}

// UpstreamSpec is one configured DNS server and the outbound it dials through.
type UpstreamSpec struct {
	Name string
	URL  string
	Via  string
}

// CurrentRouting returns the routing table under the reload lock.
func (h *Handler) CurrentRouting() *Routing {
	h.routingMu.RLock()
	defer h.routingMu.RUnlock()
	return h.Routing
}

// SetRouting swaps the routing table after a reload.
func (h *Handler) SetRouting(r *Routing) {
	h.routingMu.Lock()
	h.Routing = r
	h.routingMu.Unlock()
}

// QueryEvent is an observability record for the API and the DNS log stream.
type QueryEvent struct {
	Name     string        `json:"name"`
	QType    uint16        `json:"qtype"`
	Upstream string        `json:"upstream,omitempty"`
	Client   string        `json:"client,omitempty"`
	TCP      bool          `json:"tcp,omitempty"`
	Cached   bool          `json:"cached,omitempty"`
	Stale    bool          `json:"stale,omitempty"`
	Rejected bool          `json:"rejected,omitempty"`
	Err      string        `json:"error,omitempty"`
	Duration time.Duration `json:"duration_ns"`
	Time     int64         `json:"time"`
}

func (h *Handler) emit(ev QueryEvent, start time.Time) {
	if h.OnQuery == nil {
		return
	}
	ev.Duration = time.Since(start)
	ev.Time = h.now().Unix()
	h.OnQuery(ev)
}

func (h *Handler) lookupUpstream(name string) Upstream {
	h.upstreamMu.RLock()
	defer h.upstreamMu.RUnlock()
	return h.Upstreams[name]
}

// SetUpstreams replaces the upstream set at runtime. Existing names keep
// serving during the swap; failed construction leaves the old set intact.
// `via` definitions survive for names that are still present.
func (h *Handler) SetUpstreams(raw map[string]string) error {
	specs := make([]UpstreamSpec, 0, len(raw))
	for name, url := range raw {
		specs = append(specs, UpstreamSpec{Name: name, URL: url, Via: h.upstreamViaFor(name)})
	}
	return h.SetUpstreamSpecs(specs)
}

// SetUpstreamSpecs replaces the upstream set including per-upstream outbounds.
func (h *Handler) SetUpstreamSpecs(specs []UpstreamSpec) error {
	next := make(map[string]Upstream, len(specs))
	via := make(map[string]string, len(specs))
	for _, s := range specs {
		up, err := h.buildUpstream(s)
		if err != nil {
			for _, u := range next {
				_ = u.Close()
			}
			return err
		}
		next[s.Name] = up
		if s.Via != "" {
			via[s.Name] = s.Via
		}
	}
	h.upstreamMu.Lock()
	old := h.Upstreams
	h.Upstreams = next
	h.upstreamVia = via
	h.upstreamMu.Unlock()
	for _, u := range old {
		_ = u.Close()
	}
	return nil
}

func (h *Handler) upstreamViaFor(name string) string {
	h.upstreamMu.RLock()
	defer h.upstreamMu.RUnlock()
	return h.upstreamVia[name]
}

func (h *Handler) buildUpstream(s UpstreamSpec) (Upstream, error) {
	opts := []UpstreamOption{WithMark(h.Mark)}
	if h.Bootstrap != nil {
		opts = append(opts, WithBootstrap(h.Bootstrap))
	}
	if s.Via != "" {
		if h.DialerFor == nil {
			return nil, fmt.Errorf("dns upstream %q: via %q needs a running outbound router", s.Name, s.Via)
		}
		d, ok := h.DialerFor(s.Via)
		if !ok || d == nil {
			return nil, fmt.Errorf("dns upstream %q: via %q is not a running outbound", s.Name, s.Via)
		}
		opts = append(opts, WithVia(d))
	}
	return NewUpstream(s.Name, s.URL, opts...)
}

// UpstreamSnapshot returns the current upstream names.
func (h *Handler) UpstreamSnapshot() []string {
	h.upstreamMu.RLock()
	defer h.upstreamMu.RUnlock()
	out := make([]string, 0, len(h.Upstreams))
	for n := range h.Upstreams {
		out = append(out, n)
	}
	return out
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
	if h.CurrentRouting() == nil || h.Cache == nil {
		return nil
	}
	start := time.Now()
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
	base := QueryEvent{Name: qname, QType: q.Qtype, TCP: tcp}
	if h.OnQuery != nil {
		base.Client = client.String()
	}
	if hit, ok := h.Cache.GetForClient(qname, q.Qtype, h.now(), optimistic, staleReply, req.Id, responseSize(req, tcp)); ok {
		if hit.Stale && !h.Cache.Refreshing(qname, q.Qtype) {
			go h.refresh(qname, q.Qtype, dst, client)
		}
		base.Cached, base.Stale = true, hit.Stale
		h.emit(base, start)
		if hit.Wire != nil {
			return hit.Wire
		}
		return pack(hit.Msg, req, tcp)
	}

	resp, ttl, upstream, err := h.resolve(req, qname, q.Qtype, dst)
	if err != nil {
		base.Err = err.Error()
		h.emit(base, start)
		return packError(req, tcp, mdns.RcodeServerFailure)
	}
	if resp == nil {
		base.Rejected = true
		h.emit(base, start)
		return packError(req, tcp, mdns.RcodeRefused)
	}
	resp.Id = req.Id
	h.store(qname, q.Qtype, resp, ttl)
	base.Upstream = upstream
	h.emit(base, start)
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
	resp, ttl, _, err := h.resolve(req, qname, qtype, dst)
	if err != nil || resp == nil {
		return
	}
	h.store(qname, qtype, resp, ttl)
}

func (h *Handler) resolve(req *mdns.Msg, qname string, qtype uint16, dst netip.AddrPort) (*mdns.Msg, time.Duration, string, error) {
	return h.resolveCtx(context.Background(), req, qname, qtype, dst)
}

// Query performs one request through the routing table without caching or
// transparent-destination semantics. It backs POST /api/v1/dns/query.
func (h *Handler) Query(ctx context.Context, req *mdns.Msg) (*mdns.Msg, string, error) {
	if len(req.Question) == 0 {
		return nil, "", fmt.Errorf("dns query has no question")
	}
	start := time.Now()
	q := req.Question[0]
	resp, _, upstream, err := h.resolveCtx(ctx, req, normalizeName(q.Name), q.Qtype, netip.AddrPort{})
	ev := QueryEvent{Name: normalizeName(q.Name), QType: q.Qtype, Upstream: upstream}
	if err != nil {
		ev.Err = err.Error()
	}
	if resp == nil && err == nil {
		ev.Rejected = true
	}
	h.emit(ev, start)
	return resp, upstream, err
}

// QueryUpstream bypasses request routing for an explicitly named upstream but
// still applies response routing, so the API can test one server.
func (h *Handler) QueryUpstream(ctx context.Context, req *mdns.Msg, name string) (*mdns.Msg, string, error) {
	if len(req.Question) == 0 {
		return nil, "", fmt.Errorf("dns query has no question")
	}
	start := time.Now()
	up := h.lookupUpstream(name)
	if up == nil {
		return nil, name, fmt.Errorf("dns upstream %q is not defined", name)
	}
	q := req.Question[0]
	resp, err := up.Exchange(ctx, req)
	if err != nil {
		h.emit(QueryEvent{Name: normalizeName(q.Name), QType: q.Qtype, Upstream: name, Err: err.Error()}, start)
		return nil, name, err
	}
	switch next := h.CurrentRouting().PickResponse(normalizeName(q.Name), q.Qtype, name, answerIPs(resp)); next {
	case "reject":
		h.emit(QueryEvent{Name: normalizeName(q.Name), QType: q.Qtype, Upstream: name, Rejected: true}, start)
		return nil, name, nil
	case "accept", name:
		h.emit(QueryEvent{Name: normalizeName(q.Name), QType: q.Qtype, Upstream: name}, start)
		return resp, name, nil
	default:
		nup := h.lookupUpstream(next)
		if nup == nil {
			return nil, name, fmt.Errorf("dns response upstream %q is not defined", next)
		}
		resp, err = nup.Exchange(ctx, req)
		if err != nil {
			h.emit(QueryEvent{Name: normalizeName(q.Name), QType: q.Qtype, Upstream: next, Err: err.Error()}, start)
			return nil, next, err
		}
		h.emit(QueryEvent{Name: normalizeName(q.Name), QType: q.Qtype, Upstream: next}, start)
		return resp, next, nil
	}
}

func (h *Handler) resolveCtx(ctx context.Context, req *mdns.Msg, qname string, qtype uint16, dst netip.AddrPort) (*mdns.Msg, time.Duration, string, error) {
	routing := h.CurrentRouting()
	if routing == nil {
		return nil, 0, "", fmt.Errorf("dns routing is not configured")
	}
	pick := routing.PickRequest(qname, qtype)
	if pick == "reject" {
		return nil, 0, "reject", nil
	}
	var up Upstream
	if pick == "asis" {
		if !dst.IsValid() || dst.Port() == 0 {
			return nil, 0, pick, fmt.Errorf("asis without a destination (dns.listen needs an explicit upstream fallback)")
		}
		up = asisUpstream(dst.String(), h.Mark)
	} else {
		up = h.lookupUpstream(pick)
		if up == nil {
			return nil, 0, pick, fmt.Errorf("dns upstream %q is not defined", pick)
		}
	}
	resp, err := up.Exchange(ctx, req)
	if err != nil {
		return nil, 0, up.Name(), err
	}
	// Response routing, bounded to avoid loops.
	for i := 0; i < 3; i++ {
		answers := answerIPs(resp)
		next := routing.PickResponse(qname, qtype, up.Name(), answers)
		switch next {
		case "accept":
			return resp, minTTL(resp), up.Name(), nil
		case "reject":
			return nil, 0, "reject", nil
		case up.Name():
			return resp, minTTL(resp), up.Name(), nil
		default:
			nup := h.lookupUpstream(next)
			if nup == nil {
				return nil, 0, up.Name(), fmt.Errorf("dns response upstream %q is not defined", next)
			}
			resp, err = nup.Exchange(ctx, req)
			if err != nil {
				return nil, 0, nup.Name(), err
			}
			up = nup
		}
	}
	return resp, minTTL(resp), up.Name(), nil
}

func (h *Handler) store(qname string, qtype uint16, msg *mdns.Msg, ttl time.Duration) {
	ips := answerIPs(msg)
	var bitmap []uint32
	h.matcherMu.RLock()
	matcher := h.Matcher
	h.matcherMu.RUnlock()
	if matcher != nil {
		arr := matcher.BitmapArray(qname)
		bitmap = arr[:]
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

func responseSize(req *mdns.Msg, tcp bool) int {
	size := 512
	if tcp {
		return 65535
	}
	if opt := req.IsEdns0(); opt != nil {
		if s := int(opt.UDPSize()); s > size {
			size = s
		}
	}
	return size
}

func pack(msg *mdns.Msg, req *mdns.Msg, tcp bool) []byte {
	msg.Truncate(responseSize(req, tcp))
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
	defer func() { _ = conn.Close() }()
	for {
		// Bound idle/slow clients so an accepted connection cannot pin a
		// goroutine forever.
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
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
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		out := []byte{byte(len(resp) >> 8), byte(len(resp))}
		out = append(out, resp...)
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}
