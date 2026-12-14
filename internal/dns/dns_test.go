package dns

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/domain"
)

func startUpstream(t *testing.T, ip string) (addr string, count *atomic.Int32, closeFn func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	count = &atomic.Int32{}
	srv := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) {
		count.Add(1)
		m := new(mdns.Msg)
		m.SetReply(req)
		for _, q := range req.Question {
			if q.Qtype == mdns.TypeA {
				rr, _ := mdns.NewRR(q.Name + " 60 IN A " + ip)
				m.Answer = append(m.Answer, rr)
			}
		}
		_ = w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	return pc.LocalAddr().String(), count, func() { srv.Shutdown() }
}

func cfgFor(upstreamAddr, extraRouting string) *config.Config {
	src := `
dns {
  upstream { up: 'udp://` + upstreamAddr + `' }
  routing {
    request {
      ` + extraRouting + `
      fallback: up
    }
  }
}
routing { fallback: direct }
`
	f, err := config.Parse("t.conf", []byte(src))
	if err != nil {
		panic(err)
	}
	c, err := config.Decode([]*config.File{f})
	if err != nil {
		panic(err)
	}
	return c
}

func TestHandleAndCache(t *testing.T) {
	addr, count, closeUp := startUpstream(t, "1.2.3.4")
	defer closeUp()
	cfg := cfgFor(addr, "")
	up, err := NewUpstream("up", cfg.DNS.Upstreams["up"])
	if err != nil {
		t.Fatal(err)
	}
	rt, err := BuildRouting(cfg, map[string]bool{"up": true})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{Routing: rt, Cache: NewCache(8), Upstreams: map[string]Upstream{"up": up}}

	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	wire, _ := req.Pack()
	respWire := h.Handle(wire, netip.MustParseAddrPort("192.168.1.10:5555"), netip.MustParseAddrPort("192.168.1.1:53"), false)
	if respWire == nil {
		t.Fatal("no response")
	}
	resp := new(mdns.Msg)
	if err := resp.Unpack(respWire); err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "1.2.3.4" {
		t.Fatalf("answer = %+v", resp.Answer)
	}
	if count.Load() != 1 {
		t.Fatalf("upstream calls = %d", count.Load())
	}
	closeUp() // cache must answer now
	respWire = h.Handle(wire, netip.MustParseAddrPort("192.168.1.10:5555"), netip.MustParseAddrPort("192.168.1.1:53"), false)
	if respWire == nil {
		t.Fatal("cached response missing")
	}
	if count.Load() != 1 {
		t.Fatalf("upstream called again: %d", count.Load())
	}
}

func TestRoutingRequestResponse(t *testing.T) {
	cfg := cfgFor("127.0.0.1:1", "qname(suffix: cn.example) -> up\n qtype(https) -> reject")
	rt, err := BuildRouting(cfg, map[string]bool{"up": true})
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.PickRequest("www.cn.example", mdns.TypeA); got != "up" {
		t.Errorf("suffix pick = %q", got)
	}
	if got := rt.PickRequest("x.other", mdns.TypeHTTPS); got != "reject" {
		t.Errorf("qtype pick = %q", got)
	}
	if got := rt.PickRequest("x.other", mdns.TypeA); got != "up" {
		t.Errorf("fallback = %q", got)
	}
}

func TestCacheStaleAndTTL(t *testing.T) {
	c := NewCache(4)
	now := time.Unix(1000, 0)
	m := new(mdns.Msg)
	m.SetQuestion("a.test.", mdns.TypeA)
	rr, _ := mdns.NewRR("a.test. 60 IN A 1.2.3.4")
	m.Answer = append(m.Answer, rr)
	c.Put("a.test", mdns.TypeA, m, nil, []netip.Addr{netip.MustParseAddr("1.2.3.4")}, 60*time.Second, now)

	got, stale, ok := c.Get("a.test", mdns.TypeA, now.Add(30*time.Second), time.Minute, 30)
	if !ok || stale || got.Answer[0].Header().Ttl != 30 {
		t.Fatalf("fresh: ok=%v stale=%v ttl=%d", ok, stale, got.Answer[0].Header().Ttl)
	}
	got, stale, ok = c.Get("a.test", mdns.TypeA, now.Add(90*time.Second), time.Minute, 30)
	if !ok || !stale {
		t.Fatalf("stale: ok=%v stale=%v", ok, stale)
	}
	if got.Answer[0].Header().Ttl != 30 {
		t.Fatalf("stale ttl = %d", got.Answer[0].Header().Ttl)
	}
	if _, _, ok := c.Get("a.test", mdns.TypeA, now.Add(5*time.Minute), time.Minute, 30); ok {
		t.Fatal("entry should be expired")
	}
}

type recordingProjector struct {
	ips     []netip.Addr
	bitmaps [][32]uint32
}

func (p *recordingProjector) UpdateDomainBitmap(ip netip.Addr, b [32]uint32) error {
	p.ips = append(p.ips, ip)
	p.bitmaps = append(p.bitmaps, b)
	return nil
}

func TestDomainBitmapProjection(t *testing.T) {
	addr, _, closeUp := startUpstream(t, "5.6.7.8")
	defer closeUp()
	cfgSrc := `
dns {
  upstream { up: 'udp://` + addr + `' }
  routing { request { fallback: up } }
}
outbound { socks: 'socks5://127.0.0.1:1080' }
group { proxy { members: [socks]
  policy: select } }
routing {
  domain(suffix: example.com) -> proxy
  fallback: direct
}
`
	f, err := config.Parse("t.conf", []byte(cfgSrc))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode([]*config.File{f})
	if err != nil {
		t.Fatal(err)
	}
	art, err := compiler.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := domain.Build(art.Domains)
	if err != nil {
		t.Fatal(err)
	}
	proj := &recordingProjector{}
	up, _ := NewUpstream("up", cfg.DNS.Upstreams["up"])
	rt, _ := BuildRouting(cfg, map[string]bool{"up": true})
	h := &Handler{Routing: rt, Cache: NewCache(8), Matcher: matcher, Projector: proj, Upstreams: map[string]Upstream{"up": up}}

	req := new(mdns.Msg)
	req.SetQuestion("www.example.com.", mdns.TypeA)
	wire, _ := req.Pack()
	if out := h.Handle(wire, netip.MustParseAddrPort("10.0.0.2:1234"), netip.MustParseAddrPort("10.0.0.1:53"), false); out == nil {
		t.Fatal("no response")
	}
	if len(proj.ips) != 1 || proj.ips[0].String() != "5.6.7.8" {
		t.Fatalf("projected ips = %v", proj.ips)
	}
	if proj.bitmaps[0][0]&1 == 0 {
		t.Fatalf("bitmap = %032b, want bit 0", proj.bitmaps[0][0])
	}
}

// TestReprojectRecomputesBitmaps proves that a matcher swap is followed by a
// recomputation. Reusing the cached bitmap would keep bit 0 set for a name the
// new rule set no longer matches.
func TestReprojectRecomputesBitmaps(t *testing.T) {
	addr, _, closeUp := startUpstream(t, "5.6.7.8")
	defer closeUp()
	build := func(rule string) (*domain.Matcher, *config.Config) {
		src := `
dns {
  upstream { up: 'udp://` + addr + `' }
  routing { request { fallback: up } }
}
outbound { socks: 'socks5://127.0.0.1:1080' }
group { proxy { members: [socks]
  policy: select } }
routing {
  ` + rule + `
  fallback: direct
}
`
		f, err := config.Parse("t.conf", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Decode([]*config.File{f})
		if err != nil {
			t.Fatal(err)
		}
		art, err := compiler.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		m, err := domain.Build(art.Domains)
		if err != nil {
			t.Fatal(err)
		}
		return m, cfg
	}

	oldMatcher, cfg := build("domain(suffix: example.com) -> proxy")
	proj := &recordingProjector{}
	up, _ := NewUpstream("up", cfg.DNS.Upstreams["up"])
	rt, _ := BuildRouting(cfg, map[string]bool{"up": true})
	h := &Handler{Routing: rt, Cache: NewCache(8), Matcher: oldMatcher, Projector: proj, Upstreams: map[string]Upstream{"up": up}}

	req := new(mdns.Msg)
	req.SetQuestion("www.example.com.", mdns.TypeA)
	wire, _ := req.Pack()
	if out := h.Handle(wire, netip.MustParseAddrPort("10.0.0.2:1234"), netip.MustParseAddrPort("10.0.0.1:53"), false); out == nil {
		t.Fatal("no response")
	}
	if len(proj.bitmaps) != 1 || proj.bitmaps[0][0]&1 == 0 {
		t.Fatalf("initial bitmap = %+v, want bit 0", proj.bitmaps)
	}

	newMatcher, _ := build("domain(suffix: other.example) -> proxy")
	want := newMatcher.Bitmap("www.example.com")
	if len(want) != 32 || want[0]&1 != 0 {
		t.Fatalf("new matcher bitmap = %032b, fixture must not match example.com", want)
	}
	h.SetMatcher(newMatcher)
	h.Reproject()

	if len(proj.bitmaps) != 2 {
		t.Fatalf("projections = %d, want 2", len(proj.bitmaps))
	}
	var got [32]uint32
	copy(got[:], want)
	if proj.bitmaps[1] != got {
		t.Errorf("reprojected bitmap = %032b, want %032b", proj.bitmaps[1], got)
	}
	entries := h.Cache.Entries()
	if len(entries) != 1 || len(entries[0].Bitmap) != 32 || entries[0].Bitmap[0]&1 != 0 {
		t.Errorf("cached bitmap not refreshed: %+v", entries)
	}
}

func TestRejectResponse(t *testing.T) {
	cfg := cfgFor("127.0.0.1:1", "")
	rt, _ := BuildRouting(cfg, map[string]bool{"up": true})
	h := &Handler{Routing: rt, Cache: NewCache(4), Upstreams: map[string]Upstream{"up": &fakeReject{}}}
	req := new(mdns.Msg)
	req.SetQuestion("ads.test.", mdns.TypeA)
	wire, _ := req.Pack()
	out := h.Handle(wire, netip.AddrPort{}, netip.AddrPort{}, false)
	resp := new(mdns.Msg)
	_ = resp.Unpack(out)
	if resp.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("rcode = %d", resp.Rcode)
	}
}

type fakeReject struct{}

func (fakeReject) Name() string { return "up" }
func (fakeReject) Exchange(ctx context.Context, m *mdns.Msg) (*mdns.Msg, error) {
	return nil, context.DeadlineExceeded
}
func (fakeReject) Close() error { return nil }
