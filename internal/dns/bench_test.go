package dns

import (
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/domain"
)

func benchDNSHandler(b *testing.B) (*Handler, []byte) {
	b.Helper()
	cfg := cfgFor("127.0.0.1:1", "")
	rt, err := BuildRouting(cfg, map[string]bool{"up": true})
	if err != nil {
		b.Fatal(err)
	}
	m, err := domain.Build([]compiler.DomainSet{{
		RuleIndex: 0,
		Patterns:  []compiler.DomainPattern{{Kind: "suffix", Value: "example.com"}},
	}})
	if err != nil {
		b.Fatal(err)
	}
	h := &Handler{Routing: rt, Cache: NewCache(64), Matcher: m}
	req := new(mdns.Msg)
	req.SetQuestion("www.example.com.", mdns.TypeA)
	resp := new(mdns.Msg)
	resp.SetReply(req)
	rr, err := mdns.NewRR("www.example.com. 60 IN A 192.0.2.10")
	if err != nil {
		b.Fatal(err)
	}
	resp.Answer = append(resp.Answer, rr)
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	h.Cache.Put("www.example.com", mdns.TypeA, resp, m.Bitmap("www.example.com"), ips, time.Hour, time.Now())
	wire, err := req.Pack()
	if err != nil {
		b.Fatal(err)
	}
	return h, wire
}

func BenchmarkHandleUDPCacheHit(b *testing.B) {
	h, wire := benchDNSHandler(b)
	client := netip.MustParseAddrPort("192.168.1.10:53000")
	dst := netip.MustParseAddrPort("223.5.5.5:53")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if resp := h.HandleUDP(wire, client, dst); len(resp) == 0 {
			b.Fatal("empty response")
		}
	}
}
