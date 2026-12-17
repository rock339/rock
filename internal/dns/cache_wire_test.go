package dns

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func mustRR(t *testing.T, s string) mdns.RR {
	t.Helper()
	rr, err := mdns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func TestCacheWireTemplateMatchesLegacy(t *testing.T) {
	c := NewCache(16)
	base := time.Unix(1700000000, 0)
	req := new(mdns.Msg)
	req.SetQuestion("www.example.com.", mdns.TypeA)
	req.SetEdns0(1232, false)
	req.Id = 0x1234

	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Id = 0
	resp.Answer = append(resp.Answer,
		mustRR(t, "www.example.com. 300 IN CNAME edge.example.com."),
		mustRR(t, "edge.example.com. 120 IN A 192.0.2.7"),
		mustRR(t, "edge.example.com. 120 IN A 192.0.2.8"),
	)
	resp.Ns = append(resp.Ns, mustRR(t, "example.com. 600 IN NS ns1.example.com."))
	resp.Extra = append(resp.Extra, mustRR(t, "ns1.example.com. 600 IN A 192.0.2.53"))
	resp.SetEdns0(1232, false)

	c.Put("www.example.com", mdns.TypeA, resp, nil, nil, 2*time.Minute, base)

	fresh := base.Add(10 * time.Second)
	hit, ok := c.GetForClient("www.example.com", mdns.TypeA, fresh, time.Minute, 30, 0xabcd, responseSize(req, false))
	if !ok || hit.Stale || hit.Wire == nil {
		t.Fatalf("fresh hit = %+v ok=%v", hit, ok)
	}
	if got := binary.BigEndian.Uint16(hit.Wire[0:2]); got != 0xabcd {
		t.Fatalf("wire id = %#x", got)
	}
	legacyMsg, stale, ok := c.Get("www.example.com", mdns.TypeA, fresh, time.Minute, 30)
	if !ok || stale {
		t.Fatalf("legacy get ok=%v stale=%v", ok, stale)
	}
	legacyMsg.Id = 0xabcd
	legacy := pack(legacyMsg, req, false)
	if !bytes.Equal(hit.Wire, legacy) {
		t.Fatalf("fresh wire differs from legacy pack:\nfast=%x\nslow=%x", hit.Wire, legacy)
	}
	// The entry TTL is capped by the answer minimum (120s), so 10s later every
	// record shows min(orig, 110).
	var parsed mdns.Msg
	if err := parsed.Unpack(hit.Wire); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Answer) != 3 || parsed.Answer[0].Header().Ttl != 110 || parsed.Answer[1].Header().Ttl != 110 {
		t.Fatalf("fresh TTLs = %+v", parsed.Answer)
	}

	staleAt := base.Add(2*time.Minute + 5*time.Second)
	hit, ok = c.GetForClient("www.example.com", mdns.TypeA, staleAt, time.Minute, 30, 0x0001, responseSize(req, false))
	if !ok || !hit.Stale || hit.Wire == nil {
		t.Fatalf("stale hit = %+v ok=%v", hit, ok)
	}
	legacyMsg, stale, ok = c.Get("www.example.com", mdns.TypeA, staleAt, time.Minute, 30)
	if !ok || !stale {
		t.Fatalf("legacy stale ok=%v stale=%v", ok, stale)
	}
	legacyMsg.Id = 0x0001
	legacy = pack(legacyMsg, req, false)
	if !bytes.Equal(hit.Wire, legacy) {
		t.Fatalf("stale wire differs from legacy pack")
	}
	var parsedStale mdns.Msg
	if err := parsedStale.Unpack(hit.Wire); err != nil {
		t.Fatal(err)
	}
	if parsedStale.Answer[0].Header().Ttl != 30 {
		t.Fatalf("stale TTL = %d, want 30", parsedStale.Answer[0].Header().Ttl)
	}

	expired := base.Add(3*time.Minute + 30*time.Second)
	if _, ok := c.GetForClient("www.example.com", mdns.TypeA, expired, time.Minute, 30, 1, 512); ok {
		t.Fatal("expired entry must miss")
	}
}

func TestCacheWireTemplateOversizeFallsBack(t *testing.T) {
	c := NewCache(16)
	base := time.Unix(1700000000, 0)
	req := new(mdns.Msg)
	req.SetQuestion("big.example.com.", mdns.TypeA)
	req.Id = 7
	resp := new(mdns.Msg)
	resp.SetReply(req)
	resp.Id = 0
	for i := 0; i < 60; i++ {
		rr := mustRR(t, "big.example.com. 60 IN A 192.0.2.1")
		rr.Header().Ttl = uint32(60 + i)
		resp.Answer = append(resp.Answer, rr)
	}
	c.Put("big.example.com", mdns.TypeA, resp, nil, nil, time.Minute, base)

	// Plain UDP (512) is too small for the template: fall back to the legacy
	// copy+truncate path.
	hit, ok := c.GetForClient("big.example.com", mdns.TypeA, base, time.Minute, 30, 9, responseSize(req, false))
	if !ok || hit.Wire != nil || hit.Msg == nil {
		t.Fatalf("512 hit = %+v ok=%v, want fallback Msg", hit, ok)
	}
	out := pack(hit.Msg, req, false)
	var parsed mdns.Msg
	if err := parsed.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if !parsed.Truncated || len(out) > 512 {
		t.Fatalf("truncated fallback len=%d truncated=%v", len(out), parsed.Truncated)
	}

	// EDNS with a large buffer can use the template directly.
	req.SetEdns0(4096, false)
	hit, ok = c.GetForClient("big.example.com", mdns.TypeA, base, time.Minute, 30, 9, responseSize(req, false))
	if !ok || hit.Wire == nil || len(hit.Wire) <= 512 {
		t.Fatalf("edns hit = %+v ok=%v", hit, ok)
	}
	var parsedEDNS mdns.Msg
	if err := parsedEDNS.Unpack(hit.Wire); err != nil {
		t.Fatal(err)
	}
	if len(parsedEDNS.Answer) != 60 || parsedEDNS.Truncated {
		t.Fatalf("edns answers=%d truncated=%v", len(parsedEDNS.Answer), parsedEDNS.Truncated)
	}
}
