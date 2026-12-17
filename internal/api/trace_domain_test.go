package api

import (
	"net/http"
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/dns"
)

func TestTraceWithDomainBitmap(t *testing.T) {
	art := compileSource(t, `
routing {
  domain(suffix: example.com) -> block
  dip(172.16.0.0/12) -> direct
  fallback: direct
}
`)
	cache := dns.NewCache(16)
	h := &dns.Handler{Cache: cache}
	e := newEnv(t, func(o *Options) {
		o.Artifact = func() *compiler.Artifact { return art }
		o.DNS = h
	})
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")

	idx := art.Domains[0].RuleIndex
	bitmap := make([]uint32, 32)
	bitmap[idx/32] |= uint32(1) << (uint(idx) % 32)
	cachedIP := netip.MustParseAddr("10.1.2.3")
	cache.Put("www.example.com", mdns.TypeA, new(mdns.Msg), bitmap, []netip.Addr{cachedIP}, time.Minute, time.Now())

	// 1. Live cache provides the projected bitmap for dip: the leading
	// domain() rule wins even though no dip() rule matches 10.1.2.3.
	resp, body := e.authed(http.MethodPost, "/api/v1/routing/trace", map[string]any{
		"sip": "192.168.1.5", "dip": "10.1.2.3", "dport": 8081, "proto": "tcp",
	})
	if resp.StatusCode != 200 || body["outbound"] != "block" || body["matched"] != true ||
		body["unknown"] != false || body["domain_source"] != "cache" || int(body["set_index"].(float64)) != idx {
		t.Fatalf("cache trace = %d %v", resp.StatusCode, body)
	}
	bits, ok := body["domain_bits"].([]any)
	if !ok || len(bits) != 1 || int(bits[0].(float64)) != idx {
		t.Fatalf("cache domain_bits = %v, want [%d]", body["domain_bits"], idx)
	}

	// 2. Explicit domain simulates a DNS answer for an IP that is not cached.
	resp, body = e.authed(http.MethodPost, "/api/v1/routing/trace", map[string]any{
		"sip": "192.168.1.5", "dip": "10.9.9.9", "dport": 8081, "proto": "tcp", "domain": "www.example.com",
	})
	if resp.StatusCode != 200 || body["outbound"] != "block" || body["domain_source"] != "request" {
		t.Fatalf("request trace = %d %v", resp.StatusCode, body)
	}
	// A non-matching simulated domain leaves the domain rule false.
	resp, body = e.authed(http.MethodPost, "/api/v1/routing/trace", map[string]any{
		"sip": "192.168.1.5", "dip": "172.16.1.1", "dport": 8081, "proto": "tcp", "domain": "other.test",
	})
	if resp.StatusCode != 200 || body["outbound"] != "direct" || body["domain_source"] != "request" {
		t.Fatalf("non-matching request trace = %d %v", resp.StatusCode, body)
	}

	// 3. No cache entry and no domain: zero bitmap, so evaluation proceeds to
	// the next rule instead of returning unknown.
	resp, body = e.authed(http.MethodPost, "/api/v1/routing/trace", map[string]any{
		"sip": "192.168.1.5", "dip": "172.16.1.1", "dport": 8081, "proto": "tcp",
	})
	if resp.StatusCode != 200 || body["outbound"] != "direct" || body["unknown"] != false || body["domain_source"] != "none" {
		t.Fatalf("cache-miss trace = %d %v", resp.StatusCode, body)
	}
	if got, ok := body["domain_bits"].([]any); !ok || len(got) != 0 {
		t.Fatalf("cache-miss domain_bits = %v, want []", body["domain_bits"])
	}
}
