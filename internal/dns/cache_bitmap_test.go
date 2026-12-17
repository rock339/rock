package dns

import (
	"net/netip"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestCacheDomainBitmapForIP(t *testing.T) {
	c := NewCache(16)
	now := time.Now()
	ip := netip.MustParseAddr("192.168.60.2")
	other := netip.MustParseAddr("192.168.60.9")

	b1 := make([]uint32, 32)
	b1[0] = 1 << 0
	c.Put("a.example.com", mdns.TypeA, new(mdns.Msg), b1, []netip.Addr{ip}, time.Minute, now)

	b2 := make([]uint32, 32)
	b2[0] = 1 << 3
	c.Put("b.example.com", mdns.TypeA, new(mdns.Msg), b2, []netip.Addr{ip}, time.Minute, now.Add(time.Second))

	b3 := make([]uint32, 32)
	b3[1] = 1 << 5
	c.Put("c.example.com", mdns.TypeA, new(mdns.Msg), b3, []netip.Addr{other}, time.Minute, now.Add(2*time.Second))

	got, ok := c.DomainBitmapForIP(ip)
	if !ok || got != [32]uint32{0: 1 << 3} {
		t.Fatalf("bitmap for %s = %v ok=%v, want latest answer bitmap %v", ip, got, ok, [32]uint32{0: 1 << 3})
	}
	got, ok = c.DomainBitmapForIP(other)
	want3 := [32]uint32{1: 1 << 5}
	if !ok || got != want3 {
		t.Fatalf("bitmap for %s = %v ok=%v, want %v", other, got, ok, want3)
	}
	if _, ok := c.DomainBitmapForIP(netip.MustParseAddr("192.168.60.99")); ok {
		t.Fatalf("unknown IP must not report a bitmap")
	}
	if _, ok := c.DomainBitmapForIP(netip.Addr{}); ok {
		t.Fatalf("invalid IP must not report a bitmap")
	}
}
