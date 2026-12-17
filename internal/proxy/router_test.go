package proxy

import (
	"net/netip"
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

func build(t *testing.T, src string) (*Router, *compiler.Artifact) {
	t.Helper()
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
	r, err := BuildRouter(cfg, art, 0)
	if err != nil {
		t.Fatal(err)
	}
	return r, art
}

func TestRouterDirectOutboundUsesCompiledID(t *testing.T) {
	r, art := build(t, `
outbound {
  socks: 'socks5://127.0.0.1:1080'
}
routing {
  dport(443) -> socks
  fallback: direct
}
`)
	defer func() { _ = r.Close() }()

	id := art.Outbounds["socks"]
	if _, ok := r.Current().byID[id]; !ok {
		t.Fatalf("outbound %q id %d is not registered in byID", "socks", id)
	}
	client := netip.MustParseAddrPort("192.168.1.10:33333")
	dst := netip.MustParseAddrPort("1.1.1.1:443")
	for _, proto := range []uint8{ebpfabi.L4ProtoTCP, ebpfabi.WireProtoTCP} {
		d, _, err := r.Resolve(client, dst, proto)
		if err != nil {
			t.Fatalf("proto %d: %v", proto, err)
		}
		if d.Name() != "socks5://127.0.0.1:1080" {
			t.Fatalf("proto %d: dialer = %q", proto, d.Name())
		}
	}
}

type fakeDecisionSource struct {
	id        uint8
	found     bool
	err       error
	lastProto uint8
	calls     int
}

func (f *fakeDecisionSource) LookupDecision(_, _ netip.AddrPort, proto uint8) (uint8, uint32, bool, error) {
	f.calls++
	f.lastProto = proto
	return f.id, 0, f.found, f.err
}

func TestRouterL4ProtocolUsesABIMask(t *testing.T) {
	r, _ := build(t, `
outbound {
  socks: 'socks5://127.0.0.1:1080'
}
routing {
  l4proto(tcp) -> socks
  l4proto(udp) -> direct
  fallback: block
}
`)
	defer func() { _ = r.Close() }()
	client := netip.MustParseAddrPort("192.168.1.10:33333")
	dst := netip.MustParseAddrPort("1.1.1.1:443")

	d, _, err := r.Resolve(client, dst, ebpfabi.WireProtoTCP)
	if err != nil || d.Name() != "socks5://127.0.0.1:1080" {
		t.Fatalf("tcp: dialer=%v err=%v", d, err)
	}
	d, _, err = r.Resolve(client, dst, ebpfabi.WireProtoUDP)
	if err != nil || d.Name() != "direct" {
		t.Fatalf("udp: dialer=%v err=%v", d, err)
	}
}

func TestRouterDomainRequiresKernelDecision(t *testing.T) {
	r, art := build(t, `
outbound {
  socks: 'socks5://127.0.0.1:1080'
}
routing {
  domain(suffix: example.com) -> socks
  fallback: direct
}
`)
	defer func() { _ = r.Close() }()
	client := netip.MustParseAddrPort("192.168.1.10:33333")
	dst := netip.MustParseAddrPort("1.1.1.1:443")

	// Without a datapath decision source the relay must not treat domain()
	// as a miss and silently select the fallback.
	if d, _, err := r.Resolve(client, dst, ebpfabi.L4ProtoTCP); err == nil {
		t.Fatalf("expected a domain decision error, got dialer %q", d.Name())
	}

	decisions := &fakeDecisionSource{id: art.Outbounds["socks"], found: true}
	r.SetDecisionSource(decisions)
	d, _, err := r.Resolve(client, dst, ebpfabi.WireProtoTCP)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "socks5://127.0.0.1:1080" {
		t.Fatalf("dialer = %q", d.Name())
	}
	if decisions.calls != 1 || decisions.lastProto != ebpfabi.L4ProtoTCP {
		t.Fatalf("decision calls=%d proto=%d", decisions.calls, decisions.lastProto)
	}
}

func TestRouterDomainMissingStateFailsClosed(t *testing.T) {
	r, _ := build(t, `
outbound {
  socks: 'socks5://127.0.0.1:1080'
}
routing {
  domain(suffix: example.com) -> socks
  fallback: direct
}
`)
	defer func() { _ = r.Close() }()
	r.SetDecisionSource(&fakeDecisionSource{found: false})
	client := netip.MustParseAddrPort("192.168.1.10:33333")
	dst := netip.MustParseAddrPort("1.1.1.1:443")
	if _, _, err := r.Resolve(client, dst, ebpfabi.L4ProtoTCP); err == nil {
		t.Fatal("missing kernel state must not fall back to packet-only domain evaluation")
	}
}

func TestRouterDeterministicRuleBeforeDomainDoesNotNeedKernelState(t *testing.T) {
	r, _ := build(t, `
outbound {
  socks: 'socks5://127.0.0.1:1080'
}
routing {
  dport(443) -> socks
  domain(suffix: example.com) -> block
  fallback: direct
}
`)
	defer func() { _ = r.Close() }()
	client := netip.MustParseAddrPort("192.168.1.10:33333")
	dst := netip.MustParseAddrPort("1.1.1.1:443")
	d, _, err := r.Resolve(client, dst, ebpfabi.L4ProtoTCP)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "socks5://127.0.0.1:1080" {
		t.Fatalf("dialer = %q", d.Name())
	}
}

func TestRouterGroup(t *testing.T) {
	r, _ := build(t, `
outbound {
  hk: 'socks5://127.0.0.1:1080'
}
group {
  proxy { members: [hk]
    policy: select }
}
routing {
  dport(80) -> proxy
  dport(22) -> block
  fallback: direct
}
`)
	defer func() { _ = r.Close() }()
	client := netip.MustParseAddrPort("192.168.1.10:33333")
	d80 := netip.MustParseAddrPort("1.1.1.1:80")
	d, target, err := r.Resolve(client, d80, 6)
	if err != nil {
		t.Fatal(err)
	}
	if target != "1.1.1.1:80" {
		t.Errorf("target = %q", target)
	}
	if d.Name() == "" {
		t.Error("dialer has no name")
	}
	if _, _, err := r.Resolve(client, netip.MustParseAddrPort("1.1.1.1:22"), 6); err == nil {
		t.Fatal("block rule must not resolve to a dialer")
	}
	dd, _, err := r.Resolve(client, netip.MustParseAddrPort("1.1.1.1:443"), 6)
	if err != nil || dd.Name() != "direct" {
		t.Fatalf("fallback = %v, %v", dd, err)
	}
	if g, ok := r.Group("proxy"); !ok || g.Selected() != 0 {
		t.Fatalf("group lookup = %v %v", g, ok)
	}
}
