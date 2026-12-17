package policy

import (
	"net/netip"
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

func artifact(t *testing.T, src string) *compiler.Artifact {
	t.Helper()
	f, err := config.Parse("test.conf", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode([]*config.File{f})
	if err != nil {
		t.Fatal(err)
	}
	a, err := compiler.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func pkt(sip, dip string, sport, dport uint16, proto uint8) Packet {
	s := netip.MustParseAddr(sip)
	d := netip.MustParseAddr(dip)
	ver := uint8(4)
	if s.Is6() || d.Is6() {
		ver = 6
	}
	return Packet{Sip: s, Dip: d, Sport: sport, Dport: dport, L4Proto: proto, IPVer: ver}
}

func TestAndWithPortList(t *testing.T) {
	a := artifact(t, `
routing {
  sip(10.0.0.0/8) && dport(80, 443) -> block
  fallback: direct
}
`)
	cases := []struct {
		name string
		p    Packet
		want uint8
	}{
		{"sip and 80", pkt("10.1.2.3", "1.1.1.1", 12345, 80, ebpfabi.L4ProtoTCP), ebpfabi.OutboundBlock},
		{"sip and 443", pkt("10.1.2.3", "1.1.1.1", 12345, 443, ebpfabi.L4ProtoTCP), ebpfabi.OutboundBlock},
		{"sip but other port", pkt("10.1.2.3", "1.1.1.1", 12345, 8080, ebpfabi.L4ProtoTCP), ebpfabi.OutboundDirect},
		{"no sip but 80", pkt("192.168.1.5", "1.1.1.1", 12345, 80, ebpfabi.L4ProtoTCP), ebpfabi.OutboundDirect},
	}
	for _, c := range cases {
		got := Evaluate(a, c.p)
		if !got.Matched || got.Outbound != c.want {
			t.Errorf("%s: got %+v, want outbound %d", c.name, got, c.want)
		}
	}
}

func TestNegation(t *testing.T) {
	a := artifact(t, `
routing {
  !dip(192.168.0.0/16) -> block
  fallback: direct
}
`)
	if got := Evaluate(a, pkt("1.1.1.1", "10.0.0.1", 1, 2, ebpfabi.L4ProtoTCP)); got.Outbound != ebpfabi.OutboundBlock {
		t.Errorf("10/8 should match !192.168/16 -> block, got %+v", got)
	}
	if got := Evaluate(a, pkt("1.1.1.1", "192.168.1.1", 1, 2, ebpfabi.L4ProtoTCP)); got.Outbound != ebpfabi.OutboundDirect {
		t.Errorf("192.168/16 should fall back to direct, got %+v", got)
	}
}

func TestMultiplePrefixes(t *testing.T) {
	a := artifact(t, `
routing {
  dip(10.0.0.0/8, 172.16.0.0/12) -> block
  fallback: direct
}
`)
	for _, dip := range []string{"10.9.9.9", "172.20.1.1"} {
		if got := Evaluate(a, pkt("1.1.1.1", dip, 1, 2, ebpfabi.L4ProtoUDP)); got.Outbound != ebpfabi.OutboundBlock {
			t.Errorf("%s: got %+v", dip, got)
		}
	}
	if got := Evaluate(a, pkt("1.1.1.1", "8.8.8.8", 1, 2, ebpfabi.L4ProtoUDP)); got.Outbound != ebpfabi.OutboundDirect {
		t.Errorf("8.8.8.8: got %+v", got)
	}
}

func TestL4AndIPVersion(t *testing.T) {
	a := artifact(t, `
routing {
  l4proto(udp) && ipversion(6) -> block
  fallback: direct
}
`)
	if got := Evaluate(a, pkt("2001:db8::1", "2001:db8::2", 1, 2, ebpfabi.L4ProtoUDP)); got.Outbound != ebpfabi.OutboundBlock {
		t.Errorf("udp6: got %+v", got)
	}
	if got := Evaluate(a, pkt("2001:db8::1", "2001:db8::2", 1, 2, ebpfabi.L4ProtoTCP)); got.Outbound != ebpfabi.OutboundDirect {
		t.Errorf("tcp6: got %+v", got)
	}
}

func TestDomainWithoutPacketContextIsUnknown(t *testing.T) {
	a := artifact(t, `
routing {
  domain(suffix: example.com) -> block
  fallback: direct
}
`)
	got := Evaluate(a, pkt("192.168.1.5", "1.1.1.1", 12345, 443, ebpfabi.L4ProtoTCP))
	if !got.Unknown || got.Reason == "" {
		t.Fatalf("got %+v, want an unknown domain decision", got)
	}
}

// TestSharedLPMFactEvaluation checks that sharing one fact between rules does
// not change the decision.
func TestSharedLPMFactEvaluation(t *testing.T) {
	a := artifact(t, `
routing {
  dip(10.0.0.0/8) && dport(80) -> block
  dip(10.0.0.0/8) && dport(443) -> block
  fallback: direct
}
`)
	if len(a.LPM) != 1 {
		t.Fatalf("LPM facts = %d", len(a.LPM))
	}
	cases := []struct {
		dport uint16
		want  uint8
	}{
		{80, ebpfabi.OutboundBlock},
		{443, ebpfabi.OutboundBlock},
		{8080, ebpfabi.OutboundDirect},
	}
	for _, c := range cases {
		got := Evaluate(a, pkt("192.168.1.5", "10.2.3.4", 40000, c.dport, ebpfabi.L4ProtoTCP))
		if !got.Matched || got.Outbound != c.want {
			t.Fatalf("dport %d: %+v, want outbound %d", c.dport, got, c.want)
		}
	}
	// A source outside the fact must not match either rule.
	got := Evaluate(a, pkt("192.168.1.5", "203.0.113.9", 40000, 80, ebpfabi.L4ProtoTCP))
	if got.Outbound != ebpfabi.OutboundDirect {
		t.Fatalf("outside fact: %+v", got)
	}
}

func TestDomainWithBitmap(t *testing.T) {
	a := artifact(t, `
routing {
  domain(suffix: example.com) -> block
  fallback: direct
}
`)
	idx := a.Domains[0].RuleIndex
	p := pkt("192.168.1.5", "1.1.1.1", 12345, 443, ebpfabi.L4ProtoTCP)

	var empty ebpfabi.DomainBitmap
	p.DomainBits = &empty
	got := Evaluate(a, p)
	if got.Unknown || !got.Matched || got.Outbound != ebpfabi.OutboundDirect {
		t.Fatalf("empty bitmap: got %+v, want fallback direct", got)
	}

	var bits ebpfabi.DomainBitmap
	bits[idx/32] |= uint32(1) << (uint(idx) % 32)
	p.DomainBits = &bits
	got = Evaluate(a, p)
	if got.Unknown || !got.Matched || got.Outbound != ebpfabi.OutboundBlock || got.SetIndex != idx {
		t.Fatalf("set bitmap: got %+v, want block via set %d", got, idx)
	}

	// The wire format packs 1024 bits; make sure word/bit addressing matches
	// the kernel for an index beyond the first word.
	var far ebpfabi.DomainBitmap
	idx = 37
	var cache evalCache
	far[idx/32] |= uint32(1) << (uint(idx) % 32)
	if !cache.domainHit(&far, 37) || cache.domainHit(&far, 36) || cache.domainHit(&far, 69) {
		t.Fatalf("domainHit word addressing is wrong for index 37")
	}
	if cache.domainHit(&empty, ebpfabi.MaxFacts) || cache.domainHit(nil, 0) {
		t.Fatalf("out-of-range or nil bitmap must not match")
	}
}

func TestDomainAfterFalseANDConditionIsKnownMiss(t *testing.T) {
	a := artifact(t, `
routing {
  sip(10.0.0.0/8) && domain(suffix: example.com) -> block
  fallback: direct
}
`)
	got := Evaluate(a, pkt("192.168.1.5", "1.1.1.1", 12345, 443, ebpfabi.L4ProtoTCP))
	if got.Unknown {
		t.Fatalf("a failed preceding AND condition makes domain irrelevant: %+v", got)
	}
	if !got.Matched || got.Outbound != ebpfabi.OutboundDirect {
		t.Fatalf("got %+v, want fallback direct", got)
	}
}

func TestFallbackOnly(t *testing.T) {
	a := artifact(t, "routing { fallback: block }\n")
	got := EvaluateNamed(a, pkt("1.1.1.1", "2.2.2.2", 1, 2, ebpfabi.L4ProtoTCP))
	if !got.Matched || got.OutboundName != "block" {
		t.Fatalf("got %+v", got)
	}
}

func TestOutboundName(t *testing.T) {
	a := artifact(t, `
group { g { policy: select } }
routing { fallback: g }
`)
	got := EvaluateNamed(a, pkt("1.1.1.1", "2.2.2.2", 1, 2, ebpfabi.L4ProtoTCP))
	if got.OutboundName != "g" {
		t.Fatalf("name = %q", got.OutboundName)
	}
}
