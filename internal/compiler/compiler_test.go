package compiler

import (
	"strings"
	"testing"

	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

func compileSrc(t *testing.T, src string) (*Artifact, error) {
	t.Helper()
	f, err := config.Parse("test.conf", []byte(src))
	if err != nil {
		return nil, err
	}
	cfg, err := config.Decode([]*config.File{f})
	if err != nil {
		return nil, err
	}
	return Compile(cfg)
}

func mustCompile(t *testing.T, src string) *Artifact {
	t.Helper()
	a, err := compileSrc(t, src)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestBasicEncoding(t *testing.T) {
	a := mustCompile(t, `
routing {
  dip(10.0.0.0/8) -> direct
  dport(80) -> block
  fallback: direct
}
`)
	if len(a.Rules) != 3 {
		t.Fatalf("rules = %d", len(a.Rules))
	}
	if a.Rules[0].Type != ebpfabi.MatchIPSet || a.Rules[0].Outbound != ebpfabi.OutboundDirect {
		t.Errorf("rule 0 = %+v", a.Rules[0])
	}
	if a.Rules[1].Type != ebpfabi.MatchPort || a.Rules[1].Outbound != ebpfabi.OutboundBlock {
		t.Errorf("rule 1 = %+v", a.Rules[1])
	}
	if a.Rules[2].Type != ebpfabi.MatchFallback || a.Rules[2].Outbound != ebpfabi.OutboundDirect {
		t.Errorf("rule 2 = %+v", a.Rules[2])
	}
	if len(a.LPM) != 1 || a.LPM[0].Prefixes[0].String() != "10.0.0.0/8" {
		t.Errorf("lpm = %+v", a.LPM)
	}
}

func TestAndEncoding(t *testing.T) {
	a := mustCompile(t, `
routing {
  sip(10.0.0.0/8) && dport(80, 443) -> block
  fallback: direct
}
`)
	if len(a.Rules) != 4 {
		t.Fatalf("rules = %d, want 4", len(a.Rules))
	}
	want := []struct {
		typ uint8
		out uint8
	}{
		{ebpfabi.MatchSourceIPSet, ebpfabi.OutboundLogicalAnd},
		{ebpfabi.MatchPort, ebpfabi.OutboundLogicalOr},
		{ebpfabi.MatchPort, ebpfabi.OutboundBlock},
		{ebpfabi.MatchFallback, ebpfabi.OutboundDirect},
	}
	for i, w := range want {
		if a.Rules[i].Type != w.typ || a.Rules[i].Outbound != w.out {
			t.Errorf("rule %d = type %d outbound %d, want type %d outbound %d", i, a.Rules[i].Type, a.Rules[i].Outbound, w.typ, w.out)
		}
	}
}

func TestNegation(t *testing.T) {
	a := mustCompile(t, `
routing {
  !dip(192.168.0.0/16) -> block
  fallback: direct
}
`)
	if a.Rules[0].Not != 1 {
		t.Errorf("not = %d", a.Rules[0].Not)
	}
}

func TestLPMIndexAssigned(t *testing.T) {
	a := mustCompile(t, `
routing {
  dip(10.0.0.0/8) -> direct
  sip(192.168.1.0/24) -> direct
  dip(172.16.0.0/12) -> block
  fallback: direct
}
`)
	if len(a.LPM) != 3 {
		t.Fatalf("lpm sets = %d", len(a.LPM))
	}
	got := []uint32{
		uint32(a.Rules[0].Value[0]),
		uint32(a.Rules[1].Value[0]),
		uint32(a.Rules[2].Value[0]),
	}
	for i, v := range got {
		if v != uint32(i) {
			t.Errorf("set %d lpm index = %d, want %d", i, v, i)
		}
	}
}

func TestDomainCompiles(t *testing.T) {
	a := mustCompile(t, "routing {\n  domain(suffix: Example.com, keyword: ads) -> direct\n  fallback: direct\n}\n")
	if a.Rules[0].Type != ebpfabi.MatchDomainSet {
		t.Fatalf("type = %d", a.Rules[0].Type)
	}
	if len(a.Domains) != 1 || a.Domains[0].RuleIndex != 0 {
		t.Fatalf("domains = %+v", a.Domains)
	}
	if a.Domains[0].Patterns[0].Value != "example.com" {
		t.Fatalf("pattern = %+v", a.Domains[0].Patterns)
	}
}

func TestUnknownOutbound(t *testing.T) {
	_, err := compileSrc(t, "routing {\n  dport(80) -> nope\n  fallback: direct\n}\n")
	if err == nil || !strings.Contains(err.Error(), "unknown outbound") {
		t.Fatalf("error = %v", err)
	}
}

func TestGeoIPPrivate(t *testing.T) {
	a := mustCompile(t, "routing {\n  dip(geoip:private) -> direct\n  fallback: block\n}\n")
	if len(a.LPM[0].Prefixes) < 5 {
		t.Fatalf("private prefixes = %d", len(a.LPM[0].Prefixes))
	}
}

func TestHashStable(t *testing.T) {
	src := "routing {\n  dip(10.0.0.0/8) -> direct\n  fallback: block\n}\n"
	a := mustCompile(t, src)
	b := mustCompile(t, src)
	if a.Hash != b.Hash {
		t.Fatalf("hash differs: %s vs %s", a.Hash, b.Hash)
	}
}

func TestRuleBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString("routing {\n")
	for i := 0; i <= ebpfabi.MaxMatchSets; i++ {
		b.WriteString("  dport(1) -> direct\n")
	}
	b.WriteString("}\n")
	_, err := compileSrc(t, b.String())
	if err == nil || !strings.Contains(err.Error(), "exceed the limit") {
		t.Fatalf("error = %v", err)
	}
}

// TestLPMFactInterning proves identical prefix sets are compiled once and
// shared by every rule that uses them.
func TestLPMFactInterning(t *testing.T) {
	a := mustCompile(t, `
routing {
  dip(geoip:private) && dport(80) -> direct
  dip(geoip:private) && dport(443) -> direct
  sip(geoip:private) && dport(80) -> direct
  fallback: direct
}
`)
	if len(a.LPM) != 1 {
		t.Fatalf("LPM facts = %d, want 1 (same prefixes, both directions)", len(a.LPM))
	}
	if a.FactCount() != 1 {
		t.Fatalf("fact count = %d, want 1", a.FactCount())
	}
	dip0 := ebpfabi.FactAt(a.Rules[0])
	if got := ebpfabi.FactAt(a.Rules[2]); got != dip0 {
		t.Fatalf("rules 0 and 2 must share the dip fact: %d vs %d", dip0, got)
	}
	if got := ebpfabi.FactAt(a.Rules[4]); got != dip0 {
		t.Fatalf("the sip rule uses the same prefix set and must share the fact: %d vs %d", got, dip0)
	}
}

// TestDomainFactInterning proves identical domain pattern sets share one
// bitmap bit, which is what the kernel caches.
func TestDomainFactInterning(t *testing.T) {
	a := mustCompile(t, `
routing {
  domain(suffix: example.com) -> block
  domain(suffix: example.com) -> direct
  domain(suffix: other.test) -> block
  fallback: direct
}
`)
	if len(a.Domains) != 2 {
		t.Fatalf("domain facts = %d, want 2", len(a.Domains))
	}
	if ebpfabi.FactAt(a.Rules[0]) != ebpfabi.FactAt(a.Rules[1]) {
		t.Fatalf("identical domain sets must share a fact")
	}
	if ebpfabi.FactAt(a.Rules[0]) == ebpfabi.FactAt(a.Rules[2]) {
		t.Fatalf("different domain sets must not share a fact")
	}
	// The bitmap bit and the fact id are the same number.
	if int(ebpfabi.FactAt(a.Rules[2])) != a.Domains[1].RuleIndex {
		t.Fatalf("bit %d != fact %d", a.Domains[1].RuleIndex, ebpfabi.FactAt(a.Rules[2]))
	}
}

func TestGroupMemberValidation(t *testing.T) {
	_, err := compileSrc(t, `
group {
  g { members: [missing] }
}
routing { fallback: g }
`)
	if err == nil || !strings.Contains(err.Error(), "unknown member") {
		t.Fatalf("error = %v", err)
	}
}
