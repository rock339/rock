package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// sharedLPMArtifact builds a policy where many rules reuse the same IP sets,
// which is what a real config looks like once geoip/private sets are in use.
func sharedLPMArtifact(b *testing.B, rules int) *compiler.Artifact {
	b.Helper()
	var src strings.Builder
	src.WriteString("routing {\n")
	for i := 0; i < rules; i++ {
		fmt.Fprintf(&src, "  dip(geoip:private, 198.18.0.0/15) && dport(%d) -> direct\n", 1000+i)
	}
	src.WriteString("  fallback: direct\n}\n")
	f, err := config.Parse("bench.conf", []byte(src.String()))
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Decode([]*config.File{f})
	if err != nil {
		b.Fatal(err)
	}
	a, err := compiler.Compile(cfg)
	if err != nil {
		b.Fatal(err)
	}
	return a
}

// BenchmarkEvaluateSharedLPM measures the userspace mirror of the kernel rule
// loop. Every rule consults the same LPM fact, so a per-evaluation fact cache
// turns N trie lookups into one.
func BenchmarkEvaluateSharedLPM(b *testing.B) {
	a := sharedLPMArtifact(b, 200)
	p := Packet{
		Sip:     netip.MustParseAddr("192.168.1.10"),
		Dip:     netip.MustParseAddr("203.0.113.7"), // misses every dip() set: worst case
		Sport:   40000,
		Dport:   999,
		L4Proto: ebpfabi.L4ProtoTCP,
		IPVer:   ebpfabi.IPVersion4,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := Evaluate(a, p); !res.Matched || res.Outbound != ebpfabi.OutboundDirect {
			b.Fatalf("unexpected result: %+v", res)
		}
	}
}

// BenchmarkCompileSharedLPM records how the compiler interns repeated sets.
func BenchmarkCompileSharedLPM(b *testing.B) {
	var src strings.Builder
	src.WriteString("routing {\n")
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&src, "  dip(geoip:private) && dport(%d) -> direct\n", 2000+i)
	}
	src.WriteString("  fallback: direct\n}\n")
	for i := 0; i < b.N; i++ {
		f, err := config.Parse("bench.conf", []byte(src.String()))
		if err != nil {
			b.Fatal(err)
		}
		cfg, err := config.Decode([]*config.File{f})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := compiler.Compile(cfg); err != nil {
			b.Fatal(err)
		}
	}
}
