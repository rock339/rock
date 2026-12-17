package domain

import (
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
)

func benchMatcher(b *testing.B) *Matcher {
	b.Helper()
	sets := make([]compiler.DomainSet, 0, 8)
	for i := 0; i < 8; i++ {
		sets = append(sets, compiler.DomainSet{
			RuleIndex: i,
			Patterns: []compiler.DomainPattern{
				{Kind: "suffix", Value: "example.com"},
				{Kind: "keyword", Value: "ads"},
			},
		})
	}
	m, err := Build(sets)
	if err != nil {
		b.Fatal(err)
	}
	return m
}

func BenchmarkMatcherBitmap(b *testing.B) {
	m := benchMatcher(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := m.Bitmap("www.example.com"); len(got) != 32 {
			b.Fatal("bad bitmap")
		}
	}
}
