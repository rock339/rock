package domain

import (
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
)

func TestBitmap(t *testing.T) {
	m, err := Build([]compiler.DomainSet{
		{RuleIndex: 0, Patterns: []compiler.DomainPattern{{Kind: "suffix", Value: "example.com"}}},
		{RuleIndex: 3, Patterns: []compiler.DomainPattern{{Kind: "keyword", Value: "ads"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := m.Bitmap("www.example.com")
	if b[0]&1 == 0 {
		t.Fatal("suffix bit 0 not set")
	}
	if b[0]&(1<<3) != 0 {
		t.Fatal("keyword bit 3 wrongly set")
	}
	b = m.Bitmap("ads.example.com")
	if b[0]&1 == 0 || b[0]&(1<<3) == 0 {
		t.Fatalf("both bits expected, got %032b", b[0])
	}
	if m.Bitmap("notexample.com")[0]&1 != 0 {
		t.Fatal("suffix must be label-aligned")
	}
}

func TestFullAndRegex(t *testing.T) {
	m, _ := Build([]compiler.DomainSet{{RuleIndex: 5, Patterns: []compiler.DomainPattern{
		{Kind: "full", Value: "a.test"},
		{Kind: "regex", Value: `^b\d+\.test$`},
	}}})
	if !m.Matches(5, "a.test") || m.Matches(5, "x.a.test") {
		t.Fatal("full match is wrong")
	}
	if !m.Matches(5, "b12.test") || m.Matches(5, "b.test") {
		t.Fatal("regex match is wrong")
	}
}
