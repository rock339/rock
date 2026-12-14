// Package domain compiles domain() patterns and produces the routing bitmap
// that the kernel consults by destination IP.
package domain

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/rockproxy/rock/internal/compiler"
)

// BitmapWords is MaxMatchSets/32.
const BitmapWords = 32

type pattern struct {
	kind string
	str  string
	re   *regexp.Regexp
}

type Matcher struct {
	sets map[int][]pattern
}

func Build(sets []compiler.DomainSet) (*Matcher, error) {
	m := &Matcher{sets: map[int][]pattern{}}
	for _, set := range sets {
		if set.RuleIndex < 0 || set.RuleIndex >= BitmapWords*32 {
			return nil, fmt.Errorf("domain set rule index %d out of range", set.RuleIndex)
		}
		for _, p := range set.Patterns {
			switch p.Kind {
			case "suffix", "full", "keyword":
				m.sets[set.RuleIndex] = append(m.sets[set.RuleIndex], pattern{kind: p.Kind, str: strings.ToLower(p.Value)})
			case "regex":
				re, err := regexp.Compile(p.Value)
				if err != nil {
					return nil, fmt.Errorf("domain regex %q: %w", p.Value, err)
				}
				m.sets[set.RuleIndex] = append(m.sets[set.RuleIndex], pattern{kind: "regex", re: re})
			default:
				return nil, fmt.Errorf("domain: unknown pattern kind %q", p.Kind)
			}
		}
	}
	return m, nil
}

func (m *Matcher) match(p pattern, q string) bool {
	switch p.kind {
	case "full":
		return q == p.str
	case "suffix":
		return q == p.str || strings.HasSuffix(q, "."+p.str)
	case "keyword":
		return strings.Contains(q, p.str)
	case "regex":
		return p.re.MatchString(q)
	}
	return false
}

// Bitmap returns one bit per domain match set for qname.
func (m *Matcher) Bitmap(qname string) []uint32 {
	q := strings.ToLower(strings.TrimSuffix(qname, "."))
	out := make([]uint32, BitmapWords)
	for idx, pats := range m.sets {
		for _, p := range pats {
			if m.match(p, q) {
				out[idx/32] |= 1 << (idx % 32)
				break
			}
		}
	}
	return out
}

// Matches reports whether qname hits the set at idx (tests/debug).
func (m *Matcher) Matches(idx int, qname string) bool {
	q := strings.ToLower(strings.TrimSuffix(qname, "."))
	for _, p := range m.sets[idx] {
		if m.match(p, q) {
			return true
		}
	}
	return false
}
