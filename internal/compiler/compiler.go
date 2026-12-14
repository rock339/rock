package compiler

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// LPMSet is one LPM trie: all prefixes belonging to a single match set.
type LPMSet struct {
	Prefixes []netip.Prefix `json:"prefixes"`
}

// Artifact is the compiled, versioned policy handed to the datapath.
type Artifact struct {
	Version   int                `json:"version"`
	Hash      string             `json:"hash"`
	Outbounds map[string]uint8   `json:"outbounds"`
	Rules     []ebpfabi.MatchSet `json:"-"`
	LPM       []LPMSet           `json:"lpm"`
	// Domains lists the domain patterns behind every MatchDomainSet. RuleIndex
	// is also the bitmap bit index used by the kernel.
	Domains  []DomainSet `json:"domains,omitempty"`
	Warnings []string    `json:"warnings,omitempty"`
}

type DomainPattern struct {
	Kind  string `json:"kind"` // suffix, full, keyword, regex
	Value string `json:"value"`
}

type DomainSet struct {
	RuleIndex int             `json:"rule_index"`
	Patterns  []DomainPattern `json:"patterns"`
}

// RuleCount returns the number of match sets (including fallback).
func (a *Artifact) RuleCount() int { return len(a.Rules) }

// PrefixCount returns the total number of LPM prefixes.
func (a *Artifact) PrefixCount() int {
	n := 0
	for _, s := range a.LPM {
		n += len(s.Prefixes)
	}
	return n
}

// Compile lowers the routing section into the kernel ABI.
func Compile(cfg *config.Config) (*Artifact, error) {
	ids, err := assignOutbounds(cfg)
	if err != nil {
		return nil, err
	}
	a := &Artifact{Version: 1, Outbounds: ids}
	for _, r := range cfg.Routing.Rules {
		mark, err := r.Outbound.Mark()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.Pos, err)
		}
		must := uint8(0)
		if r.Outbound.Name == "must_direct" {
			must = 1
		}
		sets, lpm, domains, err := compileRule(r, ids[r.Outbound.Name], mark, must)
		if err != nil {
			return nil, err
		}
		base := len(a.Rules)
		for _, d := range domains {
			d.RuleIndex += base
			a.Domains = append(a.Domains, d)
		}
		a.Rules = append(a.Rules, sets...)
		a.LPM = append(a.LPM, lpm...)
	}
	if cfg.Routing.Fallback != "" {
		id, ok := ids[cfg.Routing.Fallback]
		if !ok {
			return nil, fmt.Errorf("routing fallback: unknown outbound %q", cfg.Routing.Fallback)
		}
		a.Rules = append(a.Rules, ebpfabi.MatchSet{Type: ebpfabi.MatchFallback, Outbound: id})
	}
	if len(a.Rules) == 0 {
		return nil, fmt.Errorf("routing: no rules and no fallback")
	}
	if len(a.Rules) > ebpfabi.MaxMatchSets {
		return nil, fmt.Errorf("routing: %d match sets exceed the limit of %d", len(a.Rules), ebpfabi.MaxMatchSets)
	}
	if a.PrefixCount() > ebpfabi.MaxLPMEntries {
		return nil, fmt.Errorf("routing: %d LPM prefixes exceed the limit of %d", a.PrefixCount(), ebpfabi.MaxLPMEntries)
	}
	if len(a.Rules) >= ebpfabi.MaxMatchSets {
		a.Warnings = append(a.Warnings, fmt.Sprintf("rule table is %d/%d full", len(a.Rules), ebpfabi.MaxMatchSets))
	}
	assignLPMIndices(a)
	a.Hash = hashArtifact(a)
	return a, nil
}

func assignOutbounds(cfg *config.Config) (map[string]uint8, error) {
	known := map[string]uint8{
		"direct":      ebpfabi.OutboundDirect,
		"must_direct": ebpfabi.OutboundDirect,
		"block":       ebpfabi.OutboundBlock,
	}
	var names []string
	seen := map[string]bool{}
	add := func(name string) error {
		if name == "direct" || name == "block" || name == "must_direct" {
			return fmt.Errorf("outbound name %q is reserved", name)
		}
		if seen[name] {
			return fmt.Errorf("duplicate outbound/group name %q", name)
		}
		seen[name] = true
		names = append(names, name)
		return nil
	}
	for _, o := range cfg.Outbounds {
		if o.Name == "direct" || o.Name == "block" {
			if o.Link != "" {
				return nil, fmt.Errorf("outbound %q: built-in names cannot be redefined", o.Name)
			}
			continue
		}
		if err := add(o.Name); err != nil {
			return nil, err
		}
	}
	for _, g := range cfg.Groups {
		if err := add(g.Name); err != nil {
			return nil, err
		}
	}
	sort.Strings(names)
	if len(names) > int(ebpfabi.OutboundGroupMax-ebpfabi.OutboundGroupMin)+1 {
		return nil, fmt.Errorf("too many outbounds/groups: %d", len(names))
	}
	for i, n := range names {
		known[n] = ebpfabi.OutboundGroupMin + uint8(i)
	}
	// Validate references early so a typo fails at validate time.
	for _, r := range cfg.Routing.Rules {
		if _, ok := known[r.Outbound.Name]; !ok {
			return nil, fmt.Errorf("%s: unknown outbound %q", r.Pos, r.Outbound.Name)
		}
	}
	for _, g := range cfg.Groups {
		for _, m := range g.Members {
			if _, ok := known[m]; !ok {
				return nil, fmt.Errorf("group %q: unknown member %q", g.Name, m)
			}
		}
	}
	return known, nil
}

func compileRule(r config.Rule, outbound uint8, mark uint32, must uint8) ([]ebpfabi.MatchSet, []LPMSet, []DomainSet, error) {
	if len(r.Conditions) == 0 {
		return nil, nil, nil, fmt.Errorf("%s: empty rule", r.Pos)
	}
	var sets []ebpfabi.MatchSet
	var lpm []LPMSet
	var domains []DomainSet
	for ci, c := range r.Conditions {
		cs, cl, doms, err := compileCondition(c)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", c.Pos, err)
		}
		for _, d := range doms {
			d.RuleIndex = len(sets) + d.RuleIndex
			domains = append(domains, d)
		}
		for i := range cs {
			switch {
			case i < len(cs)-1:
				cs[i].Outbound = ebpfabi.OutboundLogicalOr
			case ci < len(r.Conditions)-1:
				cs[i].Outbound = ebpfabi.OutboundLogicalAnd
			default:
				cs[i].Outbound = outbound
				cs[i].Mark = mark
				cs[i].Must = must
			}
		}
		sets = append(sets, cs...)
		lpm = append(lpm, cl...)
	}
	if len(sets) == 0 {
		return nil, nil, nil, fmt.Errorf("%s: rule produced no match set", r.Pos)
	}
	return sets, lpm, domains, nil
}

func compileCondition(c config.Condition) ([]ebpfabi.MatchSet, []LPMSet, []DomainSet, error) {
	name := strings.ToLower(c.Name)
	switch name {
	case "domain":
		return compileDomain(c)
	case "pname":
		return nil, nil, nil, fmt.Errorf("pname() is not implemented yet")
	case "dscp":
		return nil, nil, nil, fmt.Errorf("dscp() is not implemented yet")
	case "mac":
		return nil, nil, nil, fmt.Errorf("mac() is not implemented yet")
	}
	for _, a := range c.Args {
		if a.Key != "" {
			return nil, nil, nil, fmt.Errorf("selector %s: unsupported parameter key %q", name, a.Key)
		}
	}
	switch name {
	case "dip", "sip":
		return compileIP(c, name == "sip")
	case "dport", "sport":
		return compilePorts(c, name == "sport")
	case "l4proto":
		return compileL4(c)
	case "ipversion":
		return compileIPVersion(c)
	default:
		return nil, nil, nil, fmt.Errorf("unknown selector %q", c.Name)
	}
}

func compileDomain(c config.Condition) ([]ebpfabi.MatchSet, []LPMSet, []DomainSet, error) {
	if len(c.Args) == 0 {
		return nil, nil, nil, fmt.Errorf("domain() needs at least one pattern")
	}
	var pats []DomainPattern
	for _, a := range c.Args {
		kind := a.Key
		if kind == "" {
			kind = "suffix"
		}
		switch kind {
		case "suffix", "full", "keyword":
		case "regex":
			if _, err := regexp.Compile(a.Value); err != nil {
				return nil, nil, nil, fmt.Errorf("domain(regex: %q): %v", a.Value, err)
			}
		default:
			return nil, nil, nil, fmt.Errorf("domain: unsupported key %q (want suffix/full/keyword/regex)", kind)
		}
		val := strings.ToLower(strings.TrimSuffix(a.Value, "."))
		if strings.HasPrefix(val, "geosite:") || strings.HasPrefix(val, "ext:") {
			return nil, nil, nil, fmt.Errorf("domain: geosite/ext datasets are not available yet (%q)", a.Value)
		}
		pats = append(pats, DomainPattern{Kind: kind, Value: val})
	}
	ms := ebpfabi.MatchSet{Type: ebpfabi.MatchDomainSet, Not: boolByte(c.Negated)}
	return []ebpfabi.MatchSet{ms}, nil, []DomainSet{{Patterns: pats}}, nil
}

func compileIP(c config.Condition, source bool) ([]ebpfabi.MatchSet, []LPMSet, []DomainSet, error) {
	typ := ebpfabi.MatchIPSet
	if source {
		typ = ebpfabi.MatchSourceIPSet
	}
	if len(c.Args) == 0 {
		return nil, nil, nil, fmt.Errorf("%s() needs at least one address or CIDR", c.Name)
	}
	var prefixes []netip.Prefix
	seen := map[netip.Prefix]bool{}
	add := func(p netip.Prefix) {
		p = p.Masked()
		if !seen[p] {
			seen[p] = true
			prefixes = append(prefixes, p)
		}
	}
	for _, a := range c.Args {
		switch {
		case strings.EqualFold(a.Value, "geoip:private"):
			for _, p := range privatePrefixes {
				add(p)
			}
		case strings.HasPrefix(strings.ToLower(a.Value), "geoip:"), strings.HasPrefix(strings.ToLower(a.Value), "geosite:"):
			return nil, nil, nil, fmt.Errorf("%s: geodata %q is not available in P1", c.Name, a.Value)
		case strings.HasPrefix(strings.ToLower(a.Value), "ext:"):
			return nil, nil, nil, fmt.Errorf("%s: ext datasets are not available in P1", c.Name)
		default:
			p, err := parsePrefix(a.Value)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("%s: %v", c.Name, err)
			}
			add(p)
		}
	}
	if len(prefixes) == 0 {
		return nil, nil, nil, fmt.Errorf("%s() matched no prefix", c.Name)
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if prefixes[i].Addr() != prefixes[j].Addr() {
			return prefixes[i].Addr().Less(prefixes[j].Addr())
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
	ms := ebpfabi.MatchSet{Type: typ, Not: boolByte(c.Negated), Flags: uint32(len(prefixes))}
	binary.LittleEndian.PutUint32(ms.Value[0:4], 0) // patched by the datapath writer
	return []ebpfabi.MatchSet{ms}, []LPMSet{{Prefixes: prefixes}}, nil, nil
}

var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid address %q", s)
	}
	return netip.PrefixFrom(a, a.BitLen()).Masked(), nil
}

func compilePorts(c config.Condition, source bool) ([]ebpfabi.MatchSet, []LPMSet, []DomainSet, error) {
	typ := ebpfabi.MatchPort
	if source {
		typ = ebpfabi.MatchSourcePort
	}
	if len(c.Args) == 0 {
		return nil, nil, nil, fmt.Errorf("%s() needs at least one port", c.Name)
	}
	var sets []ebpfabi.MatchSet
	for _, a := range c.Args {
		start, end, err := parsePortRange(a.Value)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %v", c.Name, err)
		}
		ms := ebpfabi.MatchSet{Type: typ, Not: boolByte(c.Negated)}
		binary.LittleEndian.PutUint16(ms.Value[0:2], start)
		binary.LittleEndian.PutUint16(ms.Value[2:4], end)
		sets = append(sets, ms)
	}
	return sets, nil, nil, nil
}

func parsePortRange(s string) (uint16, uint16, error) {
	if i := strings.IndexByte(s, '-'); i > 0 {
		lo, err1 := strconv.ParseUint(s[:i], 10, 16)
		hi, err2 := strconv.ParseUint(s[i+1:], 10, 16)
		if err1 != nil || err2 != nil || lo > hi {
			return 0, 0, fmt.Errorf("invalid port range %q", s)
		}
		return uint16(lo), uint16(hi), nil
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(p), uint16(p), nil
}

func compileL4(c config.Condition) ([]ebpfabi.MatchSet, []LPMSet, []DomainSet, error) {
	var mask uint8
	for _, a := range c.Args {
		switch strings.ToLower(a.Value) {
		case "tcp":
			mask |= ebpfabi.L4ProtoTCP
		case "udp":
			mask |= ebpfabi.L4ProtoUDP
		default:
			return nil, nil, nil, fmt.Errorf("l4proto: unknown protocol %q (want tcp/udp)", a.Value)
		}
	}
	if mask == 0 {
		return nil, nil, nil, fmt.Errorf("l4proto() needs tcp or udp")
	}
	ms := ebpfabi.MatchSet{Type: ebpfabi.MatchL4Proto, Not: boolByte(c.Negated), Flags: uint32(mask)}
	return []ebpfabi.MatchSet{ms}, nil, nil, nil
}

func compileIPVersion(c config.Condition) ([]ebpfabi.MatchSet, []LPMSet, []DomainSet, error) {
	var mask uint8
	for _, a := range c.Args {
		switch a.Value {
		case "4":
			mask |= ebpfabi.IPVersion4
		case "6":
			mask |= ebpfabi.IPVersion6
		default:
			return nil, nil, nil, fmt.Errorf("ipversion: unknown value %q (want 4/6)", a.Value)
		}
	}
	if mask == 0 {
		return nil, nil, nil, fmt.Errorf("ipversion() needs 4 or 6")
	}
	ms := ebpfabi.MatchSet{Type: ebpfabi.MatchIPVersion, Not: boolByte(c.Negated), Flags: uint32(mask)}
	return []ebpfabi.MatchSet{ms}, nil, nil, nil
}

func boolByte(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// assignLPMIndices patches each IP match set with the index of its LPM trie.
// LPM sets are appended in the same order as the match sets that own them.
func assignLPMIndices(a *Artifact) {
	next := uint32(0)
	for i := range a.Rules {
		switch a.Rules[i].Type {
		case ebpfabi.MatchIPSet, ebpfabi.MatchSourceIPSet:
			if int(next) < len(a.LPM) {
				binary.LittleEndian.PutUint32(a.Rules[i].Value[0:4], next)
				next++
			}
		}
	}
}

// hashArtifact builds the rule-set digest without fmt: at 1,000 rules the
// per-rule Fprintf calls dominated compilation. The byte layout matches the
// previous format exactly, so published revisions stay stable.
func hashArtifact(a *Artifact) string {
	buf := make([]byte, 0, 64+len(a.Outbounds)*16+len(a.Rules)*80)
	buf = append(buf, 'v', '=')
	buf = strconv.AppendInt(buf, int64(a.Version), 10)
	buf = append(buf, '\n')
	names := make([]string, 0, len(a.Outbounds))
	for n := range a.Outbounds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		buf = append(buf, 'o', ':')
		buf = append(buf, n...)
		buf = append(buf, '=')
		buf = strconv.AppendUint(buf, uint64(a.Outbounds[n]), 10)
		buf = append(buf, '\n')
	}
	for i, r := range a.Rules {
		buf = append(buf, 'r', ':')
		buf = strconv.AppendInt(buf, int64(i), 10)
		buf = append(buf, ':')
		buf = strconv.AppendUint(buf, uint64(r.Type), 10)
		buf = append(buf, ':')
		buf = strconv.AppendUint(buf, uint64(r.Not), 10)
		buf = append(buf, ':')
		buf = strconv.AppendUint(buf, uint64(r.Outbound), 10)
		buf = append(buf, ':')
		buf = strconv.AppendUint(buf, uint64(r.Mark), 10)
		buf = append(buf, ':')
		buf = hex.AppendEncode(buf, r.Value[:])
		buf = append(buf, ':')
		buf = strconv.AppendUint(buf, uint64(r.Flags), 10)
		buf = append(buf, '\n')
	}
	for _, d := range a.Domains {
		buf = append(buf, 'd', ':')
		buf = strconv.AppendInt(buf, int64(d.RuleIndex), 10)
		for _, p := range d.Patterns {
			buf = append(buf, ':')
			buf = append(buf, p.Kind...)
			buf = append(buf, '=')
			buf = append(buf, p.Value...)
		}
		buf = append(buf, '\n')
	}
	for i, set := range a.LPM {
		buf = append(buf, 'l', ':')
		buf = strconv.AppendInt(buf, int64(i), 10)
		for _, p := range set.Prefixes {
			buf = append(buf, ':')
			buf = p.AppendTo(buf)
		}
		buf = append(buf, '\n')
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}
