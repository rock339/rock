package compiler

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// RuleView is the human-readable form of one compiled match set.
type RuleView struct {
	Index    int             `json:"index"`
	Type     string          `json:"type"`
	Negate   bool            `json:"negate,omitempty"`
	Outbound string          `json:"outbound"`
	Ports    string          `json:"ports,omitempty"`
	Prefixes []string        `json:"prefixes,omitempty"`
	Domains  []DomainPattern `json:"domains,omitempty"`
	Mask     string          `json:"mask,omitempty"`
}

var matchTypeNames = map[uint8]string{
	ebpfabi.MatchIPSet:       "dip",
	ebpfabi.MatchSourceIPSet: "sip",
	ebpfabi.MatchPort:        "dport",
	ebpfabi.MatchSourcePort:  "sport",
	ebpfabi.MatchL4Proto:     "l4proto",
	ebpfabi.MatchIPVersion:   "ipversion",
	ebpfabi.MatchFallback:    "fallback",
	ebpfabi.MatchDomainSet:   "domain",
}

// Describe renders every match set with the outbound name.
func Describe(a *Artifact) []RuleView {
	if a == nil {
		return nil
	}
	out := make([]RuleView, 0, len(a.Rules))
	for i, ms := range a.Rules {
		v := RuleView{
			Index:    i,
			Type:     matchTypeNames[ms.Type],
			Negate:   ms.Not != 0,
			Outbound: OutboundName(a, ms.Outbound),
		}
		if v.Type == "" {
			v.Type = fmt.Sprintf("type#%d", ms.Type)
		}
		switch ms.Type {
		case ebpfabi.MatchIPSet, ebpfabi.MatchSourceIPSet:
			idx := int(binary.LittleEndian.Uint32(ms.Value[0:4]))
			if idx < len(a.LPM) {
				for _, p := range a.LPM[idx].Prefixes {
					v.Prefixes = append(v.Prefixes, p.String())
				}
			}
		case ebpfabi.MatchPort, ebpfabi.MatchSourcePort:
			lo := binary.LittleEndian.Uint16(ms.Value[0:2])
			hi := binary.LittleEndian.Uint16(ms.Value[2:4])
			v.Ports = fmt.Sprintf("%d-%d", lo, hi)
		case ebpfabi.MatchL4Proto, ebpfabi.MatchIPVersion:
			v.Mask = fmt.Sprintf("0x%x", ms.Flags)
		case ebpfabi.MatchDomainSet:
			idx := int(binary.LittleEndian.Uint32(ms.Value[0:4]))
			for _, d := range a.Domains {
				if d.RuleIndex == idx {
					v.Domains = append(v.Domains, d.Patterns...)
				}
			}
		}
		out = append(out, v)
	}
	return out
}

// OutboundName reverse-maps an outbound id.
func OutboundName(a *Artifact, id uint8) string {
	if id == ebpfabi.OutboundLogicalOr {
		return "||"
	}
	if id == ebpfabi.OutboundLogicalAnd {
		return "&&"
	}
	names := make([]string, 0, len(a.Outbounds))
	for n := range a.Outbounds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if a.Outbounds[n] == id {
			return n
		}
	}
	switch id {
	case ebpfabi.OutboundDirect:
		return "direct"
	case ebpfabi.OutboundBlock:
		return "block"
	}
	return "outbound#" + strings.TrimSpace(fmt.Sprint(id))
}
