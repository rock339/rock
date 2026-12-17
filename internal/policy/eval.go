package policy

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// Packet is the subset of a packet the P1 engine can match on.
type Packet struct {
	Sip     netip.Addr
	Dip     netip.Addr
	Sport   uint16
	Dport   uint16
	L4Proto uint8
	IPVer   uint8
	// DomainBits is the DNS answer bitmap for Dip: bit i belongs to the
	// domain() match set at index i (rock_domain_bitmap in the kernel). A
	// non-nil zero bitmap means "no projected domains" for Dip; nil means the
	// bitmap is unavailable and a live domain() selector returns Unknown.
	DomainBits *ebpfabi.DomainBitmap
}

// Result is one routing decision.
type Result struct {
	Matched      bool
	Outbound     uint8
	OutboundName string
	Mark         uint32
	RuleIndex    int
	SetIndex     int
	// Unknown is set when evaluation reached a domain() selector that could
	// still change the outcome but the DNS/IP bitmap is unavailable here.
	// The forwarding path must fail closed instead of using this result.
	Unknown bool
	Reason  string
}

// Evaluate mirrors the kernel loop in internal/datapath/bpf/rock.c.
func Evaluate(a *compiler.Artifact, p Packet) Result {
	good, bad := false, false
	cache := evalCache{}
	for i := range a.Rules {
		ms := a.Rules[i]
		if !bad && !good {
			if ms.Type == ebpfabi.MatchDomainSet {
				// A preceding AND condition has already failed (bad) or the
				// subrule already matched (good) in which case this branch is
				// skipped; otherwise domain() decides and needs the bitmap.
				if p.DomainBits == nil {
					return Result{
						Unknown:   true,
						Reason:    "domain() requires the kernel DNS/IP bitmap decision",
						RuleIndex: i,
						SetIndex:  i,
					}
				}
				if cache.domainHit(p.DomainBits, ebpfabi.FactAt(ms)) {
					good = true
				}
			} else if cache.hit(a, ms, p) {
				good = true
			}
		}
		if ms.Outbound != ebpfabi.OutboundLogicalOr {
			if good == (ms.Not != 0) {
				bad = true
			}
			good = false
		}
		if ms.Outbound&ebpfabi.OutboundLogicalMask != ebpfabi.OutboundLogicalMask {
			if !bad {
				return Result{
					Matched:   true,
					Outbound:  ms.Outbound,
					Mark:      ms.Mark,
					RuleIndex: i,
					SetIndex:  i,
				}
			}
			bad = false
		}
	}
	return Result{}
}

// EvaluateNamed is Evaluate plus a reverse outbound lookup for humans.
func EvaluateNamed(a *compiler.Artifact, p Packet) Result {
	r := Evaluate(a, p)
	if !r.Matched {
		return r
	}
	r.OutboundName = compiler.OutboundName(a, r.Outbound)
	return r
}

// evalCache memoizes fact results for one packet, mirroring the LPM hit/miss
// and domain bitmap caches in struct route_ctx. Rules often share the same
// interned LPM or domain fact, so each fact is evaluated once per packet.
type evalCache struct {
	lpmHit  [ebpfabi.FactBitsWords]uint32
	lpmMiss [ebpfabi.FactBitsWords]uint32
}

func (c *evalCache) lpm(a *compiler.Artifact, id ebpfabi.FactID, addr netip.Addr) bool {
	if id >= ebpfabi.MaxFacts {
		return false
	}
	word, bit := id/32, uint32(1)<<(id%32)
	if c.lpmHit[word]&bit != 0 {
		return true
	}
	if c.lpmMiss[word]&bit != 0 {
		return false
	}
	res := false
	if int(id) < len(a.LPM) && addr.IsValid() {
		for _, pfx := range a.LPM[id].Prefixes {
			if pfx.Contains(addr) {
				res = true
				break
			}
		}
	}
	if res {
		c.lpmHit[word] |= bit
	} else {
		c.lpmMiss[word] |= bit
	}
	return res
}

func (c *evalCache) domainHit(bits *ebpfabi.DomainBitmap, id ebpfabi.FactID) bool {
	if bits == nil || id >= ebpfabi.MaxFacts {
		return false
	}
	return bits[id/32]&(uint32(1)<<(id%32)) != 0
}

func (c *evalCache) hit(a *compiler.Artifact, ms ebpfabi.MatchSet, p Packet) bool {
	switch ms.Type {
	case ebpfabi.MatchIPSet:
		return c.lpm(a, ebpfabi.FactAt(ms), p.Dip)
	case ebpfabi.MatchSourceIPSet:
		return c.lpm(a, ebpfabi.FactAt(ms), p.Sip)
	case ebpfabi.MatchPort:
		lo := binary.LittleEndian.Uint16(ms.Value[0:2])
		hi := binary.LittleEndian.Uint16(ms.Value[2:4])
		return p.Dport >= lo && p.Dport <= hi
	case ebpfabi.MatchSourcePort:
		lo := binary.LittleEndian.Uint16(ms.Value[0:2])
		hi := binary.LittleEndian.Uint16(ms.Value[2:4])
		return p.Sport >= lo && p.Sport <= hi
	case ebpfabi.MatchL4Proto:
		return uint8(ms.Flags)&p.L4Proto != 0
	case ebpfabi.MatchIPVersion:
		return uint8(ms.Flags)&p.IPVer != 0
	case ebpfabi.MatchFallback:
		return true
	default:
		return false
	}
}

// String renders a result for CLI output.
func (r Result) String() string {
	if !r.Matched {
		return "no match"
	}
	name := r.OutboundName
	if name == "" {
		name = fmt.Sprintf("outbound#%d", r.Outbound)
	}
	if r.Mark != 0 {
		return fmt.Sprintf("%s (mark 0x%x) via match set %d", name, r.Mark, r.SetIndex)
	}
	return fmt.Sprintf("%s via match set %d", name, r.SetIndex)
}
