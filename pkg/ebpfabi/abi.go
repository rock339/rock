// Package ebpfabi is the single source of truth for the kernel/user ABI.
//
// The C side (internal/datapath/bpf/rock.c) and this package must agree
// byte for byte. Tests assert struct sizes and offsets; a mismatch is a
// release blocker, not a runtime warning.
package ebpfabi

import (
	"encoding/binary"
	"net/netip"
)

// Map names. Keep in sync with SEC(".maps") names in rock.c.
const (
	MapParams     = "rock_params"
	MapIfindex    = "rock_ifindex"
	MapRules      = "rock_rules"
	MapRulesMeta  = "rock_rules_meta"
	MapActiveSlot = "rock_active_slot"
	MapConnState  = "rock_conn_state"
	MapLPM        = "rock_lpm"
	MapStats      = "rock_stats"
	MapScratch    = "rock_scratch"
	MapRedirect   = "rock_redirect_track"
	MapListenSock = "rock_listen_sock"
	MapDomainBits = "rock_domain_bitmap"
)

// Program names.
const (
	ProgIngress   = "rock_tc_ingress"
	ProgEgress    = "rock_tc_egress"
	ProgRock0Peer = "rock_rock0peer_ingress"
	ProgRock0     = "rock_rock0_ingress"
)

// Listen socket map keys.
const (
	ListenTCP4 uint32 = 0
	ListenUDP  uint32 = 1
	ListenTCP6 uint32 = 2
)

// TPROXYMark is written to skb->cb[0] on redirected packets and to skb->mark
// inside the network namespace.
const TPROXYMark uint32 = 0x8000000

// MatchType mirrors enum rock_match_type.
const (
	MatchDomainSet   uint8 = 0
	MatchIPSet       uint8 = 1
	MatchSourceIPSet uint8 = 2
	MatchPort        uint8 = 3
	MatchSourcePort  uint8 = 4
	MatchL4Proto     uint8 = 5
	MatchIPVersion   uint8 = 6
	MatchMAC         uint8 = 7
	MatchProcessName uint8 = 8
	MatchDSCP        uint8 = 9
	MatchFallback    uint8 = 10
)

// Outbound ids. Values 0..251 are user-defined groups; the rest are reserved.
const (
	OutboundDirect       uint8 = 0x00
	OutboundBlock        uint8 = 0x01
	OutboundGroupMin     uint8 = 0x02
	OutboundGroupMax     uint8 = 0xFB
	OutboundMustRules    uint8 = 0xFC
	OutboundControlPlane uint8 = 0xFD
	OutboundLogicalOr    uint8 = 0xFE
	OutboundLogicalAnd   uint8 = 0xFF
	OutboundLogicalMask  uint8 = 0xFE
)

// L4 protocol bitmask values used in MatchL4Proto. The wire values are the
// IANA protocol numbers stored in the five-tuple; do not confuse the two.
const (
	L4ProtoTCP uint8 = 1
	L4ProtoUDP uint8 = 2

	WireProtoTCP uint8 = 6
	WireProtoUDP uint8 = 17
)

// NormalizeL4Proto accepts either a policy bitmask or an IANA wire protocol
// number and returns the policy representation.
func NormalizeL4Proto(proto uint8) uint8 {
	switch proto {
	case L4ProtoTCP, WireProtoTCP:
		return L4ProtoTCP
	case L4ProtoUDP, WireProtoUDP:
		return L4ProtoUDP
	default:
		return 0
	}
}

// WireL4Proto converts a policy bitmask to its IANA wire protocol number.
func WireL4Proto(proto uint8) uint8 {
	switch NormalizeL4Proto(proto) {
	case L4ProtoTCP:
		return WireProtoTCP
	case L4ProtoUDP:
		return WireProtoUDP
	default:
		return 0
	}
}

// IP version bitmask values used in MatchIPVersion.
const (
	IPVersion4 uint8 = 1
	IPVersion6 uint8 = 2
)

// Stat keys, index into rock_stats (PERCPU_ARRAY).
const (
	StatParseError uint32 = iota
	StatNoMatch
	StatDirect
	StatBlock
	StatProxyPassthrough
	StatConnReused
	StatConnOverflow
	StatRuleLoopError
	StatMax
)

// MatchSet is 32 bytes; see struct rock_match_set.
type MatchSet struct {
	Value    [16]byte
	Not      uint8
	Type     uint8
	Outbound uint8
	Must     uint8
	Mark     uint32
	Flags    uint32
	Reserved uint32
}

// Tuple is the canonical five-tuple key, 40 bytes.
// IPv4 addresses are stored zero-padded in the last four bytes.
type Tuple struct {
	Sip     [16]byte
	Dip     [16]byte
	Sport   uint16 // network byte order
	Dport   uint16 // network byte order
	L4Proto uint8  // IANA wire protocol number (6 or 17)
	Pad     [3]byte
}

// NewTuple builds the canonical key used by rock_conn_state. IPv4 addresses
// are stored in the final four bytes, matching the C datapath.
func NewTuple(sip, dip netip.AddrPort, wireProto uint8) Tuple {
	var key Tuple
	putAddr := func(dst *[16]byte, addr netip.Addr) {
		if !addr.IsValid() {
			return
		}
		addr = addr.Unmap()
		if addr.Is4() {
			a4 := addr.As4()
			copy(dst[12:], a4[:])
			return
		}
		a16 := addr.As16()
		copy(dst[:], a16[:])
	}
	putAddr(&key.Sip, sip.Addr())
	putAddr(&key.Dip, dip.Addr())
	// The C side stores __be16 in host memory; marshal the same bytes.
	networkPort := func(port uint16) uint16 {
		var wire [2]byte
		binary.BigEndian.PutUint16(wire[:], port)
		return binary.NativeEndian.Uint16(wire[:])
	}
	key.Sport = networkPort(sip.Port())
	key.Dport = networkPort(dip.Port())
	key.L4Proto = wireProto
	return key
}

// ConnState is 32 bytes; see struct rock_conn_state.
type ConnState struct {
	LastSeenNS uint64
	Mark       uint32
	Outbound   uint8
	Must       uint8
	Protocol   uint8
	TCPState   uint8
	Mac        [6]byte
	Pad        [2]byte
	Generation uint16
	Slot       uint16
	Reserved   uint32
}

// Params is the .rodata parameter block injected at load time.
type Params struct {
	TPROXYPort   uint32
	Generation   uint16
	HookRole     uint8 // 1 = lan ingress, 2 = wan egress
	Pad          uint8
	SoMark       uint32
	LanIfindex   uint32
	WanIfindex   uint32
	MaxRules     uint32
	Reserved     uint32
	Rock0Ifindex uint32
	Rock0PeerMAC [6]byte
	Pad2         [2]byte
}

// RedirectKey identifies the request direction of a redirected flow.
type RedirectKey struct {
	Sip [16]byte
	Dip [16]byte
}

// RedirectEntry restores the reply path.
type RedirectEntry struct {
	Ifindex    uint32
	Smac       [6]byte
	Dmac       [6]byte
	FromWAN    uint8
	Pad        [3]byte
	LastSeenNS uint64
}

// DomainKey addresses one domain bitmap.
type DomainKey struct {
	Slot uint32
	Addr [16]byte
}

// DomainBitmap has one bit per rule; bit i is rule i's domain match set.
type DomainBitmap [32]uint32

// LPMKey is the key layout of every LPM trie. For IPv4 the address is
// v4-mapped into Data[12:16] and PrefixLen is 96+mask.
type LPMKey struct {
	PrefixLen uint32
	Data      [16]byte
}

// Constants mirrored from the C preprocessor.
const (
	MaxMatchSets      = 1024
	SlotCount         = 2
	RuleArraySize     = MaxMatchSets * SlotCount
	MaxLPMEntries     = 200000
	DefaultConnStates = 16384
)

// FactID addresses one interned fact: an LPM prefix set (Artifact.LPM) or a
// domain pattern set (Artifact.Domains). Match sets that share a fact carry
// the same id, so the datapath installs and evaluates each fact once per
// packet. The id is stored little-endian in MatchSet.Value[0:4] for
// MatchIPSet, MatchSourceIPSet and MatchDomainSet.
type FactID uint32

const (
	// FactNone means "no fact" and is never stored in a compiled match set.
	FactNone FactID = 0xFFFFFFFF
	// MaxFacts caps interned facts per generation; it must stay <=
	// MaxMatchSets because the datapath packs (slot, fact) into the
	// rock_lpm key space.
	MaxFacts = MaxMatchSets
	// FactBitsWords is the number of 32-bit words in one route_ctx fact cache
	// bitmap (hit and miss each use this many).
	FactBitsWords = MaxFacts / 32
)

// PutFactID stores id in a match set value.
func PutFactID(v *[16]byte, id FactID) {
	binary.LittleEndian.PutUint32(v[0:4], uint32(id))
}

// FactAt reads the fact id stored in a match set value.
func FactAt(ms MatchSet) FactID {
	return FactID(binary.LittleEndian.Uint32(ms.Value[0:4]))
}

// LPMFactKey is the rock_lpm (ArrayOfMaps) key for a fact inside a slot. Slot
// separation is kept so a hot reload writes the inactive slot without touching
// the inner maps the active slot is using.
func LPMFactKey(slot uint32, fact FactID) uint32 {
	return slot*MaxFacts + uint32(fact)
}

// RouteCtx mirrors struct route_ctx (rock_scratch value) in rock.c. It exists
// so tests can assert the per-CPU scratch size the object ships with; keep the
// field order and types identical.
type RouteCtx struct {
	Sip         [4]uint32
	Dip         [4]uint32
	LPMKeySrc   [4]uint32
	LPMKeyDst   [4]uint32
	Sport       uint16
	Dport       uint16
	L4Proto     uint8
	IPVer       uint8
	State       uint8
	Done        uint8
	Count       uint32
	Slot        uint32
	Result      int64
	LPMHit      [FactBitsWords]uint32
	LPMMiss     [FactBitsWords]uint32
	DomainReady uint8
	Pad         [3]uint8
	DomainBits  DomainBitmap
}

// RouteCtxSize is sizeof(struct route_ctx). RouteCtx must match it exactly.
const RouteCtxSize = 480

// IsLogical reports whether the outbound byte is a logical connector.
func (m MatchSet) IsLogical() bool {
	return m.Outbound&OutboundLogicalMask == OutboundLogicalMask
}
