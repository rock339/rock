package ebpfabi

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"unsafe"
)

func TestStructSizes(t *testing.T) {
	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"MatchSet", unsafe.Sizeof(MatchSet{}), 32},
		{"Tuple", unsafe.Sizeof(Tuple{}), 40},
		{"ConnState", unsafe.Sizeof(ConnState{}), 32},
		{"Params", unsafe.Sizeof(Params{}), 40},
		{"LPMKey", unsafe.Sizeof(LPMKey{}), 20},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s size = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestFieldOffsets(t *testing.T) {
	ms := MatchSet{}
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"MatchSet.Not", unsafe.Offsetof(ms.Not), 16},
		{"MatchSet.Type", unsafe.Offsetof(ms.Type), 17},
		{"MatchSet.Outbound", unsafe.Offsetof(ms.Outbound), 18},
		{"MatchSet.Must", unsafe.Offsetof(ms.Must), 19},
		{"MatchSet.Mark", unsafe.Offsetof(ms.Mark), 20},
		{"MatchSet.Flags", unsafe.Offsetof(ms.Flags), 24},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s offset = %d, want %d", c.name, c.got, c.want)
		}
	}
	cs := ConnState{}
	if got := unsafe.Offsetof(cs.Generation); got != 24 {
		t.Errorf("ConnState.Generation offset = %d, want 24", got)
	}
}

func TestLogicalClassification(t *testing.T) {
	if !(MatchSet{Outbound: OutboundLogicalOr}).IsLogical() {
		t.Fatal("OR must be logical")
	}
	if !(MatchSet{Outbound: OutboundLogicalAnd}).IsLogical() {
		t.Fatal("AND must be logical")
	}
	if (MatchSet{Outbound: OutboundDirect}).IsLogical() {
		t.Fatal("direct must not be logical")
	}
}

func TestNewTupleIPv4Layout(t *testing.T) {
	sip := netip.MustParseAddrPort("192.0.2.10:12345")
	dst := netip.MustParseAddrPort("198.51.100.20:443")
	k := NewTuple(sip, dst, WireProtoTCP)
	if k.Sip[12] != 192 || k.Sip[13] != 0 || k.Sip[14] != 2 || k.Sip[15] != 10 {
		t.Fatalf("sip = %x", k.Sip)
	}
	if k.Dip[12] != 198 || k.Dip[13] != 51 || k.Dip[14] != 100 || k.Dip[15] != 20 {
		t.Fatalf("dip = %x", k.Dip)
	}
	// The Go fields mirror the C __be16 values in host memory.
	var sport, dport [2]byte
	binary.NativeEndian.PutUint16(sport[:], k.Sport)
	binary.NativeEndian.PutUint16(dport[:], k.Dport)
	if !bytes.Equal(sport[:], []byte{0x30, 0x39}) {
		t.Fatalf("sport bytes = %x", sport)
	}
	if !bytes.Equal(dport[:], []byte{0x01, 0xbb}) {
		t.Fatalf("dport bytes = %x", dport)
	}
	if k.L4Proto != WireProtoTCP {
		t.Fatalf("proto = %d", k.L4Proto)
	}
}

func TestNewTupleUnmapsIPv4MappedAddress(t *testing.T) {
	sip := netip.MustParseAddrPort("[::ffff:192.0.2.10]:12345")
	dst := netip.MustParseAddrPort("[::ffff:198.51.100.20]:443")
	k := NewTuple(sip, dst, WireProtoUDP)
	if !bytes.Equal(k.Sip[:12], make([]byte, 12)) || !bytes.Equal(k.Dip[:12], make([]byte, 12)) {
		t.Fatalf("mapped address was not normalized: sip=%x dip=%x", k.Sip, k.Dip)
	}
	if k.Sip[12] != 192 || k.Dip[12] != 198 {
		t.Fatalf("mapped IPv4 tail = %x / %x", k.Sip[12:], k.Dip[12:])
	}
}

func TestL4ProtoConversion(t *testing.T) {
	cases := []struct {
		in   uint8
		want uint8
		wire uint8
	}{
		{L4ProtoTCP, L4ProtoTCP, WireProtoTCP},
		{WireProtoTCP, L4ProtoTCP, WireProtoTCP},
		{L4ProtoUDP, L4ProtoUDP, WireProtoUDP},
		{WireProtoUDP, L4ProtoUDP, WireProtoUDP},
		{99, 0, 0},
	}
	for _, c := range cases {
		if got := NormalizeL4Proto(c.in); got != c.want {
			t.Errorf("Normalize(%d) = %d, want %d", c.in, got, c.want)
		}
		if got := WireL4Proto(c.in); got != c.wire {
			t.Errorf("Wire(%d) = %d, want %d", c.in, got, c.wire)
		}
	}
}

func TestRedirectSizes(t *testing.T) {
	if got := unsafe.Sizeof(Params{}); got != 40 {
		t.Errorf("Params size = %d, want 40", got)
	}
	if got := unsafe.Sizeof(RedirectKey{}); got != 32 {
		t.Errorf("RedirectKey size = %d, want 32", got)
	}
	if got := unsafe.Sizeof(RedirectEntry{}); got != 32 {
		t.Errorf("RedirectEntry size = %d, want 32", got)
	}
}

func TestRouteCtxLayout(t *testing.T) {
	if got := unsafe.Sizeof(RouteCtx{}); got != RouteCtxSize {
		t.Fatalf("RouteCtx size = %d, want RouteCtxSize %d", got, RouteCtxSize)
	}
	ctx := RouteCtx{}
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"RouteCtx.Result", unsafe.Offsetof(ctx.Result), 80},
		{"RouteCtx.LPMHit", unsafe.Offsetof(ctx.LPMHit), 88},
		{"RouteCtx.LPMMiss", unsafe.Offsetof(ctx.LPMMiss), 88 + FactBitsWords*4},
		{"RouteCtx.DomainReady", unsafe.Offsetof(ctx.DomainReady), 88 + 2*FactBitsWords*4},
		{"RouteCtx.DomainBits", unsafe.Offsetof(ctx.DomainBits), 88 + 2*FactBitsWords*4 + 4},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s offset = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestFactIDEncoding(t *testing.T) {
	var v [16]byte
	PutFactID(&v, 260)
	ms := MatchSet{Value: v}
	if got := FactAt(ms); got != 260 {
		t.Fatalf("fact = %d", got)
	}
	if got := LPMFactKey(1, 260); got != MaxFacts+260 {
		t.Fatalf("lpm key = %d", got)
	}
	if MaxFacts > MaxMatchSets {
		t.Fatalf("MaxFacts %d must not exceed MaxMatchSets %d", MaxFacts, MaxMatchSets)
	}
}
