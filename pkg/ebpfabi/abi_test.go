package ebpfabi

import (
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
