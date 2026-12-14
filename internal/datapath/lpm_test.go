//go:build linux

package datapath

import (
	"net/netip"
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
)

func TestLPMKeyIPv4(t *testing.T) {
	k := lpmKey(netip.MustParsePrefix("10.0.0.0/8"))
	if k.PrefixLen != 104 {
		t.Errorf("prefixlen = %d, want 104", k.PrefixLen)
	}
	if k.Data[12] != 10 || k.Data[13] != 0 {
		t.Errorf("data = %v", k.Data)
	}
}

func TestLPMKeyIPv6(t *testing.T) {
	k := lpmKey(netip.MustParsePrefix("2001:db8::/32"))
	if k.PrefixLen != 32 {
		t.Errorf("prefixlen = %d, want 32", k.PrefixLen)
	}
	if k.Data[0] != 0x20 || k.Data[1] != 0x01 || k.Data[2] != 0x0d || k.Data[3] != 0xb8 {
		t.Errorf("data = %v", k.Data[:4])
	}
}

func TestLPMKeyHostIPv4(t *testing.T) {
	k := lpmKey(netip.MustParsePrefix("1.2.3.4/32"))
	if k.PrefixLen != 128 {
		t.Errorf("prefixlen = %d, want 128", k.PrefixLen)
	}
	if k.Data[12] != 1 || k.Data[13] != 2 || k.Data[14] != 3 || k.Data[15] != 4 {
		t.Errorf("data = %v", k.Data[12:])
	}
}

func TestLPMMapRejectsOversizedSet(t *testing.T) {
	set := compiler.LPMSet{Prefixes: []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
	}}
	_, err := newLPMMap(set, 1, 0)
	if err == nil {
		t.Fatal("expected the template budget check to reject the set")
	}
}

func TestLPMMapRejectsEmptySet(t *testing.T) {
	_, err := newLPMMap(compiler.LPMSet{}, 100, 0)
	if err == nil {
		t.Fatal("expected an error for an empty set")
	}
}
