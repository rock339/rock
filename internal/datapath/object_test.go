package datapath

import (
	"bytes"
	"errors"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// TestEmbeddedObjectSpec parses the compiled object without privileges. It
// proves that the ABI, map definitions and program sections survive clang.
func TestEmbeddedObjectSpec(t *testing.T) {
	raw, err := ObjectBytes("")
	if err != nil {
		if errors.Is(err, ErrObjectMissing) {
			t.Skip("no embedded object; run make ebpf")
		}
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse object: %v", err)
	}
	for _, name := range []string{
		ebpfabi.MapRules, ebpfabi.MapRulesMeta, ebpfabi.MapActiveSlot,
		ebpfabi.MapLPM, ebpfabi.MapConnState, ebpfabi.MapStats,
		ebpfabi.MapRedirect, ebpfabi.MapListenSock, ebpfabi.MapDomainBits,
	} {
		if spec.Maps[name] == nil {
			t.Errorf("map %q missing from object", name)
		}
	}
	if m := spec.Maps[ebpfabi.MapLPM]; m != nil {
		if m.Type != ebpf.ArrayOfMaps {
			t.Errorf("rock_lpm type = %v, want ArrayOfMaps", m.Type)
		}
		if m.InnerMap == nil || m.InnerMap.Type != ebpf.LPMTrie {
			t.Errorf("rock_lpm inner map = %+v, want LPMTrie", m.InnerMap)
		}
	}
	if m := spec.Maps[ebpfabi.MapRules]; m != nil {
		if m.ValueSize != 32 || m.KeySize != 4 {
			t.Errorf("rock_rules key/value = %d/%d, want 4/32", m.KeySize, m.ValueSize)
		}
	}
	if m := spec.Maps[ebpfabi.MapConnState]; m != nil {
		if m.KeySize != 40 || m.ValueSize != 32 {
			t.Errorf("rock_conn_state key/value = %d/%d, want 40/32", m.KeySize, m.ValueSize)
		}
	}
	if m := spec.Maps[ebpfabi.MapRedirect]; m != nil {
		if m.KeySize != 32 || m.ValueSize != 32 {
			t.Errorf("rock_redirect_track key/value = %d/%d, want 32/32", m.KeySize, m.ValueSize)
		}
	}
	if m := spec.Maps[ebpfabi.MapDomainBits]; m != nil {
		if m.KeySize != 20 || m.ValueSize != 128 {
			t.Errorf("rock_domain_bitmap key/value = %d/%d, want 20/128", m.KeySize, m.ValueSize)
		}
	}
	if m := spec.Maps[ebpfabi.MapListenSock]; m != nil && m.ValueSize != 4 {
		t.Errorf("rock_listen_sock value size = %d, want 4", m.ValueSize)
	}
	// route_ctx carries the per-packet fact caches (LPM hit/miss bitmaps and
	// the domain bitmap); a size mismatch means rock.c and ebpfabi drifted.
	if m := spec.Maps[ebpfabi.MapScratch]; m != nil && m.ValueSize != ebpfabi.RouteCtxSize {
		t.Errorf("rock_scratch value size = %d, want RouteCtxSize %d", m.ValueSize, ebpfabi.RouteCtxSize)
	}
	if spec.Variables["PARAM"] == nil {
		t.Error("PARAM variable missing; userspace cannot inject parameters")
	}
	progs := []string{ebpfabi.ProgIngress, ebpfabi.ProgEgress, ebpfabi.ProgRock0Peer, ebpfabi.ProgRock0}
	for _, name := range progs {
		if spec.Programs[name] == nil {
			t.Errorf("program %q missing from object", name)
		}
	}
}
