package datapath

import (
	"context"
	"errors"
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

func TestMissingObject(t *testing.T) {
	_, err := ObjectBytes("/nonexistent/rock_bpfel.o")
	if !errors.Is(err, ErrObjectMissing) {
		t.Fatalf("err = %v", err)
	}
}

func TestSlotValidation(t *testing.T) {
	if err := ValidateSlot(0); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSlot(1); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSlot(2); err == nil {
		t.Fatal("slot 2 must be rejected")
	}
	if NextSlot(0) != 1 || NextSlot(1) != 0 {
		t.Fatalf("NextSlot is wrong")
	}
}

func TestMemoryLifecycle(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	if err := m.Publish(ctx, 0); err == nil {
		t.Fatal("publish before load must fail")
	}
	if err := m.Load(ctx, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Publish(ctx, 0); err == nil {
		t.Fatal("publish without rules must fail")
	}
	a := &compiler.Artifact{Rules: []ebpfabi.MatchSet{{Type: ebpfabi.MatchFallback}}}
	if err := m.ProgramPolicy(ctx, 1, a); err != nil {
		t.Fatal(err)
	}
	if err := m.Publish(ctx, 1); err != nil {
		t.Fatal(err)
	}
	active, err := m.ActiveSlot(ctx)
	if err != nil || active != 1 {
		t.Fatalf("active = %d err = %v", active, err)
	}
	if got := len(m.SlotRules(1)); got != 1 {
		t.Fatalf("slot rules = %d", got)
	}
	if err := m.Attach(ctx, Hook{Ifindex: 3, Ingress: true, Interface: "test0"}); err != nil {
		t.Fatal(err)
	}
	if len(m.Hooks()) != 1 {
		t.Fatalf("hooks = %d", len(m.Hooks()))
	}
	if err := m.Detach(ctx); err != nil || len(m.Hooks()) != 0 {
		t.Fatalf("detach failed: %v", err)
	}
}
