package ctrl

import (
	"context"
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/datapath"
)

func art(t *testing.T) *compiler.Artifact {
	t.Helper()
	f, err := config.Parse("t.conf", []byte("routing { dport(80) -> block\n fallback: direct }\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode([]*config.File{f})
	if err != nil {
		t.Fatal(err)
	}
	a, err := compiler.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestApplyAlternatesSlots(t *testing.T) {
	ctx := context.Background()
	mem := datapath.NewMemory()
	if err := mem.Load(ctx, datapath.Options{}); err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(mem)
	a := art(t)

	s1, err := mgr.Apply(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if s1 != 1 {
		t.Fatalf("first slot = %d, want 1", s1)
	}
	s2, err := mgr.Apply(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if s2 != 0 {
		t.Fatalf("second slot = %d, want 0", s2)
	}
	if mgr.Generation() != 2 {
		t.Fatalf("generation = %d", mgr.Generation())
	}
}

func TestRollback(t *testing.T) {
	ctx := context.Background()
	mem := datapath.NewMemory()
	_ = mem.Load(ctx, datapath.Options{})
	mgr := NewManager(mem)
	a := art(t)

	if _, err := mgr.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Apply(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	active, err := mem.ActiveSlot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("active after rollback = %d, want 1", active)
	}
}

func TestProgramBeforeLoadFails(t *testing.T) {
	mem := datapath.NewMemory()
	err := mem.ProgramPolicy(context.Background(), 0, &compiler.Artifact{})
	if err == nil {
		t.Fatal("expected error")
	}
}
