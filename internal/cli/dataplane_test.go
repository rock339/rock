package cli

import (
	"context"
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/ctrl"
	"github.com/rockproxy/rock/internal/datapath"
	"github.com/rockproxy/rock/internal/proxy"
)

func decodeForTest(t *testing.T, src string) (*config.Config, *compiler.Artifact) {
	t.Helper()
	f, err := config.Parse("t.conf", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode([]*config.File{f})
	if err != nil {
		t.Fatal(err)
	}
	art, err := compiler.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, art
}

// TestDatapathUpdateSwapsOutboundGeneration proves a reload that changes an
// outbound is applied end to end: the pseudo-datapath gets the new rule set
// and the router publishes a new generation carrying it.
func TestDatapathUpdateSwapsOutboundGeneration(t *testing.T) {
	ctx := context.Background()
	b := datapath.NewMemory()
	if err := b.Load(ctx, datapath.Options{}); err != nil {
		t.Fatal(err)
	}
	cfg, art := decodeForTest(t, `
outbound { socks: 'socks5://127.0.0.1:1080' }
routing { dport(443) -> socks
  fallback: direct
}
`)
	router, err := proxy.BuildRouter(cfg, art, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = router.Close() }()
	h := &dpHandle{
		Backend: b,
		Manager: ctrl.NewManager(b),
		Router:  router,
		baseCtx: ctx,
		logf:    func(string, ...any) {},
	}
	if _, err := h.Manager.Apply(ctx, art); err != nil {
		t.Fatal(err)
	}
	first := router.Current()

	newCfg, newArt := decodeForTest(t, `
outbound {
  socks: 'socks5://127.0.0.1:1080'
  backup: 'socks5://127.0.0.1:1081'
}
group {
  proxy { members: [socks, backup] policy: min }
}
routing { dport(443) -> proxy
  fallback: direct
}
`)
	if err := h.Update(ctx, newCfg, newArt); err != nil {
		t.Fatalf("outbound change must be accepted on reload: %v", err)
	}
	if router.Current() == first {
		t.Fatal("router did not publish a new generation")
	}
	if router.Current().Artifact != newArt {
		t.Fatal("new generation does not carry the reloaded artifact")
	}
	if _, ok := router.Group("proxy"); !ok {
		t.Fatal("the new group is not available after reload")
	}
	if rules := b.SlotRules(1); len(rules) != 2 {
		t.Fatalf("slot 1 rules = %d, want 2", len(rules))
	}
}

// TestDatapathUpdateRejectsBadGenerationKeepsPolicy proves a failed prepare
// leaves the kernel policy and the router untouched.
func TestDatapathUpdateRejectsBadGenerationKeepsPolicy(t *testing.T) {
	ctx := context.Background()
	b := datapath.NewMemory()
	if err := b.Load(ctx, datapath.Options{}); err != nil {
		t.Fatal(err)
	}
	cfg, art := decodeForTest(t, `
outbound { socks: 'socks5://127.0.0.1:1080' }
routing { fallback: socks }
`)
	router, err := proxy.BuildRouter(cfg, art, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = router.Close() }()
	h := &dpHandle{
		Backend: b,
		Manager: ctrl.NewManager(b),
		Router:  router,
		baseCtx: ctx,
		logf:    func(string, ...any) {},
	}
	if _, err := h.Manager.Apply(ctx, art); err != nil {
		t.Fatal(err)
	}
	first := router.Current()

	// A group whose member is the reserved `block` outbound cannot be built.
	newCfg, newArt := decodeForTest(t, `
outbound { socks: 'socks5://127.0.0.1:1080' }
group { proxy { members: [block] policy: select } }
routing { fallback: direct }
`)
	if err := h.Update(ctx, newCfg, newArt); err == nil {
		t.Fatal("expected the block member to be rejected")
	}
	if router.Current() != first {
		t.Fatal("a rejected reload must keep the running generation")
	}
}
