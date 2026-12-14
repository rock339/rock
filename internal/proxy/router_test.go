package proxy

import (
	"net/netip"
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
)

func build(t *testing.T, src string) (*Router, *compiler.Artifact) {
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
	r, err := BuildRouter(cfg, art, 0)
	if err != nil {
		t.Fatal(err)
	}
	return r, art
}

func TestRouterGroup(t *testing.T) {
	r, _ := build(t, `
outbound {
  hk: 'socks5://127.0.0.1:1080'
}
group {
  proxy { members: [hk]
    policy: select }
}
routing {
  dport(80) -> proxy
  dport(22) -> block
  fallback: direct
}
`)
	defer r.Close()
	client := netip.MustParseAddrPort("192.168.1.10:33333")
	d80 := netip.MustParseAddrPort("1.1.1.1:80")
	d, target, err := r.Resolve(client, d80, 6)
	if err != nil {
		t.Fatal(err)
	}
	if target != "1.1.1.1:80" {
		t.Errorf("target = %q", target)
	}
	if d.Name() == "" {
		t.Error("dialer has no name")
	}
	if _, _, err := r.Resolve(client, netip.MustParseAddrPort("1.1.1.1:22"), 6); err == nil {
		t.Fatal("block rule must not resolve to a dialer")
	}
	dd, _, err := r.Resolve(client, netip.MustParseAddrPort("1.1.1.1:443"), 6)
	if err != nil || dd.Name() != "direct" {
		t.Fatalf("fallback = %v, %v", dd, err)
	}
	if g, ok := r.Group("proxy"); !ok || g.Selected() != 0 {
		t.Fatalf("group lookup = %v %v", g, ok)
	}
}
