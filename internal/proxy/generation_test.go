package proxy

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

func buildFrom(t *testing.T, r *Router, src string) (*Router, *compiler.Artifact) {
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
	if r == nil {
		r, err = BuildRouter(cfg, art, 0)
	} else {
		err = r.Reload(cfg, art)
	}
	if err != nil {
		t.Fatal(err)
	}
	return r, art
}

// TestReloadPublishesNewOutboundGeneration proves a reload actually swaps the
// dialers and the policy instead of requiring a restart.
func TestReloadPublishesNewOutboundGeneration(t *testing.T) {
	r, art1 := buildFrom(t, nil, `
outbound { socks: 'socks5://127.0.0.1:1080' }
routing { dport(443) -> socks
  fallback: direct
}
`)
	defer func() { _ = r.Close() }()
	old := r.Current()
	if old.Artifact != art1 {
		t.Fatal("initial generation does not carry the compiled artifact")
	}

	_, art2 := buildFrom(t, r, `
outbound {
  socks: 'socks5://127.0.0.1:1081'
  other: 'socks5://127.0.0.1:1082'
}
routing { dport(443) -> other
  fallback: direct
}
`)
	next := r.Current()
	if next == old {
		t.Fatal("reload did not publish a new generation")
	}
	if next.Artifact != art2 {
		t.Fatal("new generation does not carry the new artifact")
	}
	if d, ok := next.Dialer("socks"); !ok || d.Name() != "socks5://127.0.0.1:1081" {
		t.Fatalf("socks dialer = %v, want the reloaded link", d)
	}
	if _, ok := next.Dialer("other"); !ok {
		t.Fatal("new outbound missing from the generation")
	}

	// Resolve follows the new artifact: port 443 now maps to `other`.
	d, _, err := r.Resolve(netip.MustParseAddrPort("192.168.1.2:33333"), netip.MustParseAddrPort("1.1.1.1:443"), ebpfabi.L4ProtoTCP)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "socks5://127.0.0.1:1082" {
		t.Fatalf("resolved dialer = %q", d.Name())
	}
}

// TestRetireWaitsForFlows proves an old generation is not closed while a flow
// still holds a reference, and is closed as soon as the flow ends.
func TestRetireWaitsForFlows(t *testing.T) {
	r, _ := buildFrom(t, nil, `
outbound { socks: 'socks5://127.0.0.1:1080' }
routing { fallback: socks }
`)
	defer func() { _ = r.Close() }()
	old := r.Current()
	old.acquire()

	buildFrom(t, r, `
outbound { socks: 'socks5://127.0.0.1:1081' }
routing { fallback: socks }
`)
	select {
	case <-old.Done():
		t.Fatal("retired generation closed while a flow holds a reference")
	case <-time.After(50 * time.Millisecond):
	}
	old.release()
	select {
	case <-old.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("retired generation was not closed after the last flow ended")
	}
}

// TestRetireGraceClosesStuckGeneration proves the grace timer bounds how long
// a generation with a stuck flow stays open.
func TestRetireGraceClosesStuckGeneration(t *testing.T) {
	r, _ := buildFrom(t, nil, `
outbound { socks: 'socks5://127.0.0.1:1080' }
routing { fallback: socks }
`)
	defer func() { _ = r.Close() }()
	r.SetRetireGrace(20 * time.Millisecond)
	old := r.Current()
	old.acquire() // never released

	buildFrom(t, r, `
outbound { socks: 'socks5://127.0.0.1:1081' }
routing { fallback: socks }
`)
	select {
	case <-old.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("grace timer did not close the retired generation")
	}
}

// TestReloadCarriesGroupHealth checks probe state and the selected member
// follow the generation when the member list is unchanged.
func TestReloadCarriesGroupHealth(t *testing.T) {
	src := `
outbound {
  a: 'socks5://127.0.0.1:1080'
  b: 'socks5://127.0.0.1:1081'
}
group {
  g { members: [a, b] policy: min }
}
routing { dport(443) -> g
  fallback: direct
}
`
	r, _ := buildFrom(t, nil, src)
	defer func() { _ = r.Close() }()
	g, ok := r.Group("g")
	if !ok {
		t.Fatal("group g missing")
	}
	members := g.Members()
	g.Report(members[0], true, 10*time.Millisecond)
	g.Report(members[1], true, 90*time.Millisecond)
	if err := g.SetSelected(1); err != nil {
		t.Fatal(err)
	}

	buildFrom(t, r, src)

	next, ok := r.Group("g")
	if !ok || next == g {
		t.Fatal("group was not rebuilt")
	}
	h, ok := next.HealthAt(0)
	if !ok || !h.Known || h.Last != 10*time.Millisecond {
		t.Fatalf("health[0] = %+v, want the carried 10ms sample", h)
	}
	h, ok = next.HealthAt(1)
	if !ok || !h.Known || h.Last != 90*time.Millisecond {
		t.Fatalf("health[1] = %+v, want the carried 90ms sample", h)
	}
	if next.Selected() != 1 {
		t.Fatalf("selected = %d, want 1", next.Selected())
	}
}

// TestReloadRejectsBadGroupKeepsServing proves a failed Prepare leaves the
// current generation untouched.
func TestReloadRejectsBadGroupKeepsServing(t *testing.T) {
	r, _ := buildFrom(t, nil, `
outbound { a: 'socks5://127.0.0.1:1080' }
group { g { members: [a] policy: select } }
routing { fallback: g }
`)
	defer func() { _ = r.Close() }()
	before := r.Current()

	f, err := config.Parse("t.conf", []byte(`
outbound { a: 'socks5://127.0.0.1:1080' }
group { g { members: [block] policy: select } }
routing { fallback: g }
`))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Decode([]*config.File{f})
	if err != nil {
		t.Fatal(err)
	}
	// Compile rejects unknown members, so build an artifact by hand: the point
	// is that buildRuntime refuses `block` as a member.
	art := &compiler.Artifact{Version: 1, Outbounds: map[string]uint8{"a": 2, "g": 3}}
	err = r.Reload(cfg, art)
	if err == nil {
		t.Fatal("expected the block member to be rejected")
	}
	if r.Current() != before {
		t.Fatal("a rejected reload must keep the running generation")
	}
}

// TestEstablishedFlowSurvivesReload opens a real TCP flow through a session
// dialer (direct outbound), reloads the router, and proves the flow keeps
// echoing and only then releases the retired generation.
func TestEstablishedFlowSurvivesReload(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	r, _ := buildFrom(t, nil, `
routing { dport(7) -> direct
  fallback: direct
}
`)
	defer func() { _ = r.Close() }()
	old := r.Current()
	d, _, err := r.Resolve(netip.MustParseAddrPort("192.168.1.9:40000"), netip.MustParseAddrPort("203.0.113.9:7"), ebpfabi.L4ProtoTCP)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	echo := func(msg string) {
		t.Helper()
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("write after reload: %v", err)
		}
		buf := make([]byte, len(msg))
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("read after reload: %v", err)
		}
		if string(buf) != msg {
			t.Fatalf("echo = %q, want %q", buf, msg)
		}
	}
	echo("before")

	buildFrom(t, r, `
outbound { a: 'socks5://127.0.0.1:1080' }
group { g { members: [a] policy: select } }
routing { dport(443) -> g
  fallback: direct
}
`)
	select {
	case <-old.Done():
		t.Fatal("retired generation closed while the flow was still open")
	case <-time.After(30 * time.Millisecond):
	}
	echo("after")

	_ = conn.Close()
	select {
	case <-old.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("retired generation was not released after the flow closed")
	}
}

var _ = context.Background
