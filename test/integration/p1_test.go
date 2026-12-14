//go:build integration && linux

package integration

import (
	"context"
	"net"
	"os"
	"os/exec"
	"testing"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/datapath"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

func sh(t *testing.T, args ...string) error {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Logf("%v: %v (%s)", args, err, out)
	}
	return err
}

// TestLoadProgramAndAttach is the privileged smoke test: verifier load,
// slot publish and TCX attachment. It skips with a reason when the host cannot
// support it; a skip is not a pass.
func TestLoadProgramAndAttach(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root/CAP_BPF+CAP_NET_ADMIN")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("requires /sys/kernel/btf/vmlinux (decision D3)")
	}
	obj := ""
	if _, err := os.Stat("../../internal/datapath/bpf/rock_bpfel.o"); err == nil {
		obj = "../../internal/datapath/bpf/rock_bpfel.o"
	} else if !datapath.HasEmbeddedObject() {
		t.Skip("no eBPF object: run `make ebpf`")
	}

	const host, peer = "rockit0", "rockit1"
	if err := sh(t, "ip", "link", "add", host, "type", "veth", "peer", "name", peer); err != nil {
		t.Skipf("cannot create veth: %v", err)
	}
	defer sh(t, "ip", "link", "del", host)
	if err := sh(t, "ip", "link", "set", host, "up"); err != nil {
		t.Skipf("cannot bring %s up: %v", host, err)
	}
	ifi, err := net.InterfaceByName(host)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	b := datapath.NewEBPF()
	if err := b.Load(ctx, datapath.Options{ObjectPath: obj, TPROXYPort: 12345, ConnStateSize: 1024}); err != nil {
		t.Fatalf("load object (verifier): %v", err)
	}
	defer b.Close()

	a := &compiler.Artifact{
		Version:   1,
		Outbounds: map[string]uint8{"direct": ebpfabi.OutboundDirect, "block": ebpfabi.OutboundBlock},
		Rules:     []ebpfabi.MatchSet{{Type: ebpfabi.MatchFallback, Outbound: ebpfabi.OutboundDirect}},
	}
	if err := b.ProgramPolicy(ctx, 1, a); err != nil {
		t.Fatalf("program policy: %v", err)
	}
	if err := b.Publish(ctx, 1); err != nil {
		t.Fatalf("publish: %v", err)
	}
	slot, err := b.ActiveSlot(ctx)
	if err != nil || slot != 1 {
		t.Fatalf("active slot = %d, err = %v", slot, err)
	}
	if err := b.Attach(ctx, datapath.Hook{Ifindex: ifi.Index, Ingress: true, Interface: host, Role: "test"}); err != nil {
		t.Fatalf("attach TCX: %v", err)
	}
	if err := b.Detach(ctx); err != nil {
		t.Fatalf("detach: %v", err)
	}
	t.Log("verifier load, rule publish and TCX attach succeeded")
}
