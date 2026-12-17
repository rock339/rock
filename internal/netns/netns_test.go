//go:build linux

package netns

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestPlanOrder(t *testing.T) {
	s := New(nil, 12345)
	plan := s.Plan()
	if len(plan) < 12 {
		t.Fatalf("plan has %d steps", len(plan))
	}
	if strings.Join(plan[0], " ") != "ip netns add rockns" {
		t.Errorf("step 0 = %v", plan[0])
	}
	find := func(substr string) []string {
		for _, step := range plan {
			if strings.Contains(strings.Join(step, " "), substr) {
				return step
			}
		}
		return nil
	}
	if find("addr replace 169.254.0.1/30 dev rock0") == nil {
		t.Errorf("missing host veth address step")
	}
	if find("addr replace 169.254.0.2/30 dev rock0peer") == nil {
		t.Errorf("missing peer veth address step")
	}
	if find("route replace default via 169.254.0.1 dev rock0peer") == nil {
		t.Errorf("missing rockns default route step")
	}
	rule := find("fwmark 0x8000000/0x8000000 table 2023")
	if rule == nil {
		t.Errorf("missing policy rule step")
	}
	local := find("local default dev lo")
	if local == nil {
		t.Errorf("missing local default route step")
	}
	if rule != nil && local != nil {
		ri, li := -1, -1
		for i, step := range plan {
			if strings.Join(step, " ") == strings.Join(rule, " ") {
				ri = i
			}
			if strings.Join(step, " ") == strings.Join(local, " ") {
				li = i
			}
		}
		if ri > li {
			t.Errorf("policy rule (%d) must precede local route (%d)", ri, li)
		}
	}
}

func TestUpStopsOnError(t *testing.T) {
	var ran []string
	s := New(func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if strings.Contains(strings.Join(args, " "), "netns add") {
			return errors.New("permission denied")
		}
		return nil
	}, 12345)
	err := s.Up()
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("err = %v", err)
	}
	if len(ran) < 3 {
		t.Fatalf("ran %d commands, want pre-clean + failing add", len(ran))
	}
}

func TestUpSkipsIPv6Failures(t *testing.T) {
	var n int
	s := New(func(name string, args ...string) error {
		n++
		for _, a := range args {
			if a == "-6" {
				return errors.New("ipv6 disabled")
			}
		}
		return nil
	}, 12345)
	s.hostMACFn = func() (net.HardwareAddr, error) {
		return net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}, nil
	}
	if err := s.Up(); err != nil {
		t.Fatal(err)
	}
	// pre-clean (2) + Plan + IPv4 neighbour + 2 best-effort IPv6 steps.
	if n != len(s.Plan())+5 {
		t.Fatalf("ran %d, want %d", n, len(s.Plan())+5)
	}
}

func TestUpConfiguresReplyNextHop(t *testing.T) {
	var ran []string
	s := New(func(name string, args ...string) error {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil
	}, 12345)
	s.hostMACFn = func() (net.HardwareAddr, error) {
		return net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}, nil
	}
	if err := s.Up(); err != nil {
		t.Fatal(err)
	}
	var neigh4, route6, neigh6 bool
	for _, c := range ran {
		if strings.Contains(c, "ip netns exec rockns ip neigh replace 169.254.0.1 lladdr aa:bb:cc:dd:ee:01 dev rock0peer nud permanent") {
			neigh4 = true
		}
		if strings.Contains(c, "ip netns exec rockns ip -6 route replace default via fe80::a8bb:ccff:fedd:ee01 dev rock0peer") {
			route6 = true
		}
		if strings.Contains(c, "ip netns exec rockns ip -6 neigh replace fe80::a8bb:ccff:fedd:ee01 lladdr aa:bb:cc:dd:ee:01 dev rock0peer nud permanent") {
			neigh6 = true
		}
	}
	if !neigh4 {
		t.Errorf("missing IPv4 gateway neighbour entry; ran: %v", ran)
	}
	if !route6 {
		t.Errorf("missing IPv6 default route")
	}
	if !neigh6 {
		t.Errorf("missing IPv6 gateway neighbour entry")
	}
}

func TestLinkLocalFromMAC(t *testing.T) {
	ll := linkLocalFromMAC(net.HardwareAddr{0x6a, 0x22, 0xea, 0x7c, 0x3a, 0x84})
	if got := ll.String(); got != "fe80::6822:eaff:fe7c:3a84" {
		t.Fatalf("link-local = %s", got)
	}
}
