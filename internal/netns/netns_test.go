//go:build linux

package netns

import (
	"errors"
	"strings"
	"testing"
)

func TestPlanOrder(t *testing.T) {
	s := New(nil, 12345)
	plan := s.Plan()
	if len(plan) < 9 {
		t.Fatalf("plan has %d steps", len(plan))
	}
	if strings.Join(plan[0], " ") != "ip netns add rockns" {
		t.Errorf("step 0 = %v", plan[0])
	}
	if !strings.Contains(strings.Join(plan[7], " "), "fwmark 0x8000000/0x8000000 table 2023") {
		t.Errorf("rule step = %v", plan[7])
	}
	if !strings.Contains(strings.Join(plan[8], " "), "local default dev lo") {
		t.Errorf("route step = %v", plan[8])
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
	if err := s.Up(); err != nil {
		t.Fatal(err)
	}
	if n != len(s.Plan())+2 {
		t.Fatalf("ran %d, want %d", n, len(s.Plan())+2)
	}
}
