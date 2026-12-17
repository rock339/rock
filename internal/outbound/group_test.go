package outbound

import (
	"context"
	"net"
	"testing"
	"time"
)

type namedDialer struct{ n string }

func (d *namedDialer) Name() string { return d.n }
func (d *namedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, ErrUnsupportedNet
}
func (d *namedDialer) NewPacketConn(ctx context.Context) (PacketConn, error) {
	return nil, ErrUnsupportedNet
}
func (d *namedDialer) Close() error { return nil }

func TestMinPolicies(t *testing.T) {
	a, b, c := &namedDialer{"a"}, &namedDialer{"b"}, &namedDialer{"c"}
	g, err := NewGroup("g", "min", []Dialer{a, b, c}, 0)
	if err != nil {
		t.Fatal(err)
	}
	g.SetTolerance(10 * time.Millisecond)
	g.Report(a, true, 50*time.Millisecond)
	g.Report(b, true, 100*time.Millisecond)
	g.Report(c, true, 30*time.Millisecond)
	if d, _ := g.pick(); d.Name() != "c" {
		t.Fatalf("pick = %s, want c", d.Name())
	}
	// Small change within tolerance: keep c.
	g.Report(c, true, 35*time.Millisecond)
	if d, _ := g.pick(); d.Name() != "c" {
		t.Fatalf("tolerance pick = %s", d.Name())
	}
	// a becomes clearly better: switch.
	g.Report(a, true, 10*time.Millisecond)
	if d, _ := g.pick(); d.Name() != "a" {
		t.Fatalf("switch pick = %s", d.Name())
	}
	// a dies after three failures: fall back to c.
	for i := 0; i < 3; i++ {
		g.Report(a, false, 0)
	}
	if d, _ := g.pick(); d.Name() != "c" {
		t.Fatalf("dead pick = %s", d.Name())
	}
}

func TestAvgAndMovingAverage(t *testing.T) {
	a, b := &namedDialer{"a"}, &namedDialer{"b"}
	g, _ := NewGroup("g", "min_avg10", []Dialer{a, b}, 0)
	g.Report(a, true, 100*time.Millisecond)
	g.Report(a, true, 100*time.Millisecond)
	g.Report(b, true, 50*time.Millisecond)
	if d, _ := g.pick(); d.Name() != "b" {
		t.Fatalf("avg pick = %s", d.Name())
	}
	g2, _ := NewGroup("g2", "min_moving_avg", []Dialer{a, b}, 0)
	g2.Report(a, true, 10*time.Millisecond)
	g2.Report(b, true, 100*time.Millisecond)
	if d, _ := g2.pick(); d.Name() != "a" {
		t.Fatalf("ema pick = %s", d.Name())
	}
}

func TestAllDead(t *testing.T) {
	a := &namedDialer{"a"}
	g, _ := NewGroup("g", "min", []Dialer{a}, 0)
	for i := 0; i < 3; i++ {
		g.Report(a, false, 0)
	}
	if _, err := g.pick(); err != ErrNoMember {
		t.Fatalf("err = %v", err)
	}
}

func TestUnknownBeforeProbe(t *testing.T) {
	a, b := &namedDialer{"a"}, &namedDialer{"b"}
	g, _ := NewGroup("g", "min", []Dialer{a, b}, 0)
	if d, err := g.pick(); err != nil || d.Name() != "a" {
		t.Fatalf("pick = %v %v", d, err)
	}
}

func TestFixedSelectRandom(t *testing.T) {
	a, b := &namedDialer{"a"}, &namedDialer{"b"}
	f, _ := NewGroup("f", "fixed", []Dialer{a, b}, 1)
	if d, _ := f.pick(); d.Name() != "a" {
		t.Fatal("fixed must use member 0")
	}
	s, _ := NewGroup("s", "select", []Dialer{a, b}, 0)
	_ = s.SetSelected(1)
	if d, _ := s.pick(); d.Name() != "b" {
		t.Fatal("select index")
	}
	r, _ := NewGroup("r", "random", []Dialer{a, b}, 0)
	r.Report(a, false, 0)
	r.Report(a, false, 0)
	r.Report(a, false, 0)
	if d, _ := r.pick(); d.Name() != "b" {
		t.Fatal("random must skip dead")
	}
}
