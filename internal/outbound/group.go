package outbound

import (
	"context"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"sync/atomic"
)

// Group selects a member per connection. P2 implements fixed and select;
// random is trivial; min* falls back to the first member until health checks
// land in P4.
type Group struct {
	name     string
	policy   string
	members  []Dialer
	selected atomic.Int32
}

func NewGroup(name, policy string, members []Dialer, initial int) (*Group, error) {
	if len(members) == 0 {
		return nil, fmt.Errorf("group %q has no members", name)
	}
	switch policy {
	case "fixed", "select", "random", "min", "min_moving_avg":
	default:
		return nil, fmt.Errorf("group %q: unsupported policy %q", name, policy)
	}
	if initial < 0 || initial >= len(members) {
		initial = 0
	}
	g := &Group{name: name, policy: policy, members: members}
	g.selected.Store(int32(initial))
	return g, nil
}

func (g *Group) Name() string { return g.name }

func (g *Group) Members() []Dialer { return append([]Dialer(nil), g.members...) }

func (g *Group) SetSelected(i int) error {
	if i < 0 || i >= len(g.members) {
		return fmt.Errorf("group %q: member index %d out of range", g.name, i)
	}
	g.selected.Store(int32(i))
	return nil
}

func (g *Group) Selected() int { return int(g.selected.Load()) }

func (g *Group) pick() (Dialer, error) {
	if len(g.members) == 0 {
		return nil, ErrNoMember
	}
	switch g.policy {
	case "random":
		return g.members[mrand.IntN(len(g.members))], nil
	case "select":
		return g.members[int(g.selected.Load())], nil
	default:
		return g.members[0], nil
	}
}

func (g *Group) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d, err := g.pick()
	if err != nil {
		return nil, err
	}
	return d.DialContext(ctx, network, addr)
}

func (g *Group) NewPacketConn(ctx context.Context) (PacketConn, error) {
	d, err := g.pick()
	if err != nil {
		return nil, err
	}
	return d.NewPacketConn(ctx)
}

func (g *Group) Close() error {
	var first error
	for _, d := range g.members {
		if err := d.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
