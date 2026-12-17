package outbound

import (
	"context"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"sync"
	"time"
)

const failThreshold = 3

// memberState is per-group health for one member.
type memberState struct {
	alive   bool
	known   bool
	last    time.Duration
	history []time.Duration
	ema     time.Duration
	fails   int
}

// Group selects a member per connection. Health is reported by the checker;
// before the first probe a member is treated as alive-but-unknown.
type Group struct {
	name      string
	policy    string
	members   []Dialer
	tolerance time.Duration

	mu       sync.Mutex
	selected int
	lastPick int
	states   map[Dialer]*memberState
}

func NewGroup(name, policy string, members []Dialer, initial int) (*Group, error) {
	if len(members) == 0 {
		return nil, fmt.Errorf("group %q has no members", name)
	}
	switch policy {
	case "fixed", "select", "random", "min", "min_avg10", "min_moving_avg":
	default:
		return nil, fmt.Errorf("group %q: unsupported policy %q", name, policy)
	}
	if initial < 0 || initial >= len(members) {
		initial = 0
	}
	g := &Group{
		name:     name,
		policy:   policy,
		members:  members,
		selected: initial,
		lastPick: -1,
		states:   make(map[Dialer]*memberState, len(members)),
	}
	for _, d := range members {
		g.states[d] = &memberState{alive: true}
	}
	return g, nil
}

func (g *Group) Name() string { return g.name }

func (g *Group) Members() []Dialer { return append([]Dialer(nil), g.members...) }

// Health is a snapshot of one member's probe state.
type Health struct {
	Alive   bool
	Known   bool
	Last    time.Duration
	History []time.Duration
	EMA     time.Duration
	Fails   int
}

// HealthAt returns the probe state of the member at index.
func (g *Group) HealthAt(i int) (Health, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if i < 0 || i >= len(g.members) {
		return Health{}, false
	}
	s := g.states[g.members[i]]
	if s == nil {
		return Health{}, false
	}
	return Health{
		Alive:   s.alive,
		Known:   s.known,
		Last:    s.last,
		History: append([]time.Duration(nil), s.history...),
		EMA:     s.ema,
		Fails:   s.fails,
	}, true
}

// SetHealth installs a snapshot taken from a previous generation.
func (g *Group) SetHealth(i int, h Health) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if i < 0 || i >= len(g.members) {
		return
	}
	g.states[g.members[i]] = &memberState{
		alive:   h.Alive,
		known:   h.Known,
		last:    h.Last,
		history: append([]time.Duration(nil), h.History...),
		ema:     h.EMA,
		fails:   h.Fails,
	}
}

func (g *Group) SetTolerance(d time.Duration) {
	g.mu.Lock()
	g.tolerance = d
	g.mu.Unlock()
}

func (g *Group) SetSelected(i int) error {
	if i < 0 || i >= len(g.members) {
		return fmt.Errorf("group %q: member index %d out of range", g.name, i)
	}
	g.mu.Lock()
	g.selected = i
	g.mu.Unlock()
	return nil
}

func (g *Group) Selected() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.selected
}

// Report records one probe result for d.
func (g *Group) Report(d Dialer, ok bool, latency time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.states[d]
	if s == nil {
		return
	}
	if !ok {
		s.fails++
		s.known = true
		if s.fails >= failThreshold {
			s.alive = false
		}
		return
	}
	s.fails = 0
	s.alive = true
	s.known = true
	s.last = latency
	s.history = append(s.history, latency)
	if len(s.history) > 10 {
		s.history = s.history[len(s.history)-10:]
	}
	if s.ema == 0 {
		s.ema = latency
	} else {
		s.ema = time.Duration(float64(s.ema)*0.7 + float64(latency)*0.3)
	}
}

func (s *memberState) score(policy string) (time.Duration, bool) {
	if !s.known {
		return 0, false
	}
	switch policy {
	case "min":
		return s.last, true
	case "min_avg10":
		if len(s.history) == 0 {
			return 0, false
		}
		var sum time.Duration
		for _, v := range s.history {
			sum += v
		}
		return sum / time.Duration(len(s.history)), true
	case "min_moving_avg":
		return s.ema, true
	}
	return s.last, true
}

func (g *Group) pick() (Dialer, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch g.policy {
	case "fixed":
		return g.members[0], nil
	case "select":
		return g.members[g.selected], nil
	case "random":
		var alive []Dialer
		for _, d := range g.members {
			if s := g.states[d]; s != nil && s.alive {
				alive = append(alive, d)
			}
		}
		if len(alive) == 0 {
			return nil, ErrNoMember
		}
		return alive[mrand.IntN(len(alive))], nil
	}

	bestIdx := -1
	var bestScore time.Duration
	var firstUnknown = -1
	for i, d := range g.members {
		s := g.states[d]
		if s == nil || !s.alive {
			continue
		}
		if !s.known {
			if firstUnknown < 0 {
				firstUnknown = i
			}
			continue
		}
		sc, ok := s.score(g.policy)
		if !ok {
			continue
		}
		if bestIdx < 0 || sc < bestScore {
			bestIdx, bestScore = i, sc
		}
	}
	// Tolerance: keep the previous member unless the new best is clearly
	// better. This prevents flapping between near-equal latencies.
	if bestIdx >= 0 && g.lastPick >= 0 && g.lastPick < len(g.members) {
		prev := g.states[g.members[g.lastPick]]
		if prev != nil && prev.alive {
			if ps, ok := prev.score(g.policy); ok && bestScore+g.tolerance >= ps {
				bestIdx = g.lastPick
			}
		}
	}
	if bestIdx < 0 {
		bestIdx = firstUnknown
	}
	if bestIdx < 0 {
		return nil, ErrNoMember
	}
	g.lastPick = bestIdx
	return g.members[bestIdx], nil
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
