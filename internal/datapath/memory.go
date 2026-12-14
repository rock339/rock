package datapath

import (
	"context"
	"sync"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// Memory is a Backend used by unit tests. It models the same slot semantics
// as the kernel maps without requiring privileges.
type Memory struct {
	mu        sync.Mutex
	opts      Options
	loaded    bool
	active    uint32
	published bool
	slots     [ebpfabi.SlotCount][]ebpfabi.MatchSet
	lpm       [ebpfabi.SlotCount][]compiler.LPMSet
	hooks     []Hook
	stats     map[uint32]uint64
}

func NewMemory() *Memory {
	return &Memory{stats: map[uint32]uint64{}}
}

func (m *Memory) Name() string { return "memory" }

func (m *Memory) Load(ctx context.Context, opts Options) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opts = opts
	m.loaded = true
	return nil
}

func (m *Memory) ProgramPolicy(ctx context.Context, slot uint32, a *compiler.Artifact) error {
	if err := ValidateSlot(slot); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.loaded {
		return ErrUnavailable
	}
	m.slots[slot] = append([]ebpfabi.MatchSet(nil), a.Rules...)
	m.lpm[slot] = append([]compiler.LPMSet(nil), a.LPM...)
	return nil
}

func (m *Memory) Publish(ctx context.Context, slot uint32) error {
	if err := ValidateSlot(slot); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.loaded {
		return ErrUnavailable
	}
	if len(m.slots[slot]) == 0 {
		return ErrUnavailable
	}
	m.active = slot
	m.published = true
	return nil
}

func (m *Memory) ActiveSlot(ctx context.Context) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active, nil
}

func (m *Memory) Attach(ctx context.Context, hook Hook) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hooks = append(m.hooks, hook)
	return nil
}

func (m *Memory) Detach(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hooks = nil
	return nil
}

func (m *Memory) Stats(ctx context.Context) (map[uint32]uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[uint32]uint64, len(m.stats))
	for k, v := range m.stats {
		out[k] = v
	}
	return out, nil
}

func (m *Memory) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loaded = false
	return nil
}

// SlotRules returns the rules programmed into a slot (tests only).
func (m *Memory) SlotRules(slot uint32) []ebpfabi.MatchSet {
	m.mu.Lock()
	defer m.mu.Unlock()
	if slot >= ebpfabi.SlotCount {
		return nil
	}
	return append([]ebpfabi.MatchSet(nil), m.slots[slot]...)
}

// Hooks returns the recorded attachments (tests only).
func (m *Memory) Hooks() []Hook {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Hook(nil), m.hooks...)
}
