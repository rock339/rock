// Package ctrl owns the datapath generation state machine. It is deliberately
// small: one writer, two slots, and a publish step that is a single map write.
package ctrl

import (
	"context"
	"fmt"
	"sync"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/datapath"
)

// Manager serializes policy publication.
type Manager struct {
	mu         sync.Mutex
	b          datapath.Backend
	generation uint16
	previous   uint32
	hasPrev    bool
}

func NewManager(b datapath.Backend) *Manager {
	return &Manager{b: b}
}

// Apply programs the inactive slot and publishes it. On error the active
// policy is untouched.
func (m *Manager) Apply(ctx context.Context, a *compiler.Artifact) (slot uint32, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	active, err := m.b.ActiveSlot(ctx)
	if err != nil {
		return 0, fmt.Errorf("read active slot: %w", err)
	}
	if err := datapath.ValidateSlot(active); err != nil {
		return 0, err
	}
	next := datapath.NextSlot(active)
	// The inactive slot may contain domain bitmaps from an older rule
	// generation. Clear it before it becomes active again.
	if cleaner, ok := m.b.(interface{ ClearDomainSlot(uint32) error }); ok {
		if err := cleaner.ClearDomainSlot(next); err != nil {
			return 0, fmt.Errorf("clear domain bitmaps in slot %d: %w", next, err)
		}
	}
	if err := m.b.ProgramPolicy(ctx, next, a); err != nil {
		return 0, fmt.Errorf("program slot %d: %w", next, err)
	}
	if err := m.b.Publish(ctx, next); err != nil {
		return 0, fmt.Errorf("publish slot %d: %w", next, err)
	}
	m.previous = active
	m.hasPrev = true
	m.generation++
	return next, nil
}

// Rollback republishes the slot that was active before the last Apply.
func (m *Manager) Rollback(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasPrev {
		return fmt.Errorf("no previous generation to roll back to")
	}
	if err := m.b.Publish(ctx, m.previous); err != nil {
		return fmt.Errorf("rollback publish: %w", err)
	}
	return nil
}

// Active returns the slot currently serving traffic.
func (m *Manager) Active(ctx context.Context) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.b.ActiveSlot(ctx)
}

// Generation returns how many successful swaps this manager performed.
func (m *Manager) Generation() uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.generation
}
