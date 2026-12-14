package datapath

import (
	"context"
	"fmt"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// Options configures object loading.
type Options struct {
	ObjectPath    string
	Generation    uint16
	TPROXYPort    uint32
	SoMark        uint32
	LANIfindex    uint32
	WANIfindex    uint32
	ConnStateSize uint32
	MaxRules      uint32
	Rock0Ifindex  uint32
	Rock0PeerMAC  [6]byte
}

// Hook identifies one TC attachment point.
type Hook struct {
	Ifindex   int
	Ingress   bool
	Interface string
	Role      string
	// Program overrides the default ingress/egress program, e.g. the
	// rock0peer or rock0 programs.
	Program string
}

// Backend is the datapath contract. The eBPF implementation talks to the
// kernel; the memory implementation is used by unit tests.
type Backend interface {
	Name() string
	Load(ctx context.Context, opts Options) error
	// ProgramPolicy writes the artifact into slot and returns the slot.
	ProgramPolicy(ctx context.Context, slot uint32, a *compiler.Artifact) error
	Publish(ctx context.Context, slot uint32) error
	ActiveSlot(ctx context.Context) (uint32, error)
	Attach(ctx context.Context, hook Hook) error
	Detach(ctx context.Context) error
	Stats(ctx context.Context) (map[uint32]uint64, error)
	Close() error
}

// ValidateSlot rejects out-of-range slots before touching maps.
func ValidateSlot(slot uint32) error {
	if slot >= ebpfabi.SlotCount {
		return fmt.Errorf("slot %d out of range (0..%d)", slot, ebpfabi.SlotCount-1)
	}
	return nil
}

// NextSlot returns the other slot.
func NextSlot(active uint32) uint32 { return (active + 1) % ebpfabi.SlotCount }
