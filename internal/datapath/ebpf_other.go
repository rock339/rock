//go:build !linux

package datapath

import (
	"context"

	"github.com/rockproxy/rock/internal/compiler"
)

// EBPF is unavailable outside Linux; every operation returns ErrUnavailable.
type EBPF struct{}

func NewEBPF() *EBPF { return &EBPF{} }

func (b *EBPF) Name() string { return "ebpf" }
func (b *EBPF) Load(ctx context.Context, opts Options) error {
	return ErrUnavailable
}
func (b *EBPF) ProgramPolicy(ctx context.Context, slot uint32, a *compiler.Artifact) error {
	return ErrUnavailable
}
func (b *EBPF) Publish(ctx context.Context, slot uint32) error { return ErrUnavailable }
func (b *EBPF) ActiveSlot(ctx context.Context) (uint32, error) {
	return 0, ErrUnavailable
}
func (b *EBPF) Attach(ctx context.Context, hook Hook) error { return ErrUnavailable }
func (b *EBPF) Detach(ctx context.Context) error            { return ErrUnavailable }
func (b *EBPF) Stats(ctx context.Context) (map[uint32]uint64, error) {
	return nil, ErrUnavailable
}
func (b *EBPF) Close() error { return nil }
