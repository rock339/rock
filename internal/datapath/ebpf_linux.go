//go:build linux

package datapath

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/pkg/ebpfabi"
	"golang.org/x/sys/unix"
)

// EBPF is the real kernel backend.
type EBPF struct {
	coll  *ebpf.Collection
	links []link.Link
	opts  Options

	rules      *ebpf.Map
	rulesMeta  *ebpf.Map
	active     *ebpf.Map
	lpm        *ebpf.Map
	conn       *ebpf.Map
	stats      *ebpf.Map
	redirect   *ebpf.Map
	listen     *ebpf.Map
	domainBits *ebpf.Map
	// innerMax/innerFlags mirror the LPM template in the object. Map-in-map
	// requires every inner map to match the template exactly.
	innerMax   uint32
	innerFlags uint32
}

func NewEBPF() *EBPF { return &EBPF{} }

func (b *EBPF) Name() string { return "ebpf" }

func (b *EBPF) Load(ctx context.Context, opts Options) error {
	raw, err := ObjectBytes(opts.ObjectPath)
	if err != nil {
		return err
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("parse eBPF object: %w", err)
	}
	params := ebpfabi.Params{
		TPROXYPort:   opts.TPROXYPort,
		Generation:   opts.Generation,
		SoMark:       opts.SoMark,
		LanIfindex:   opts.LANIfindex,
		WanIfindex:   opts.WANIfindex,
		MaxRules:     ebpfabi.MaxMatchSets,
		Rock0Ifindex: opts.Rock0Ifindex,
	}
	copy(params.Rock0PeerMAC[:], opts.Rock0PeerMAC[:])
	if v, ok := spec.Variables["PARAM"]; ok {
		if err := v.Set(params); err != nil {
			return fmt.Errorf("set PARAM: %w", err)
		}
	}
	if opts.ConnStateSize > 0 {
		if m, ok := spec.Maps[ebpfabi.MapConnState]; ok {
			m.MaxEntries = opts.ConnStateSize
		}
	}
	// Best effort: older kernels charge map memory to RLIMIT_MEMLOCK.
	_ = rlimit.RemoveMemlock()
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load eBPF collection: %w", err)
	}
	b.coll = coll
	b.opts = opts
	b.rules = coll.Maps[ebpfabi.MapRules]
	b.rulesMeta = coll.Maps[ebpfabi.MapRulesMeta]
	b.active = coll.Maps[ebpfabi.MapActiveSlot]
	b.lpm = coll.Maps[ebpfabi.MapLPM]
	b.conn = coll.Maps[ebpfabi.MapConnState]
	b.stats = coll.Maps[ebpfabi.MapStats]
	b.redirect = coll.Maps[ebpfabi.MapRedirect]
	b.listen = coll.Maps[ebpfabi.MapListenSock]
	b.domainBits = coll.Maps[ebpfabi.MapDomainBits]
	b.innerMax = ebpfabi.MaxLPMEntries
	b.innerFlags = unix.BPF_F_NO_PREALLOC
	if spec.Maps[ebpfabi.MapLPM] != nil && spec.Maps[ebpfabi.MapLPM].InnerMap != nil {
		tpl := spec.Maps[ebpfabi.MapLPM].InnerMap
		b.innerMax = tpl.MaxEntries
		b.innerFlags = tpl.Flags
	}
	for _, name := range []string{ebpfabi.MapRules, ebpfabi.MapRulesMeta, ebpfabi.MapActiveSlot, ebpfabi.MapLPM, ebpfabi.MapRedirect, ebpfabi.MapListenSock, ebpfabi.MapDomainBits} {
		if coll.Maps[name] == nil {
			coll.Close()
			return fmt.Errorf("object is missing map %q", name)
		}
	}
	for _, name := range []string{ebpfabi.ProgIngress, ebpfabi.ProgEgress, ebpfabi.ProgRock0Peer, ebpfabi.ProgRock0} {
		if coll.Programs[name] == nil {
			coll.Close()
			return fmt.Errorf("object is missing program %q", name)
		}
	}
	return nil
}

func (b *EBPF) ProgramPolicy(ctx context.Context, slot uint32, a *compiler.Artifact) error {
	if err := ValidateSlot(slot); err != nil {
		return err
	}
	if b.coll == nil {
		return ErrUnavailable
	}
	base := slot * ebpfabi.MaxMatchSets
	for i, ms := range a.Rules {
		if err := b.rules.Update(base+uint32(i), ms, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("write rule %d into slot %d: %w", i, slot, err)
		}
	}
	if err := b.rulesMeta.Update(slot, uint32(len(a.Rules)), ebpf.UpdateAny); err != nil {
		return fmt.Errorf("write rule count for slot %d: %w", slot, err)
	}
	for i, set := range a.LPM {
		inner, err := newLPMMap(set, b.innerMax, b.innerFlags)
		if err != nil {
			return fmt.Errorf("build LPM %d: %w", i, err)
		}
		idx := base + uint32(i)
		if err := b.lpm.Update(idx, inner, ebpf.UpdateAny); err != nil {
			inner.Close()
			return fmt.Errorf("install LPM %d at %d: %w", i, idx, err)
		}
		inner.Close()
	}
	return nil
}

func newLPMMap(set compiler.LPMSet, maxEntries, flags uint32) (*ebpf.Map, error) {
	if len(set.Prefixes) == 0 {
		return nil, fmt.Errorf("empty prefix set")
	}
	if uint32(len(set.Prefixes)) > maxEntries {
		return nil, fmt.Errorf("set has %d prefixes, template allows %d", len(set.Prefixes), maxEntries)
	}
	// MaxEntries and Flags must equal the outer map's inner template, or the
	// kernel rejects the update. BPF_F_NO_PREALLOC makes the footprint depend
	// on inserted prefixes, not on MaxEntries.
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LPMTrie,
		KeySize:    20,
		ValueSize:  4,
		MaxEntries: maxEntries,
		Flags:      flags,
	})
	if err != nil {
		return nil, err
	}
	for _, p := range set.Prefixes {
		k := lpmKey(p)
		v := uint32(1)
		if err := m.Update(k, v, ebpf.UpdateAny); err != nil {
			m.Close()
			return nil, fmt.Errorf("insert %s: %w", p, err)
		}
	}
	return m, nil
}

func lpmKey(p netip.Prefix) ebpfabi.LPMKey {
	k := ebpfabi.LPMKey{}
	addr := p.Addr()
	if addr.Is4() {
		k.PrefixLen = 96 + uint32(p.Bits())
		a4 := addr.As4()
		copy(k.Data[12:], a4[:])
		return k
	}
	k.PrefixLen = uint32(p.Bits())
	a16 := addr.As16()
	copy(k.Data[:], a16[:])
	return k
}

func (b *EBPF) Publish(ctx context.Context, slot uint32) error {
	if err := ValidateSlot(slot); err != nil {
		return err
	}
	if b.active == nil {
		return ErrUnavailable
	}
	var count uint32
	if err := b.rulesMeta.Lookup(slot, &count); err != nil {
		return fmt.Errorf("read rule count for slot %d: %w", slot, err)
	}
	if count == 0 {
		return fmt.Errorf("slot %d has no rules; refusing to publish an empty policy", slot)
	}
	return b.active.Update(uint32(0), slot, ebpf.UpdateAny)
}

func (b *EBPF) ActiveSlot(ctx context.Context) (uint32, error) {
	if b.active == nil {
		return 0, ErrUnavailable
	}
	var slot uint32
	if err := b.active.Lookup(uint32(0), &slot); err != nil {
		return 0, err
	}
	return slot, nil
}

func (b *EBPF) Attach(ctx context.Context, hook Hook) error {
	if b.coll == nil {
		return ErrUnavailable
	}
	progName := hook.Program
	attach := ebpf.AttachTCXIngress
	if progName == "" {
		progName = ebpfabi.ProgIngress
	}
	if !hook.Ingress {
		attach = ebpf.AttachTCXEgress
		if hook.Program == "" {
			progName = ebpfabi.ProgEgress
		}
	}
	prog := b.coll.Programs[progName]
	if prog == nil {
		return fmt.Errorf("object is missing program %q", progName)
	}
	l, err := link.AttachTCX(link.TCXOptions{
		Program:   prog,
		Interface: hook.Ifindex,
		Attach:    attach,
	})
	if err != nil {
		return fmt.Errorf("attach %s on %s(%d): %w", progName, hook.Interface, hook.Ifindex, err)
	}
	b.links = append(b.links, l)
	return nil
}

func (b *EBPF) Detach(ctx context.Context) error {
	var first error
	for _, l := range b.links {
		if err := l.Close(); err != nil && first == nil {
			first = err
		}
	}
	b.links = nil
	return first
}

// UpdateDomainBitmap writes the domain bitmap for ip into the active slot.
func (b *EBPF) UpdateDomainBitmap(ip netip.Addr, bitmap [32]uint32) error {
	if b.domainBits == nil {
		return ErrUnavailable
	}
	slot, err := b.ActiveSlot(context.Background())
	if err != nil {
		return err
	}
	var key ebpfabi.DomainKey
	key.Slot = slot
	if ip.Is4() {
		a := ip.As4()
		copy(key.Addr[12:], a[:])
	} else {
		a := ip.As16()
		copy(key.Addr[:], a[:])
	}
	return b.domainBits.Update(key, ebpfabi.DomainBitmap(bitmap), ebpf.UpdateAny)
}

// SetTCPListener publishes a listening socket into rock_listen_sock.
func (b *EBPF) SetTCPListener(key uint32, ln *net.TCPListener) error {
	if b.listen == nil || ln == nil {
		return ErrUnavailable
	}
	rc, err := ln.SyscallConn()
	if err != nil {
		return err
	}
	var updateErr error
	if err := rc.Control(func(fd uintptr) {
		updateErr = b.listen.Update(key, uint32(fd), ebpf.UpdateAny)
	}); err != nil {
		return err
	}
	return updateErr
}

// SetUDPListener publishes the dual-stack UDP tproxy socket.
func (b *EBPF) SetUDPListener(pc *net.UDPConn) error {
	if b.listen == nil || pc == nil {
		return ErrUnavailable
	}
	rc, err := pc.SyscallConn()
	if err != nil {
		return err
	}
	var updateErr error
	if err := rc.Control(func(fd uintptr) {
		updateErr = b.listen.Update(ebpfabi.ListenUDP, uint32(fd), ebpf.UpdateAny)
	}); err != nil {
		return err
	}
	return updateErr
}

func (b *EBPF) Stats(ctx context.Context) (map[uint32]uint64, error) {
	out := map[uint32]uint64{}
	if b.stats == nil {
		return out, nil
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, err
	}
	for k := uint32(0); k < ebpfabi.StatMax; k++ {
		vals := make([]uint64, cpus)
		if err := b.stats.Lookup(k, &vals); err != nil {
			continue
		}
		var sum uint64
		for _, v := range vals {
			sum += v
		}
		out[k] = sum
	}
	return out, nil
}

// SweepConnState deletes entries older than ttl. It is called by the daemon's
// janitor and is a no-op when the map is absent.
func (b *EBPF) SweepConnState(nowNS uint64, ttlNS uint64) (int, error) {
	deleted := 0
	if b.conn != nil {
		var key ebpfabi.Tuple
		var val ebpfabi.ConnState
		it := b.conn.Iterate()
		var expired []ebpfabi.Tuple
		for it.Next(&key, &val) {
			if val.LastSeenNS == 0 || nowNS > val.LastSeenNS+ttlNS {
				expired = append(expired, key)
			}
		}
		if err := it.Err(); err != nil {
			return deleted, err
		}
		for _, k := range expired {
			if err := b.conn.Delete(k); err == nil {
				deleted++
			}
		}
	}
	if b.redirect != nil {
		var key ebpfabi.RedirectKey
		var val ebpfabi.RedirectEntry
		it := b.redirect.Iterate()
		var expired []ebpfabi.RedirectKey
		for it.Next(&key, &val) {
			if val.LastSeenNS == 0 || nowNS > val.LastSeenNS+ttlNS {
				expired = append(expired, key)
			}
		}
		if err := it.Err(); err != nil {
			return deleted, err
		}
		for _, k := range expired {
			if err := b.redirect.Delete(k); err == nil {
				deleted++
			}
		}
	}
	return deleted, nil
}

// ClearDomainSlot removes all cached domain bitmaps for a slot before it is
// published. The inactive slot is otherwise reused with entries from an older
// rule generation.
func (b *EBPF) ClearDomainSlot(slot uint32) error {
	if b.domainBits == nil {
		return nil
	}
	var key ebpfabi.DomainKey
	var val ebpfabi.DomainBitmap
	it := b.domainBits.Iterate()
	var keys []ebpfabi.DomainKey
	for it.Next(&key, &val) {
		if key.Slot == slot {
			keys = append(keys, key)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, k := range keys {
		if err := b.domainBits.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

func (b *EBPF) Close() error {
	_ = b.Detach(context.Background())
	if b.coll != nil {
		b.coll.Close()
		b.coll = nil
	}
	return nil
}
