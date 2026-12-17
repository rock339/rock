package dns

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

type cacheKey struct {
	name  string
	qtype uint16
}

type cacheEntry struct {
	msg        *mdns.Msg
	stored     time.Time
	expiry     time.Time
	bitmap     []uint32
	ips        []netip.Addr
	refreshing bool

	// Packed response template (OPT TTLs untouched) used for allocation-light
	// cache hits. wireValid is false when packing failed and the legacy
	// deep-copy path must be used.
	wireValid bool
	wire      []byte
	ttlOff    []int
	ttlBase   []uint32
}

type Cache struct {
	mu  sync.Mutex
	m   map[cacheKey]*cacheEntry
	max int
}

func NewCache(max int) *Cache {
	if max <= 0 {
		max = 8192
	}
	return &Cache{m: map[cacheKey]*cacheEntry{}, max: max}
}

func copyForClient(msg *mdns.Msg, ttl func(uint32) uint32) *mdns.Msg {
	out := msg.Copy()
	for _, sec := range [][]mdns.RR{out.Answer, out.Ns, out.Extra} {
		for _, rr := range sec {
			if rr.Header().Rrtype == mdns.TypeOPT {
				continue
			}
			rr.Header().Ttl = ttl(rr.Header().Ttl)
		}
	}
	return out
}

// Get returns a fresh answer, or a stale answer within the optimistic window.
func (c *Cache) Get(name string, qtype uint16, now time.Time, optimistic time.Duration, staleReply uint32) (msg *mdns.Msg, stale bool, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, found := c.m[cacheKey{name, qtype}]
	if !found {
		return nil, false, false
	}
	if now.Before(e.expiry) {
		remain := uint32(e.expiry.Sub(now).Seconds())
		return copyForClient(e.msg, func(orig uint32) uint32 {
			if orig < remain {
				return orig
			}
			return remain
		}), false, true
	}
	if optimistic > 0 && now.Before(e.expiry.Add(optimistic)) {
		return copyForClient(e.msg, func(orig uint32) uint32 {
			if orig < staleReply {
				return orig
			}
			return staleReply
		}), true, true
	}
	delete(c.m, cacheKey{name, qtype})
	return nil, false, false
}

func (c *Cache) Put(name string, qtype uint16, msg *mdns.Msg, bitmap []uint32, ips []netip.Addr, ttl time.Duration, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		var oldest cacheKey
		var oldestT time.Time
		first := true
		for k, e := range c.m {
			if first || e.stored.Before(oldestT) {
				oldest, oldestT, first = k, e.stored, false
			}
		}
		delete(c.m, oldest)
	}
	stored := msg.Copy()
	wire, offs, base, ok := buildWireTemplate(stored)
	c.m[cacheKey{name, qtype}] = &cacheEntry{
		msg:       stored,
		stored:    now,
		expiry:    now.Add(ttl),
		bitmap:    append([]uint32(nil), bitmap...),
		ips:       append([]netip.Addr(nil), ips...),
		wireValid: ok,
		wire:      wire,
		ttlOff:    offs,
		ttlBase:   base,
	}
}

// CacheHit is a cached response prepared for one request. Wire is the packed
// template with ID and remaining TTLs patched; Msg is set only when the
// template cannot be used (truncation needed or template unavailable) and the
// caller must run the legacy truncate+pack path.
type CacheHit struct {
	Wire  []byte
	Msg   *mdns.Msg
	Stale bool
}

// GetForClient returns a ready-to-send response for a cached name.
func (c *Cache) GetForClient(name string, qtype uint16, now time.Time, optimistic time.Duration, staleReply uint32, id uint16, maxSize int) (CacheHit, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, found := c.m[cacheKey{name, qtype}]
	if !found {
		return CacheHit{}, false
	}
	var stale bool
	var ttlFor func(uint32) uint32
	if now.Before(e.expiry) {
		remain := uint32(e.expiry.Sub(now).Seconds())
		ttlFor = func(orig uint32) uint32 {
			if orig < remain {
				return orig
			}
			return remain
		}
	} else if optimistic > 0 && now.Before(e.expiry.Add(optimistic)) {
		stale = true
		ttlFor = func(orig uint32) uint32 {
			if orig < staleReply {
				return orig
			}
			return staleReply
		}
	} else {
		delete(c.m, cacheKey{name, qtype})
		return CacheHit{}, false
	}
	if e.wireValid && len(e.wire) <= maxSize {
		out := make([]byte, len(e.wire))
		copy(out, e.wire)
		binary.BigEndian.PutUint16(out[0:2], id)
		for i, off := range e.ttlOff {
			if off+4 <= len(out) {
				binary.BigEndian.PutUint32(out[off:off+4], ttlFor(e.ttlBase[i]))
			}
		}
		return CacheHit{Wire: out, Stale: stale}, true
	}
	msg := copyForClient(e.msg, ttlFor)
	msg.Id = id
	return CacheHit{Msg: msg, Stale: stale}, true
}

func skipWireName(w []byte, off int) (int, bool) {
	for {
		if off >= len(w) {
			return 0, false
		}
		l := int(w[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(w) {
				return 0, false
			}
			return off + 2, true
		}
		if l&0xC0 != 0 {
			return 0, false
		}
		off += 1 + l
		if off > len(w) {
			return 0, false
		}
	}
}

// buildWireTemplate packs msg once and records the TTL fields of every
// non-OPT resource record so cache hits can patch IDs/TTLs without copying or
// repacking the message.
func buildWireTemplate(msg *mdns.Msg) ([]byte, []int, []uint32, bool) {
	wire, err := msg.Pack()
	if err != nil || len(wire) < 12 {
		return nil, nil, nil, false
	}
	qd := int(binary.BigEndian.Uint16(wire[4:6]))
	an := int(binary.BigEndian.Uint16(wire[6:8]))
	ns := int(binary.BigEndian.Uint16(wire[8:10]))
	ar := int(binary.BigEndian.Uint16(wire[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		n, ok := skipWireName(wire, off)
		if !ok || n+4 > len(wire) {
			return nil, nil, nil, false
		}
		off = n + 4
	}
	var offs []int
	var base []uint32
	for i := 0; i < an+ns+ar; i++ {
		n, ok := skipWireName(wire, off)
		if !ok || n+10 > len(wire) {
			return nil, nil, nil, false
		}
		typ := binary.BigEndian.Uint16(wire[n : n+2])
		rdlen := int(binary.BigEndian.Uint16(wire[n+8 : n+10]))
		if n+10+rdlen > len(wire) {
			return nil, nil, nil, false
		}
		if typ != mdns.TypeOPT {
			offs = append(offs, n+4)
			base = append(base, binary.BigEndian.Uint32(wire[n+4:n+8]))
		}
		off = n + 10 + rdlen
	}
	if off != len(wire) {
		return nil, nil, nil, false
	}
	return wire, offs, base, true
}

func (c *Cache) MarkRefreshing(name string, qtype uint16, v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[cacheKey{name, qtype}]; ok {
		e.refreshing = v
	}
}

func (c *Cache) Refreshing(name string, qtype uint16) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[cacheKey{name, qtype}]
	return ok && e.refreshing
}

// DomainBitmapForIP returns the bitmap projected for ip: the bitmap of the
// most recent cached answer that contained ip. ok is false when no cached
// answer contains ip (the kernel would have no entry either).
func (c *Cache) DomainBitmapForIP(ip netip.Addr) ([32]uint32, bool) {
	var out [32]uint32
	if !ip.IsValid() {
		return out, false
	}
	target := ip.Unmap()
	c.mu.Lock()
	defer c.mu.Unlock()
	found := false
	var latest time.Time
	for _, e := range c.m {
		if len(e.bitmap) != 32 {
			continue
		}
		contains := false
		for _, a := range e.ips {
			if a.Unmap() == target {
				contains = true
				break
			}
		}
		if !contains {
			continue
		}
		if found && !e.stored.After(latest) {
			continue
		}
		found = true
		latest = e.stored
		for i := 0; i < 32; i++ {
			out[i] = e.bitmap[i]
		}
	}
	return out, found
}

// Entry is one observable cache record.
type Entry struct {
	Name       string
	QType      uint16
	Stored     time.Time
	Expiry     time.Time
	Bitmap     []uint32
	IPs        []netip.Addr
	Refreshing bool
}

// Entries returns a copy of the cache for the API.
func (c *Cache) Entries() []Entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Entry, 0, len(c.m))
	for k, e := range c.m {
		out = append(out, Entry{
			Name:       k.name,
			QType:      k.qtype,
			Stored:     e.stored,
			Expiry:     e.expiry,
			Bitmap:     append([]uint32(nil), e.bitmap...),
			IPs:        append([]netip.Addr(nil), e.ips...),
			Refreshing: e.refreshing,
		})
	}
	return out
}

// Flush empties the cache and returns how many entries were dropped.
func (c *Cache) Flush() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.m)
	c.m = map[cacheKey]*cacheEntry{}
	return n
}

// Len reports the number of cached names.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// Snapshot returns all cached entries for bitmap re-projection after reload.
func (c *Cache) Snapshot() []struct {
	Name   string
	QType  uint16
	Bitmap []uint32
	IPs    []netip.Addr
} {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]struct {
		Name   string
		QType  uint16
		Bitmap []uint32
		IPs    []netip.Addr
	}, 0, len(c.m))
	for k, e := range c.m {
		out = append(out, struct {
			Name   string
			QType  uint16
			Bitmap []uint32
			IPs    []netip.Addr
		}{k.name, k.qtype, append([]uint32(nil), e.bitmap...), append([]netip.Addr(nil), e.ips...)})
	}
	return out
}
