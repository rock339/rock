package dns

import (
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
// The message copy happens after the lock is released: cache entries are
// immutable once stored, so the returned downstream copy costs nothing while
// other goroutines wait.
func (c *Cache) Get(name string, qtype uint16, now time.Time, optimistic time.Duration, staleReply uint32) (msg *mdns.Msg, stale bool, ok bool) {
	key := cacheKey{name, qtype}
	c.mu.Lock()
	e, found := c.m[cacheKey{name, qtype}]
	if !found {
		c.mu.Unlock()
		return nil, false, false
	}
	var adjust func(uint32) uint32
	switch {
	case now.Before(e.expiry):
		remain := uint32(e.expiry.Sub(now).Seconds())
		adjust = func(orig uint32) uint32 {
			if orig < remain {
				return orig
			}
			return remain
		}
	case optimistic > 0 && now.Before(e.expiry.Add(optimistic)):
		adjust = func(orig uint32) uint32 {
			if orig < staleReply {
				return orig
			}
			return staleReply
		}
		stale = true
	default:
		delete(c.m, key)
		c.mu.Unlock()
		return nil, false, false
	}
	src := e.msg
	c.mu.Unlock()
	return copyForClient(src, adjust), stale, true
}

func (c *Cache) Put(name string, qtype uint16, msg *mdns.Msg, bitmap []uint32, ips []netip.Addr, ttl time.Duration, now time.Time) {
	stored := msg.Copy()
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
	c.m[cacheKey{name, qtype}] = &cacheEntry{
		msg:    stored,
		stored: now,
		expiry: now.Add(ttl),
		bitmap: append([]uint32(nil), bitmap...),
		ips:    append([]netip.Addr(nil), ips...),
	}
}

// SetBitmap refreshes the bitmap of a cached entry after a rule reload so the
// API never reports the previous generation.
func (c *Cache) SetBitmap(name string, qtype uint16, bitmap []uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[cacheKey{name, qtype}]; ok {
		e.bitmap = append([]uint32(nil), bitmap...)
	}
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
