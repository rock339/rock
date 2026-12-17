package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"
)

// Bootstrap resolves DNS upstream host names out of band. It is deliberately
// limited to a plain DNS server addressed by an IP literal and it never uses
// an outbound dialer: resolving a proxied upstream must not depend on rock's
// own DNS path, otherwise a query could recurse into itself.
type Bootstrap struct {
	network string
	addr    string
	mark    uint32

	mu    sync.Mutex
	cache map[string]bootstrapEntry
}

type bootstrapEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

func NewBootstrap(raw string, mark uint32) (*Bootstrap, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("dns.bootstrap %q: %w", raw, err)
	}
	network := strings.ToLower(u.Scheme)
	switch network {
	case "udp", "tcp":
	default:
		return nil, fmt.Errorf("dns.bootstrap %q: scheme %q is not supported (want udp or tcp)", raw, u.Scheme)
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil {
		return nil, fmt.Errorf("dns.bootstrap %q: %q is not an IP literal", raw, host)
	}
	port := u.Port()
	if port == "" {
		port = "53"
	}
	return &Bootstrap{
		network: network,
		addr:    net.JoinHostPort(host, port),
		mark:    mark,
		cache:   map[string]bootstrapEntry{},
	}, nil
}

func (b *Bootstrap) Addr() string { return b.addr }

// Lookup returns one address for host, preferring IPv4. Results are cached
// with the answer TTL (clamped) so a proxied upstream does not pay a
// bootstrap round trip per query.
func (b *Bootstrap) Lookup(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ip.Unmap(), nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	b.mu.Lock()
	if e, ok := b.cache[host]; ok && time.Now().Before(e.expires) && len(e.addrs) > 0 {
		addrs := e.addrs
		b.mu.Unlock()
		return addrs[0], nil
	}
	b.mu.Unlock()

	addrs, ttl, err := b.query(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("dns.bootstrap: %q has no A/AAAA record", host)
	}
	// Sort v4 first so a dual-stack upstream keeps working on v4-only hosts.
	var v4, v6 []netip.Addr
	for _, a := range addrs {
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	ordered := append(append([]netip.Addr{}, v4...), v6...)
	b.mu.Lock()
	b.cache[host] = bootstrapEntry{addrs: ordered, expires: time.Now().Add(ttl)}
	b.mu.Unlock()
	return ordered[0], nil
}

// Resolve turns host:port into ip:port for a direct (unproxied) use.
func (b *Bootstrap) Resolve(ctx context.Context, hostport string) (string, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", err
	}
	ip, err := b.Lookup(ctx, host)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ip.String(), port), nil
}

func (b *Bootstrap) query(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
	client := &mdns.Client{Net: b.network, Timeout: 5 * time.Second, Dialer: upstreamDialer(b.mark)}
	ttl := uint32(60)
	var addrs []netip.Addr
	for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		req := new(mdns.Msg)
		req.SetQuestion(mdns.Fqdn(host), qtype)
		resp, _, err := client.ExchangeContext(ctx, req, b.addr)
		if err != nil {
			return nil, 0, fmt.Errorf("dns.bootstrap %s: %w", b.addr, err)
		}
		for _, rr := range resp.Answer {
			switch v := rr.(type) {
			case *mdns.A:
				if ip, ok := netip.AddrFromSlice(v.A); ok {
					addrs = append(addrs, ip.Unmap())
					ttl = minUint32(ttl, v.Hdr.Ttl)
				}
			case *mdns.AAAA:
				if ip, ok := netip.AddrFromSlice(v.AAAA); ok {
					addrs = append(addrs, ip.Unmap())
					ttl = minUint32(ttl, v.Hdr.Ttl)
				}
			}
		}
	}
	d := time.Duration(ttl) * time.Second
	if d < 30*time.Second {
		d = 30 * time.Second
	}
	if d > time.Hour {
		d = time.Hour
	}
	return addrs, d, nil
}

func minUint32(a, b uint32) uint32 {
	if b == 0 {
		return a
	}
	if a == 0 || b < a {
		return b
	}
	return a
}
