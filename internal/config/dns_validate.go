package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

// ValidateDNS checks that DNS routing references only defined upstreams and
// the documented built-ins. P1 does not execute DNS yet, but a config that
// names a missing upstream must fail at validate time, not at first query.
func ValidateDNS(c *Config) error {
	if c == nil {
		return nil
	}
	if err := validateUpstreamVia(c); err != nil {
		return err
	}
	if err := validateUpstreamSelfRef(c); err != nil {
		return err
	}
	upstreams := map[string]bool{"asis": true, "reject": true}
	for name := range c.DNS.Upstreams {
		upstreams[name] = true
	}
	if len(c.DNS.Upstreams) == 0 {
		if len(c.DNS.RequestRules) > 0 || len(c.DNS.ResponseRules) > 0 ||
			c.DNS.RequestFallback != "" || c.DNS.ResponseFallback != "" {
			return fmt.Errorf("dns: routing rules require at least one dns.upstream")
		}
		return nil
	}
	check := func(rules []Rule, fallback string, response bool) error {
		allowedCond := map[string]bool{"qname": true, "qtype": true}
		if response {
			allowedCond["upstream"] = true
			allowedCond["ip"] = true
		}
		for _, r := range rules {
			for _, cond := range r.Conditions {
				if !allowedCond[cond.Name] {
					return fmt.Errorf("%s: %s() is not valid in dns %s routing", cond.Pos, cond.Name, direction(response))
				}
				if response && cond.Name == "upstream" {
					for _, a := range cond.Args {
						if !upstreams[a.Value] {
							return fmt.Errorf("%s: dns response upstream(%s) is not defined in dns.upstream", a.Pos, a.Value)
						}
					}
				}
			}
			if response {
				switch r.Outbound.Name {
				case "accept", "reject":
				default:
					if !upstreams[r.Outbound.Name] {
						return fmt.Errorf("%s: dns response outbound %q is not defined in dns.upstream", r.Outbound.Pos, r.Outbound.Name)
					}
				}
			} else if !upstreams[r.Outbound.Name] {
				return fmt.Errorf("%s: dns request outbound %q is not defined in dns.upstream", r.Outbound.Pos, r.Outbound.Name)
			}
		}
		if fallback != "" {
			ok := upstreams[fallback]
			if response {
				ok = fallback == "accept" || fallback == "reject" || upstreams[fallback]
			}
			if !ok {
				return fmt.Errorf("dns %s fallback %q is not defined in dns.upstream", direction(response), fallback)
			}
		}
		return nil
	}
	if err := check(c.DNS.RequestRules, c.DNS.RequestFallback, false); err != nil {
		return err
	}
	if err := check(c.DNS.ResponseRules, c.DNS.ResponseFallback, true); err != nil {
		return err
	}
	return nil
}

func direction(response bool) string {
	if response {
		return "response"
	}
	return "request"
}

// DNSSummary is used by `rock validate` to show upstream names deterministically.
func DNSSummary(c *Config) string {
	if c == nil || len(c.DNS.Upstreams) == 0 {
		return "(none)"
	}
	names := make([]string, 0, len(c.DNS.Upstreams))
	for n := range c.DNS.Upstreams {
		names = append(names, n)
	}
	sort.Strings(names)
	var parts []string
	for _, n := range names {
		scheme := c.DNS.Upstreams[n]
		if i := strings.Index(scheme, "://"); i > 0 {
			scheme = scheme[:i]
		}
		part := n + "(" + scheme
		if via := c.DNS.UpstreamVia[n]; via != "" {
			part += " via " + via
		}
		parts = append(parts, part+")")
	}
	if c.DNS.Bootstrap != "" {
		parts = append(parts, "bootstrap="+c.DNS.Bootstrap)
	}
	return strings.Join(parts, ", ")
}

// validateUpstreamVia checks dns.upstream.<name>.via and dns.bootstrap. A
// proxied upstream may only use a stream scheme (tcp/tls/https), must name a
// real outbound or group, and must have a direct bootstrap resolver when its
// host is a name, otherwise the lookup would have to go through rock itself.
func validateUpstreamVia(c *Config) error {
	if len(c.DNS.UpstreamVia) == 0 {
		return nil
	}
	dialers := map[string]bool{}
	for _, o := range c.Outbounds {
		dialers[o.Name] = true
	}
	for _, g := range c.Groups {
		dialers[g.Name] = true
	}
	names := make([]string, 0, len(c.DNS.UpstreamVia))
	for name := range c.DNS.UpstreamVia {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		via := c.DNS.UpstreamVia[name]
		raw, ok := c.DNS.Upstreams[name]
		if !ok {
			return fmt.Errorf("dns.upstream.%s: via is set but the upstream is not defined", name)
		}
		switch via {
		case "", "direct", "must_direct", "block", "asis", "reject":
			return fmt.Errorf("dns.upstream.%s: via %q is not an outbound (direct is the default)", name, via)
		}
		if !dialers[via] {
			return fmt.Errorf("dns.upstream.%s: via %q is not a defined outbound or group", name, via)
		}
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("dns.upstream.%s: %v", name, err)
		}
		switch strings.ToLower(u.Scheme) {
		case "tcp", "tls", "https":
		case "udp", "udp+tcp", "tcp+udp":
			return fmt.Errorf("dns.upstream.%s: via is not supported for %s upstreams (use tcp, tls or https)", name, u.Scheme)
		}
		if !isIPLiteral(u.Hostname()) && c.DNS.Bootstrap == "" {
			return fmt.Errorf("dns.upstream.%s: via needs dns.bootstrap because upstream host %q is a name", name, u.Hostname())
		}
	}
	if c.DNS.Bootstrap != "" {
		if err := validateBootstrap(c.DNS.Bootstrap); err != nil {
			return err
		}
	}
	return nil
}

// validateBootstrap keeps the bootstrap resolver direct by construction: it
// must be a plain DNS server addressed by an IP literal, so resolving it can
// never require another resolver.
func validateBootstrap(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("dns.bootstrap: %v", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "udp", "tcp":
	default:
		return fmt.Errorf("dns.bootstrap: scheme %q is not supported (want udp or tcp; bootstrap must stay direct)", u.Scheme)
	}
	if !isIPLiteral(u.Hostname()) {
		return fmt.Errorf("dns.bootstrap: %q is not an IP literal; a name would be resolved through rock's own DNS", u.Hostname())
	}
	return nil
}

// validateUpstreamSelfRef rejects an upstream (or bootstrap server) that is
// the same socket as dns.listen: rock would answer its own query forever.
func validateUpstreamSelfRef(c *Config) error {
	if c.DNS.Listen == "" {
		return nil
	}
	listenHost, listenPort, err := net.SplitHostPort(c.DNS.Listen)
	if err != nil {
		return fmt.Errorf("dns.listen %q: %v", c.DNS.Listen, err)
	}
	type target struct {
		what string
		raw  string
	}
	var targets []target
	if c.DNS.Bootstrap != "" {
		targets = append(targets, target{"dns.bootstrap", c.DNS.Bootstrap})
	}
	names := make([]string, 0, len(c.DNS.Upstreams))
	for n := range c.DNS.Upstreams {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		targets = append(targets, target{"dns.upstream " + n, c.DNS.Upstreams[n]})
	}
	for _, t := range targets {
		u, err := url.Parse(t.raw)
		if err != nil {
			continue
		}
		port := u.Port()
		if port == "" {
			port = defaultUpstreamPort(u.Scheme)
		}
		if port != listenPort {
			continue
		}
		if sameEndpoint(listenHost, u.Hostname()) {
			return fmt.Errorf("%s points at dns.listen %s: rock would query itself", t.what, c.DNS.Listen)
		}
	}
	return nil
}

func defaultUpstreamPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "tls":
		return "853"
	case "https":
		return "443"
	default:
		return "53"
	}
}

func isIPLiteral(host string) bool {
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}

func isLocalHostName(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsUnspecified()
}

// sameEndpoint reports whether a listener bound to listenHost receives traffic
// that a client sends to upHost (same port is checked by the caller).
func sameEndpoint(listenHost, upHost string) bool {
	lh := strings.ToLower(strings.TrimSuffix(listenHost, "."))
	uh := strings.ToLower(strings.TrimSuffix(upHost, "."))
	switch lh {
	case "", "0.0.0.0", "::", "[::]":
		return isLocalHostName(uh)
	}
	if lh == uh {
		return true
	}
	lip, err1 := netip.ParseAddr(strings.Trim(lh, "[]"))
	uip, err2 := netip.ParseAddr(strings.Trim(uh, "[]"))
	if err1 == nil && err2 == nil {
		return lip.Unmap() == uip.Unmap()
	}
	return isLocalHostName(lh) && isLocalHostName(uh)
}
