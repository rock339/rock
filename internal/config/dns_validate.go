package config

import (
	"fmt"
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
		parts = append(parts, n+"("+scheme+")")
	}
	return strings.Join(parts, ", ")
}
