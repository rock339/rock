package dns

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/config"
)

type namePattern struct {
	kind string
	s    string
	re   *regexp.Regexp
}

func parseNamePatterns(args []config.Arg) ([]namePattern, error) {
	var out []namePattern
	for _, a := range args {
		kind := a.Key
		if kind == "" {
			kind = "suffix"
		}
		val := strings.ToLower(strings.TrimSuffix(a.Value, "."))
		if strings.HasPrefix(val, "geosite:") || strings.HasPrefix(val, "ext:") {
			return nil, fmt.Errorf("%s: %q datasets are not available yet", a.Pos, a.Value)
		}
		switch kind {
		case "suffix", "full", "keyword":
			out = append(out, namePattern{kind: kind, s: val})
		case "regex":
			re, err := regexp.Compile(a.Value)
			if err != nil {
				return nil, fmt.Errorf("%s: invalid regex %q", a.Pos, a.Value)
			}
			out = append(out, namePattern{kind: "regex", re: re})
		case "geosite":
			return nil, fmt.Errorf("%s: geosite is not available yet", a.Pos)
		default:
			return nil, fmt.Errorf("%s: unsupported qname key %q", a.Pos, kind)
		}
	}
	return out, nil
}

func matchName(q string, pats []namePattern) bool {
	q = strings.ToLower(strings.TrimSuffix(q, "."))
	for _, p := range pats {
		switch p.kind {
		case "full":
			if q == p.s {
				return true
			}
		case "suffix":
			if q == p.s || strings.HasSuffix(q, "."+p.s) {
				return true
			}
		case "keyword":
			if strings.Contains(q, p.s) {
				return true
			}
		case "regex":
			if p.re.MatchString(q) {
				return true
			}
		}
	}
	return false
}

var qtypeNames = map[string]uint16{
	"a": mdns.TypeA, "aaaa": mdns.TypeAAAA, "cname": mdns.TypeCNAME,
	"https": mdns.TypeHTTPS, "txt": mdns.TypeTXT, "mx": mdns.TypeMX,
	"ns": mdns.TypeNS, "ptr": mdns.TypePTR, "srv": mdns.TypeSRV,
	"soa": mdns.TypeSOA, "any": mdns.TypeANY,
}

func parseQTypes(args []config.Arg) (map[uint16]bool, error) {
	out := map[uint16]bool{}
	for _, a := range args {
		v := strings.ToLower(a.Value)
		if t, ok := qtypeNames[v]; ok {
			out[t] = true
			continue
		}
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("%s: unknown qtype %q", a.Pos, a.Value)
		}
		out[uint16(n)] = true
	}
	return out, nil
}

type requestRule struct {
	names  []namePattern
	qtypes map[uint16]bool
	out    string
}

type responseRule struct {
	names     []namePattern
	qtypes    map[uint16]bool
	upstreams map[string]bool
	private   bool
	out       string
}

// Routing evaluates dns { routing { request/response } }.
type Routing struct {
	request  []requestRule
	reqFall  string
	response []responseRule
	respFall string
	ups      map[string]bool
}

func BuildRouting(cfg *config.Config, upstreams map[string]bool) (*Routing, error) {
	r := &Routing{ups: upstreams}
	for _, rule := range cfg.DNS.RequestRules {
		rr := requestRule{out: rule.Outbound.Name}
		for _, c := range rule.Conditions {
			switch strings.ToLower(c.Name) {
			case "qname":
				p, err := parseNamePatterns(c.Args)
				if err != nil {
					return nil, err
				}
				rr.names = p
			case "qtype":
				q, err := parseQTypes(c.Args)
				if err != nil {
					return nil, err
				}
				rr.qtypes = q
			default:
				return nil, fmt.Errorf("%s: %s() is not valid in dns request routing", c.Pos, c.Name)
			}
		}
		if rr.out != "asis" && rr.out != "reject" && !upstreams[rr.out] {
			return nil, fmt.Errorf("%s: dns request outbound %q is not an upstream", rule.Outbound.Pos, rr.out)
		}
		r.request = append(r.request, rr)
	}
	r.reqFall = cfg.DNS.RequestFallback
	if r.reqFall == "" {
		r.reqFall = "asis"
	}
	for _, rule := range cfg.DNS.ResponseRules {
		rr := responseRule{out: rule.Outbound.Name}
		for _, c := range rule.Conditions {
			switch strings.ToLower(c.Name) {
			case "qname":
				p, err := parseNamePatterns(c.Args)
				if err != nil {
					return nil, err
				}
				rr.names = p
			case "qtype":
				q, err := parseQTypes(c.Args)
				if err != nil {
					return nil, err
				}
				rr.qtypes = q
			case "upstream":
				rr.upstreams = map[string]bool{}
				for _, a := range c.Args {
					rr.upstreams[a.Value] = true
				}
			case "ip":
				for _, a := range c.Args {
					if a.Value != "geoip:private" {
						return nil, fmt.Errorf("%s: only ip(geoip:private) is supported", a.Pos)
					}
					rr.private = true
				}
			default:
				return nil, fmt.Errorf("%s: %s() is not valid in dns response routing", c.Pos, c.Name)
			}
		}
		if rr.out != "accept" && rr.out != "reject" && !upstreams[rr.out] {
			return nil, fmt.Errorf("%s: dns response outbound %q is not an upstream", rule.Outbound.Pos, rr.out)
		}
		r.response = append(r.response, rr)
	}
	r.respFall = cfg.DNS.ResponseFallback
	if r.respFall == "" {
		r.respFall = "accept"
	}
	return r, nil
}

// Referenced lists every upstream name used by rules or fallbacks.
func (r *Routing) Referenced() map[string]bool {
	out := map[string]bool{}
	add := func(name string) {
		if name != "" && name != "accept" && name != "reject" {
			out[name] = true
		}
	}
	for _, rule := range r.request {
		add(rule.out)
	}
	add(r.reqFall)
	for _, rule := range r.response {
		add(rule.out)
		for name := range rule.upstreams {
			add(name)
		}
	}
	add(r.respFall)
	return out
}

func (r *Routing) PickRequest(qname string, qtype uint16) string {
	for _, rule := range r.request {
		if rule.names != nil && !matchName(qname, rule.names) {
			continue
		}
		if rule.qtypes != nil && !rule.qtypes[qtype] {
			continue
		}
		return rule.out
	}
	return r.reqFall
}

func (r *Routing) PickResponse(qname string, qtype uint16, upstream string, answers []netip.Addr) string {
	for _, rule := range r.response {
		if rule.names != nil && !matchName(qname, rule.names) {
			continue
		}
		if rule.qtypes != nil && !rule.qtypes[qtype] {
			continue
		}
		if rule.upstreams != nil && !rule.upstreams[upstream] {
			continue
		}
		if rule.private {
			priv := false
			for _, a := range answers {
				if isPrivate(a) {
					priv = true
					break
				}
			}
			if !priv {
				continue
			}
		}
		return rule.out
	}
	return r.respFall
}

func isPrivate(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsUnspecified() || (a.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(a))
}
