package proxy

import (
	"fmt"
	"net/netip"
	"sort"
	"sync/atomic"
	"time"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/outbound"
	"github.com/rockproxy/rock/internal/policy"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// Router turns a compiled policy plus the configured dialers into the
// datapath's userspace resolver.
type Router struct {
	artifact atomic.Pointer[compiler.Artifact]
	byID     map[uint8]outbound.Dialer
	byName   map[string]outbound.Dialer
	groups   map[string]*outbound.Group
}

// BuildRouter constructs dialers from the config. It performs no network I/O.
func BuildRouter(cfg *config.Config, art *compiler.Artifact, mark uint32) (*Router, error) {
	r := &Router{
		byID:   map[uint8]outbound.Dialer{},
		byName: map[string]outbound.Dialer{},
		groups: map[string]*outbound.Group{},
	}
	r.artifact.Store(art)
	direct := outbound.NewDirect(mark)
	r.byName["direct"] = direct
	r.byID[ebpfabi.OutboundDirect] = direct

	links := map[string]string{}
	for _, o := range cfg.Outbounds {
		if o.Link != "" {
			links[o.Name] = o.Link
		}
	}
	names := make([]string, 0, len(links))
	for n := range links {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		d, err := outbound.FromURL(links[name], outbound.Options{Mark: mark})
		if err != nil {
			return nil, fmt.Errorf("outbound %q: %w", name, err)
		}
		r.byName[name] = d
	}
	for _, g := range cfg.Groups {
		var members []outbound.Dialer
		for _, m := range g.Members {
			if m == "block" {
				return nil, fmt.Errorf("group %q: block cannot be a member", g.Name)
			}
			d, ok := r.byName[m]
			if !ok {
				return nil, fmt.Errorf("group %q: member %q is not a dialer", g.Name, m)
			}
			members = append(members, d)
		}
		grp, err := outbound.NewGroup(g.Name, g.Policy, members, 0)
		if err != nil {
			return nil, err
		}
		grp.SetTolerance(cfg.Global.CheckTolerance)
		r.groups[g.Name] = grp
		r.byName[g.Name] = grp
		if id, ok := art.Outbounds[g.Name]; ok {
			r.byID[id] = grp
		}
	}
	return r, nil
}

func (r *Router) Resolve(client, dst netip.AddrPort, proto uint8) (outbound.Dialer, string, error) {
	p := policy.Packet{
		Sip:     client.Addr(),
		Dip:     dst.Addr(),
		Sport:   client.Port(),
		Dport:   dst.Port(),
		L4Proto: proto,
		IPVer:   4,
	}
	if dst.Addr().Is6() {
		p.IPVer = 6
	}
	a := r.artifact.Load()
	if a == nil {
		return nil, "", fmt.Errorf("router has no policy")
	}
	res := policy.Evaluate(a, p)
	if !res.Matched {
		return nil, "", fmt.Errorf("no routing rule matched %s -> %s", client, dst)
	}
	if res.Outbound == ebpfabi.OutboundBlock {
		return nil, "", fmt.Errorf("blocked by routing")
	}
	d, ok := r.byID[res.Outbound]
	if !ok || d == nil {
		return nil, "", fmt.Errorf("outbound id %d is not a dialer (direct flows stay in the kernel)", res.Outbound)
	}
	return d, dst.String(), nil
}

// SetArtifact swaps the policy for new flows.
func (r *Router) SetArtifact(a *compiler.Artifact) { r.artifact.Store(a) }

// Report fans a probe result out to every group containing d.
func (r *Router) Report(d outbound.Dialer, ok bool, latency time.Duration) {
	for _, g := range r.groups {
		g.Report(d, ok, latency)
	}
}

// AllDialers returns the unique members the checker should probe.
func (r *Router) AllDialers() []outbound.Dialer {
	var all []outbound.Dialer
	for _, d := range r.byName {
		if g, ok := d.(*outbound.Group); ok {
			all = append(all, g.Members()...)
			continue
		}
		all = append(all, d)
	}
	return outbound.UniqueDialers(all)
}

// Group returns a group by name for runtime selection.
func (r *Router) Group(name string) (*outbound.Group, bool) {
	g, ok := r.groups[name]
	return g, ok
}

func (r *Router) Close() error {
	var first error
	for _, d := range r.byName {
		if err := d.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
