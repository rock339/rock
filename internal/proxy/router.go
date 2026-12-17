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

// DecisionSource reads the authoritative decision the kernel cached for an
// existing flow. found=false means conn_state has no entry for the tuple.
type DecisionSource interface {
	LookupDecision(client, dst netip.AddrPort, proto uint8) (outboundID uint8, mark uint32, found bool, err error)
}

// Router turns a compiled policy plus the configured dialers into the
// datapath's userspace resolver.
type Router struct {
	artifact  atomic.Pointer[compiler.Artifact]
	byID      map[uint8]outbound.Dialer
	byName    map[string]outbound.Dialer
	groups    map[string]*outbound.Group
	decisions DecisionSource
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
		if id, ok := art.Outbounds[name]; ok {
			r.byID[id] = d
		}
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

// SetDecisionSource attaches the datapath connection table. In production it
// must be set before flows are served.
func (r *Router) SetDecisionSource(source DecisionSource) { r.decisions = source }

func (r *Router) Resolve(client, dst netip.AddrPort, proto uint8) (outbound.Dialer, string, error) {
	proto = ebpfabi.NormalizeL4Proto(proto)
	if proto == 0 {
		return nil, "", fmt.Errorf("unsupported L4 protocol")
	}
	if !client.IsValid() || !dst.IsValid() {
		return nil, "", fmt.Errorf("flow addresses must be valid")
	}
	a := r.artifact.Load()
	if a == nil {
		return nil, "", fmt.Errorf("router has no policy")
	}

	outboundID := uint8(0)
	if r.decisions != nil {
		id, _, found, err := r.decisions.LookupDecision(client, dst, proto)
		if err != nil {
			return nil, "", fmt.Errorf("lookup kernel routing decision: %w", err)
		}
		if found {
			outboundID = id
		} else {
			res := r.evaluatePacket(a, client, dst, proto)
			if res.Unknown {
				return nil, "", fmt.Errorf("no kernel routing state for %s -> %s: %s", client, dst, res.Reason)
			}
			if !res.Matched {
				return nil, "", fmt.Errorf("no routing rule matched %s -> %s", client, dst)
			}
			outboundID = res.Outbound
		}
	} else {
		res := r.evaluatePacket(a, client, dst, proto)
		if res.Unknown {
			return nil, "", fmt.Errorf("cannot resolve %s -> %s: %s", client, dst, res.Reason)
		}
		if !res.Matched {
			return nil, "", fmt.Errorf("no routing rule matched %s -> %s", client, dst)
		}
		outboundID = res.Outbound
	}

	if outboundID == ebpfabi.OutboundBlock {
		return nil, "", fmt.Errorf("blocked by routing")
	}
	d, ok := r.byID[outboundID]
	if !ok || d == nil {
		return nil, "", fmt.Errorf("outbound id %d is not a dialer (direct flows stay in the kernel)", outboundID)
	}
	return d, dst.String(), nil
}

func (r *Router) evaluatePacket(a *compiler.Artifact, client, dst netip.AddrPort, proto uint8) policy.Result {
	p := policy.Packet{
		Sip:     client.Addr().Unmap(),
		Dip:     dst.Addr().Unmap(),
		Sport:   client.Port(),
		Dport:   dst.Port(),
		L4Proto: proto,
		IPVer:   ebpfabi.IPVersion4,
	}
	if dst.Addr().Unmap().Is6() {
		p.IPVer = ebpfabi.IPVersion6
	}
	return policy.Evaluate(a, p)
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

// Dialer returns a configured outbound or group by name. DNS upstreams use it
// to dial through `via`.
func (r *Router) Dialer(name string) (outbound.Dialer, bool) {
	d, ok := r.byName[name]
	return d, ok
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
