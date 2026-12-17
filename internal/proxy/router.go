package proxy

import (
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/outbound"
	"github.com/rockproxy/rock/internal/policy"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// DefaultRetireGrace is how long a replaced generation keeps its dialers open
// for in-flight flows before they are closed unconditionally.
const DefaultRetireGrace = 30 * time.Second

// DecisionSource reads the authoritative decision the kernel cached for an
// existing flow. found=false means conn_state has no entry for the tuple.
type DecisionSource interface {
	LookupDecision(client, dst netip.AddrPort, proto uint8) (outboundID uint8, mark uint32, found bool, err error)
}

// Router publishes immutable outbound generations to the forwarding path.
// Resolve loads the current generation with one atomic pointer read; a reload
// builds a replacement off to the side and swaps it in.
type Router struct {
	current   atomic.Pointer[Runtime]
	decisions DecisionSource
	grace     time.Duration

	reloadMu sync.Mutex
	mark     uint32
}

// BuildRouter constructs dialers from the config. It performs no network I/O.
func BuildRouter(cfg *config.Config, art *compiler.Artifact, mark uint32) (*Router, error) {
	r := &Router{grace: DefaultRetireGrace, mark: mark}
	rt, err := buildRuntime(cfg, art, mark, nil)
	if err != nil {
		return nil, err
	}
	r.current.Store(rt)
	return r, nil
}

// Current returns the published generation.
func (r *Router) Current() *Runtime { return r.current.Load() }

// Prepare builds the next generation without publishing it. Health, selected
// member and tolerance of unchanged groups are carried over from the current
// generation so the probe history survives a reload.
func (r *Router) Prepare(cfg *config.Config, art *compiler.Artifact) (*Runtime, error) {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	return buildRuntime(cfg, art, r.mark, r.current.Load())
}

// Publish swaps in a prepared generation and retires the previous one.
func (r *Router) Publish(next *Runtime) {
	old := r.current.Swap(next)
	if old != nil && old != next {
		old.Drain(r.grace)
	}
}

// SetRetireGrace overrides how long retired generations stay open.
func (r *Router) SetRetireGrace(d time.Duration) { r.grace = d }

// Reload is Prepare plus Publish. On error the current generation keeps
// serving.
func (r *Router) Reload(cfg *config.Config, art *compiler.Artifact) error {
	next, err := r.Prepare(cfg, art)
	if err != nil {
		return err
	}
	r.Publish(next)
	return nil
}

func buildRuntime(cfg *config.Config, art *compiler.Artifact, mark uint32, prev *Runtime) (*Runtime, error) {
	rt := newRuntime(art)
	direct := outbound.NewDirect(mark)
	rt.byName["direct"] = direct
	rt.byID[ebpfabi.OutboundDirect] = direct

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
			rt.close()
			return nil, fmt.Errorf("outbound %q: %w", name, err)
		}
		rt.byName[name] = d
		if id, ok := art.Outbounds[name]; ok {
			rt.byID[id] = d
		}
	}
	for _, g := range cfg.Groups {
		var members []outbound.Dialer
		for _, m := range g.Members {
			if m == "block" {
				rt.close()
				return nil, fmt.Errorf("group %q: block cannot be a member", g.Name)
			}
			d, ok := rt.byName[m]
			if !ok {
				rt.close()
				return nil, fmt.Errorf("group %q: member %q is not a dialer", g.Name, m)
			}
			members = append(members, d)
		}
		grp, err := outbound.NewGroup(g.Name, g.Policy, members, 0)
		if err != nil {
			rt.close()
			return nil, err
		}
		grp.SetTolerance(cfg.Global.CheckTolerance)
		rt.members[g.Name] = append([]string(nil), g.Members...)
		if prev != nil {
			carryGroupState(prev, grp, g)
		}
		rt.groups[g.Name] = grp
		rt.byName[g.Name] = grp
		if id, ok := art.Outbounds[g.Name]; ok {
			rt.byID[id] = grp
		}
	}
	return rt, nil
}

// carryGroupState moves probe health and the selected member to the next
// generation when a group kept the same configured member list in the same
// order.
func carryGroupState(prev *Runtime, next *outbound.Group, g config.Group) {
	old, ok := prev.groups[g.Name]
	if !ok {
		return
	}
	oldMembers := prev.members[g.Name]
	if len(oldMembers) != len(g.Members) {
		return
	}
	for i := range g.Members {
		if oldMembers[i] != g.Members[i] {
			return
		}
	}
	for i := range g.Members {
		if h, ok := old.HealthAt(i); ok {
			next.SetHealth(i, h)
		}
	}
	if sel := old.Selected(); sel >= 0 && sel < len(g.Members) {
		_ = next.SetSelected(sel)
	}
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
	rt := r.current.Load()
	if rt == nil || rt.Artifact == nil {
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
			res := r.evaluatePacket(rt.Artifact, client, dst, proto)
			if res.Unknown {
				return nil, "", fmt.Errorf("no kernel routing state for %s -> %s: %s", client, dst, res.Reason)
			}
			if !res.Matched {
				return nil, "", fmt.Errorf("no routing rule matched %s -> %s", client, dst)
			}
			outboundID = res.Outbound
		}
	} else {
		res := r.evaluatePacket(rt.Artifact, client, dst, proto)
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
	d, ok := rt.Session(outboundID)
	if !ok {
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

// Report fans a probe result out to every group of the current generation.
func (r *Router) Report(d outbound.Dialer, ok bool, latency time.Duration) {
	rt := r.current.Load()
	if rt == nil {
		return
	}
	for _, g := range rt.groups {
		g.Report(d, ok, latency)
	}
}

// AllDialers returns the unique members the checker should probe.
func (r *Router) AllDialers() []outbound.Dialer {
	rt := r.current.Load()
	if rt == nil {
		return nil
	}
	var all []outbound.Dialer
	for _, d := range rt.byName {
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
	rt := r.current.Load()
	if rt == nil {
		return nil, false
	}
	g, ok := rt.groups[name]
	return g, ok
}

// Dialer returns a configured outbound or group by name. DNS upstreams use it
// to dial through `via`.
func (r *Router) Dialer(name string) (outbound.Dialer, bool) {
	rt := r.current.Load()
	if rt == nil {
		return nil, false
	}
	return rt.Dialer(name)
}

// DialerLookup adapts Dialer to the DNS handler hook.
func (r *Router) DialerLookup() func(string) (outbound.Dialer, bool) {
	return r.Dialer
}

// Close closes the current generation immediately.
func (r *Router) Close() error {
	rt := r.current.Swap(nil)
	if rt == nil {
		return nil
	}
	var first error
	for _, d := range rt.byName {
		if err := d.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
