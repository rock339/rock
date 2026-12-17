package cli

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/dns"
	"github.com/rockproxy/rock/internal/domain"
	"github.com/rockproxy/rock/internal/proxy"
)

// upstreamSpecs flattens dns.upstream plus dns.upstream.<name>.via into the
// ordered list the handler consumes.
func upstreamSpecs(cfg *config.Config) []dns.UpstreamSpec {
	names := make([]string, 0, len(cfg.DNS.Upstreams))
	for name := range cfg.DNS.Upstreams {
		names = append(names, name)
	}
	sort.Strings(names)
	specs := make([]dns.UpstreamSpec, 0, len(names))
	for _, name := range names {
		specs = append(specs, dns.UpstreamSpec{
			Name: name,
			URL:  cfg.DNS.Upstreams[name],
			Via:  cfg.DNS.UpstreamVia[name],
		})
	}
	return specs
}

// newDNSHandler builds the shared DNS pipeline (upstreams, routing, matcher,
// cache) used both by transparent interception and dns.listen. dialers maps a
// `via` name to a live outbound and may be nil when no upstream uses via.
func newDNSHandler(cfg *config.Config, art *compiler.Artifact, projector dns.Projector,
	logf func(format string, args ...any), dialers func(string) (dns.Dialer, bool)) (*dns.Handler, error) {
	names := map[string]bool{}
	for name := range cfg.DNS.Upstreams {
		names[name] = true
	}
	routing, err := dns.BuildRouting(cfg, names)
	if err != nil {
		return nil, err
	}
	matcher, err := domain.Build(art.Domains)
	if err != nil {
		return nil, err
	}
	h := &dns.Handler{
		Routing:    routing,
		Cache:      dns.NewCache(cfg.DNS.MaxSize),
		Matcher:    matcher,
		Mark:       cfg.Global.SoMark,
		Projector:  projector,
		Optimistic: time.Duration(cfg.DNS.OptimisticTTL) * time.Second,
		StaleReply: uint32(cfg.DNS.StaleReplyTTL),
		Log:        logf,
		DialerFor:  dialers,
	}
	if cfg.DNS.Bootstrap != "" {
		b, err := dns.NewBootstrap(cfg.DNS.Bootstrap, cfg.Global.SoMark)
		if err != nil {
			return nil, err
		}
		h.Bootstrap = b
	}
	if err := h.SetUpstreamSpecs(upstreamSpecs(cfg)); err != nil {
		return nil, err
	}
	return h, nil
}

// refreshDNSHandler re-applies routing, upstreams and their outbounds after a
// config reload.
func refreshDNSHandler(h *dns.Handler, cfg *config.Config, art *compiler.Artifact) error {
	names := map[string]bool{}
	for name := range cfg.DNS.Upstreams {
		names[name] = true
	}
	routing, err := dns.BuildRouting(cfg, names)
	if err != nil {
		return err
	}
	matcher, err := domain.Build(art.Domains)
	if err != nil {
		return err
	}
	if cfg.DNS.Bootstrap != "" {
		b, err := dns.NewBootstrap(cfg.DNS.Bootstrap, cfg.Global.SoMark)
		if err != nil {
			return err
		}
		h.Bootstrap = b
	} else {
		h.Bootstrap = nil
	}
	if err := h.SetUpstreamSpecs(upstreamSpecs(cfg)); err != nil {
		return err
	}
	h.SetRouting(routing)
	h.SetMatcher(matcher)
	h.Reproject()
	return nil
}

// dialUpstream builds one upstream for `rock dns query`, including the direct
// bootstrap resolver and the `via` outbound. The returned closer releases the
// temporary router built for a proxied upstream (nil when unused).
func dialUpstream(cfg *config.Config, art *compiler.Artifact, name, raw string) (dns.Upstream, func(), error) {
	opts := []dns.UpstreamOption{dns.WithMark(cfg.Global.SoMark)}
	if cfg.DNS.Bootstrap != "" {
		b, err := dns.NewBootstrap(cfg.DNS.Bootstrap, cfg.Global.SoMark)
		if err != nil {
			return nil, nil, err
		}
		opts = append(opts, dns.WithBootstrap(b))
	}
	var closeRouter func()
	via := cfg.DNS.UpstreamVia[name]
	if via != "" {
		r, err := proxy.BuildRouter(cfg, art, cfg.Global.SoMark)
		if err != nil {
			return nil, nil, err
		}
		closeRouter = func() { _ = r.Close() }
		d, ok := r.Dialer(via)
		if !ok || d == nil {
			closeRouter()
			return nil, nil, fmt.Errorf("dns upstream %s: via %q is not a defined outbound", name, via)
		}
		opts = append(opts, dns.WithVia(d))
	}
	up, err := dns.NewUpstream(name, raw, opts...)
	if err != nil {
		if closeRouter != nil {
			closeRouter()
		}
		return nil, nil, err
	}
	return up, closeRouter, nil
}

// startDNSListener binds dns.listen (UDP and TCP) when configured.
func startDNSListener(ctx context.Context, h *dns.Handler, addr string,
	logf func(format string, args ...any)) (*dns.Server, error) {
	if addr == "" {
		return nil, nil
	}
	srv, err := dns.StartServer(ctx, h, addr, logf)
	if err != nil {
		return nil, fmt.Errorf("dns.listen: %w", err)
	}
	return srv, nil
}
