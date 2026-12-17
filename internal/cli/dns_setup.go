package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/dns"
	"github.com/rockproxy/rock/internal/domain"
)

// newDNSHandler builds the shared DNS pipeline (upstreams, routing, matcher,
// cache) used both by transparent interception and dns.listen.
func newDNSHandler(cfg *config.Config, art *compiler.Artifact, projector dns.Projector,
	logf func(format string, args ...any)) (*dns.Handler, error) {
	upstreams := map[string]dns.Upstream{}
	names := map[string]bool{}
	for name, raw := range cfg.DNS.Upstreams {
		up, err := dns.NewUpstream(name, raw, dns.WithMark(cfg.Global.SoMark))
		if err != nil {
			return nil, err
		}
		upstreams[name] = up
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
	return &dns.Handler{
		Routing:    routing,
		Cache:      dns.NewCache(cfg.DNS.MaxSize),
		Matcher:    matcher,
		Upstreams:  upstreams,
		Mark:       cfg.Global.SoMark,
		Projector:  projector,
		Optimistic: time.Duration(cfg.DNS.OptimisticTTL) * time.Second,
		StaleReply: uint32(cfg.DNS.StaleReplyTTL),
		Log:        logf,
	}, nil
}

// refreshDNSHandler re-applies routing and upstreams after a config reload.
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
	if err := h.SetUpstreams(cfg.DNS.Upstreams); err != nil {
		return err
	}
	h.SetRouting(routing)
	h.SetMatcher(matcher)
	h.Reproject()
	return nil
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
