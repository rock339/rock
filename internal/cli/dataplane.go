package cli

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/ctrl"
	"github.com/rockproxy/rock/internal/datapath"
	"github.com/rockproxy/rock/internal/dns"
	"github.com/rockproxy/rock/internal/domain"
	"github.com/rockproxy/rock/internal/netns"
	"github.com/rockproxy/rock/internal/outbound"
	"github.com/rockproxy/rock/internal/proxy"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

type tproxyPublisher interface {
	SetTCPListener(key uint32, ln *net.TCPListener) error
	SetUDPListener(pc *net.UDPConn) error
}

type dpHandle struct {
	Backend       datapath.Backend
	Manager       *ctrl.Manager
	Router        *proxy.Router
	Relay         *proxy.Relay
	DNS           *dns.Handler
	Listeners     *netns.Listeners
	Setup         *netns.Setup
	cancel        context.CancelFunc
	closeFn       func()
	checkerCancel context.CancelFunc
	baseCtx       context.Context
	logf          func(format string, args ...any)
	Status        string
}

func (h *dpHandle) Close() {
	if h.closeFn != nil {
		h.closeFn()
	}
}

// startDataplane brings up rockns, the tproxy listeners, the datapath and the
// userspace relay. It requires CAP_NET_ADMIN/CAP_SYS_ADMIN/CAP_BPF.
func startDataplane(ctx context.Context, cfg *config.Config, art *compiler.Artifact, objectPath string) (*dpHandle, error) {
	logf := func(format string, args ...any) { log.Printf(format, args...) }
	setup := netns.New(netns.ExecRunner, cfg.Global.TPROXYPort)
	if err := setup.Up(); err != nil {
		return nil, fmt.Errorf("network namespace: %w", err)
	}
	h := &dpHandle{Setup: setup, baseCtx: ctx, logf: logf}
	cleanup := func() {
		if h.Relay != nil {
			h.Relay.Close()
		}
		if h.Listeners != nil {
			h.Listeners.Close()
		}
		if h.checkerCancel != nil {
			h.checkerCancel()
		}
		if h.Router != nil {
			_ = h.Router.Close()
		}
		if h.Backend != nil {
			_ = h.Backend.Close()
		}
		if h.cancel != nil {
			h.cancel()
		}
		setup.Down()
	}
	h.closeFn = cleanup
	fail := func(err error) (*dpHandle, error) {
		cleanup()
		return nil, err
	}

	rock0Ifindex, err := setup.HostVethIndex()
	if err != nil {
		return fail(err)
	}
	peerMAC, err := setup.PeerMAC()
	if err != nil {
		return fail(fmt.Errorf("rock0peer MAC: %w", err))
	}
	listeners, err := setup.ListenTProxy()
	if err != nil {
		return fail(err)
	}
	h.Listeners = listeners

	b := datapath.New()
	if err := b.Load(ctx, datapath.Options{
		ObjectPath:    objectPath,
		TPROXYPort:    uint32(cfg.Global.TPROXYPort),
		SoMark:        cfg.Global.SoMark,
		ConnStateSize: cfg.Global.ConnStateSize,
		Rock0Ifindex:  uint32(rock0Ifindex),
		Rock0PeerMAC:  peerMAC,
	}); err != nil {
		return fail(fmt.Errorf("datapath: %w", err))
	}
	h.Backend = b

	if pub, ok := b.(tproxyPublisher); ok {
		if err := pub.SetTCPListener(ebpfabi.ListenTCP4, listeners.TCP4); err != nil {
			return fail(fmt.Errorf("publish tcp4 listener: %w", err))
		}
		if listeners.TCP6 != nil {
			if err := pub.SetTCPListener(ebpfabi.ListenTCP6, listeners.TCP6); err != nil {
				return fail(fmt.Errorf("publish tcp6 listener: %w", err))
			}
		}
		if err := pub.SetUDPListener(listeners.UDP); err != nil {
			return fail(fmt.Errorf("publish udp listener: %w", err))
		}
	}

	h.Manager = ctrl.NewManager(b)
	if _, err := h.Manager.Apply(ctx, art); err != nil {
		return fail(fmt.Errorf("publish policy: %w", err))
	}

	// Host-side hooks.
	for _, name := range cfg.Global.LANInterfaces {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			return fail(fmt.Errorf("lan_interface %q: %w", name, err))
		}
		if err := b.Attach(ctx, datapath.Hook{Ifindex: ifi.Index, Ingress: true, Interface: name, Role: "lan", Program: ebpfabi.ProgIngress}); err != nil {
			return fail(err)
		}
	}
	for _, name := range cfg.Global.WANInterfaces {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			return fail(fmt.Errorf("wan_interface %q: %w", name, err))
		}
		if err := b.Attach(ctx, datapath.Hook{Ifindex: ifi.Index, Ingress: false, Interface: name, Role: "wan", Program: ebpfabi.ProgEgress}); err != nil {
			return fail(err)
		}
	}
	if err := b.Attach(ctx, datapath.Hook{Ifindex: rock0Ifindex, Ingress: true, Interface: setup.HostVeth, Role: "rock0", Program: ebpfabi.ProgRock0}); err != nil {
		return fail(fmt.Errorf("attach rock0 ingress: %w", err))
	}
	if err := setup.With(func() error {
		ifi, err := net.InterfaceByName(setup.PeerVeth)
		if err != nil {
			return err
		}
		return b.Attach(ctx, datapath.Hook{Ifindex: ifi.Index, Ingress: true, Interface: setup.PeerVeth, Role: "rock0peer", Program: ebpfabi.ProgRock0Peer})
	}); err != nil {
		return fail(fmt.Errorf("attach rock0peer ingress: %w", err))
	}

	router, err := proxy.BuildRouter(cfg, art, cfg.Global.SoMark)
	if err != nil {
		return fail(err)
	}
	h.Router = router
	if decisions, ok := b.(proxy.DecisionSource); ok {
		router.SetDecisionSource(decisions)
	}
	checkerCtx, checkerCancel := context.WithCancel(ctx)
	h.checkerCancel = checkerCancel
	checker := &outbound.Checker{
		Interval: cfg.Global.CheckInterval,
		TCPURLs:  cfg.Global.TCPCheckURL,
		UDPDNS:   cfg.Global.UDPCheckDNS,
		Method:   cfg.Global.TCPCheckHTTPMethod,
		Log:      logf,
	}
	go checker.Run(checkerCtx, router.AllDialers(), router.Report)
	src, err := proxy.NewTProxyUDPSource(listeners.UDP)
	if err != nil {
		return fail(fmt.Errorf("udp tproxy source: %w", err))
	}
	src.Listen = setup.ListenTransparent
	var projector dns.Projector
	if p, ok := b.(interface {
		UpdateDomainBitmap(netip.Addr, [32]uint32) error
	}); ok {
		projector = p
	}
	dh, err := newDNSHandler(cfg, art, projector, logf, func(name string) (dns.Dialer, bool) {
		d, ok := router.Dialer(name)
		if !ok || d == nil {
			return nil, false
		}
		return d, true
	})
	if err != nil {
		return fail(err)
	}
	h.DNS = dh

	relayCtx, cancel := context.WithCancel(ctx)
	h.cancel = cancel
	h.Relay = &proxy.Relay{
		TCP:      listeners.TCP4,
		TCP6:     listeners.TCP6,
		UDP:      src,
		DNS:      dh,
		Resolver: router,
		Log:      logf,
	}
	go func() {
		if err := h.Relay.Serve(relayCtx); err != nil && relayCtx.Err() == nil {
			fmt.Fprintln(os.Stderr, "relay:", err)
		}
	}()
	h.Status = fmt.Sprintf("ready (tproxy :%d)", cfg.Global.TPROXYPort)
	return h, nil
}

func (h *dpHandle) Update(ctx context.Context, cfg *config.Config, a *compiler.Artifact) error {
	// Build the next outbound generation first: a bad outbound or group must
	// leave both the datapath and the router untouched.
	next, err := h.Router.Prepare(cfg, a)
	if err != nil {
		return err
	}
	if _, err := h.Manager.Apply(ctx, a); err != nil {
		next.Drain(0) // never published, no flow can hold a reference
		return err
	}
	h.Router.Publish(next)
	h.restartChecker(cfg)
	if h.DNS != nil {
		if m, err := domain.Build(a.Domains); err == nil {
			h.DNS.SetMatcher(m)
			h.DNS.Reproject()
		}
	}
	return nil
}

// restartChecker re-probes the dialers of the new generation, so added or
// removed members start or stop being checked after a reload.
func (h *dpHandle) restartChecker(cfg *config.Config) {
	if h.checkerCancel != nil {
		h.checkerCancel()
	}
	ctx, cancel := context.WithCancel(h.baseCtx)
	h.checkerCancel = cancel
	checker := &outbound.Checker{
		Interval: cfg.Global.CheckInterval,
		TCPURLs:  cfg.Global.TCPCheckURL,
		UDPDNS:   cfg.Global.UDPCheckDNS,
		Method:   cfg.Global.TCPCheckHTTPMethod,
		Log:      h.logf,
	}
	go checker.Run(ctx, h.Router.AllDialers(), h.Router.Report)
}
