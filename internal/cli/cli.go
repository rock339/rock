package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/api"
	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/datapath"

	"github.com/rockproxy/rock/internal/dns"
	"github.com/rockproxy/rock/internal/doctor"
	"github.com/rockproxy/rock/internal/outbound"
	"github.com/rockproxy/rock/internal/policy"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

// Version is overridden with -ldflags at release time.
var Version = "0.1.0"

const usage = `rock - transparent traffic splitter

Usage:
  rock validate -c <file>          parse, compile and check a config
  rock compile  -c <file> [--json] print the compiled rule artifact
  rock trace    -c <file> --sip <ip> --dip <ip> [--sport N] [--dport N] [--proto tcp|udp]
  rock dns query -c <file> --name <domain> [--type A] [--upstream name]
  rock doctor   [-c <file>] [--json] check kernel, BTF, capabilities and object
  rock run      -c <file> [--api-only] [--listen addr]
  rock version

Exit codes: 0 ok, 1 failure, 2 usage error.
`

// Main dispatches a subcommand and returns the process exit code.
func Main(args []string) int {
	if len(args) < 2 {
		fmt.Print(usage)
		return 2
	}
	switch args[1] {
	case "validate":
		return cmdValidate(args[2:])
	case "compile":
		return cmdCompile(args[2:])
	case "trace":
		return cmdTrace(args[2:])
	case "dns":
		return cmdDNS(args[2:])
	case "doctor":
		return cmdDoctor(args[2:])
	case "run":
		return cmdRun(args[2:], "")
	case "version", "--version", "-v":
		fmt.Printf("rock %s\n", Version)
		return 0
	case "help", "--help", "-h":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[1], usage)
		return 2
	}
}

// RunDaemon is the entry point for cmd/rockd.
func RunDaemon(args []string, defaultConfig string) int {
	return cmdRun(args[1:], defaultConfig)
}

func loadAndCompile(path string) (*config.Config, *compiler.Artifact, error) {
	cfg, _, err := config.Load(path)
	if err != nil {
		return nil, nil, err
	}
	if err := config.ValidateDNS(cfg); err != nil {
		return nil, nil, err
	}
	if err := checkDNSUpstreams(cfg); err != nil {
		return nil, nil, err
	}
	dnsNames := map[string]bool{}
	for n := range cfg.DNS.Upstreams {
		dnsNames[n] = true
	}
	if _, err := dns.BuildRouting(cfg, dnsNames); err != nil {
		return nil, nil, err
	}
	for _, o := range cfg.Outbounds {
		if o.Link == "" {
			continue
		}
		if err := outbound.Validate(o.Link); err != nil {
			return nil, nil, fmt.Errorf("outbound %q: %w", o.Name, err)
		}
	}
	art, err := compiler.Compile(cfg)
	if err != nil {
		return nil, nil, err
	}
	return cfg, art, nil
}

func cmdValidate(args []string) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	path := fs.String("c", "", "config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "validate: -c <file> is required")
		return 2
	}
	cfg, art, err := loadAndCompile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid:", err)
		return 1
	}
	fmt.Printf("ok: %d rules, %d match sets, %d LPM prefixes, %d LPM tries\n",
		len(cfg.Routing.Rules), art.RuleCount(), art.PrefixCount(), len(art.LPM))
	fmt.Printf("outbounds: %s\n", outboundSummary(art))
	fmt.Printf("dns upstreams: %s\n", config.DNSSummary(cfg))
	fmt.Printf("revision: %s\n", art.Hash[:16])
	for _, w := range art.Warnings {
		fmt.Println("warning:", w)
	}
	return 0
}

func cmdCompile(args []string) int {
	fs := flag.NewFlagSet("compile", flag.ContinueOnError)
	path := fs.String("c", "", "config file")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "compile: -c <file> is required")
		return 2
	}
	_, art, err := loadAndCompile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid:", err)
		return 1
	}
	if *asJSON {
		type lpmView struct {
			Index    int      `json:"index"`
			Prefixes []string `json:"prefixes"`
		}
		type view struct {
			Version   int              `json:"version"`
			Hash      string           `json:"hash"`
			Outbounds map[string]uint8 `json:"outbounds"`
			Rules     []string         `json:"rules"`
			LPM       []lpmView        `json:"lpm"`
		}
		v := view{Version: art.Version, Hash: art.Hash, Outbounds: art.Outbounds}
		for _, r := range art.Rules {
			v.Rules = append(v.Rules, describeSet(art, r))
		}
		for i, s := range art.LPM {
			vw := lpmView{Index: i}
			for _, p := range s.Prefixes {
				vw.Prefixes = append(vw.Prefixes, p.String())
			}
			v.LPM = append(v.LPM, vw)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		return 0
	}
	fmt.Printf("version %d  hash %s\n", art.Version, art.Hash)
	fmt.Printf("outbounds: %s\n", outboundSummary(art))
	for i, r := range art.Rules {
		fmt.Printf("%3d  %s\n", i, describeSet(art, r))
	}
	for i, s := range art.LPM {
		fmt.Printf("lpm %d: %d prefixes\n", i, len(s.Prefixes))
	}
	return 0
}

func describeSet(a *compiler.Artifact, r ebpfabi.MatchSet) string {
	typ := map[uint8]string{
		ebpfabi.MatchIPSet:       "dip",
		ebpfabi.MatchSourceIPSet: "sip",
		ebpfabi.MatchPort:        "dport",
		ebpfabi.MatchSourcePort:  "sport",
		ebpfabi.MatchL4Proto:     "l4proto",
		ebpfabi.MatchIPVersion:   "ipversion",
		ebpfabi.MatchFallback:    "fallback",
	}[r.Type]
	out := outboundName(a, r.Outbound)
	if r.Not != 0 {
		typ = "!" + typ
	}
	switch r.Type {
	case ebpfabi.MatchIPSet, ebpfabi.MatchSourceIPSet:
		idx := int(uint32(r.Value[0]) | uint32(r.Value[1])<<8 | uint32(r.Value[2])<<16 | uint32(r.Value[3])<<24)
		if idx < len(a.LPM) {
			var parts []string
			for _, p := range a.LPM[idx].Prefixes {
				parts = append(parts, p.String())
			}
			return fmt.Sprintf("%s{%s} -> %s", typ, strings.Join(parts, ","), out)
		}
		return fmt.Sprintf("%s{?} -> %s", typ, out)
	case ebpfabi.MatchPort, ebpfabi.MatchSourcePort:
		lo := uint16(r.Value[0]) | uint16(r.Value[1])<<8
		hi := uint16(r.Value[2]) | uint16(r.Value[3])<<8
		return fmt.Sprintf("%s{%d-%d} -> %s", typ, lo, hi, out)
	case ebpfabi.MatchL4Proto, ebpfabi.MatchIPVersion:
		return fmt.Sprintf("%s{mask 0x%x} -> %s", typ, r.Flags, out)
	default:
		return fmt.Sprintf("%s -> %s", typ, out)
	}
}

func outboundName(a *compiler.Artifact, id uint8) string {
	if id == ebpfabi.OutboundLogicalOr {
		return "||"
	}
	if id == ebpfabi.OutboundLogicalAnd {
		return "&&"
	}
	names := make([]string, 0, len(a.Outbounds))
	for n := range a.Outbounds {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if a.Outbounds[n] == id {
			return n
		}
	}
	return fmt.Sprintf("#%d", id)
}

func outboundSummary(a *compiler.Artifact) string {
	names := make([]string, 0, len(a.Outbounds))
	for n := range a.Outbounds {
		names = append(names, n)
	}
	sort.Strings(names)
	var parts []string
	for _, n := range names {
		parts = append(parts, fmt.Sprintf("%s=%d", n, a.Outbounds[n]))
	}
	return strings.Join(parts, ", ")
}

func cmdTrace(args []string) int {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	path := fs.String("c", "", "config file")
	sip := fs.String("sip", "", "source IP")
	dip := fs.String("dip", "", "destination IP")
	sport := fs.Uint("sport", 0, "source port")
	dport := fs.Uint("dport", 0, "destination port")
	proto := fs.String("proto", "tcp", "tcp or udp")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, art, err := loadAndCompile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid:", err)
		return 1
	}
	src, err1 := parseAddr(*sip)
	dst, err2 := parseAddr(*dip)
	if err1 != nil || err2 != nil {
		fmt.Fprintln(os.Stderr, "trace: --sip and --dip must be valid IP addresses")
		return 2
	}
	p := policy.Packet{Sip: src, Dip: dst, Sport: uint16(*sport), Dport: uint16(*dport), IPVer: uint8(4)}
	if src.Is6() || dst.Is6() {
		p.IPVer = 6
	}
	switch strings.ToLower(*proto) {
	case "tcp":
		p.L4Proto = ebpfabi.L4ProtoTCP
	case "udp":
		p.L4Proto = ebpfabi.L4ProtoUDP
	default:
		fmt.Fprintln(os.Stderr, "trace: --proto must be tcp or udp")
		return 2
	}
	r := policy.EvaluateNamed(art, p)
	fmt.Println(r.String())
	if !r.Matched {
		return 1
	}
	return 0
}

func cmdDNS(args []string) int {
	if len(args) == 0 || args[0] != "query" {
		fmt.Fprintln(os.Stderr, "usage: rock dns query -c <file> --name <domain> [--type A] [--upstream name]")
		return 2
	}
	fs := flag.NewFlagSet("dns query", flag.ContinueOnError)
	path := fs.String("c", "", "config file")
	name := fs.String("name", "", "domain name")
	qtypeStr := fs.String("type", "A", "A, AAAA, CNAME, HTTPS, TXT")
	upName := fs.String("upstream", "", "force an upstream name from dns.upstream")
	timeout := fs.Duration("timeout", 8*time.Second, "query timeout")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *path == "" || *name == "" {
		fmt.Fprintln(os.Stderr, "dns query: -c and --name are required")
		return 2
	}
	cfg, _, err := loadAndCompile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid config:", err)
		return 1
	}
	names := map[string]bool{}
	for n := range cfg.DNS.Upstreams {
		names[n] = true
	}
	qtype := mdns.StringToType[strings.ToUpper(*qtypeStr)]
	if qtype == 0 {
		fmt.Fprintln(os.Stderr, "dns query: unknown type", *qtypeStr)
		return 2
	}
	pick := *upName
	if pick == "" {
		rt, err := dns.BuildRouting(cfg, names)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		pick = rt.PickRequest(*name, qtype)
	}
	if pick == "reject" {
		fmt.Println("rejected by dns.routing.request")
		return 0
	}
	raw, ok := cfg.DNS.Upstreams[pick]
	if !ok {
		fmt.Fprintf(os.Stderr, "upstream %q is not defined (asis is only valid inside the relay)\n", pick)
		return 1
	}
	up, err := dns.NewUpstream(pick, raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	q := new(mdns.Msg)
	q.SetQuestion(mdns.Fqdn(*name), qtype)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	resp, err := up.Exchange(ctx, q)
	if err != nil {
		fmt.Fprintf(os.Stderr, "query %s via %s: %v\n", *name, pick, err)
		return 1
	}
	fmt.Printf("upstream=%s rcode=%s answers=%d\n", pick, mdns.RcodeToString[resp.Rcode], len(resp.Answer))
	for _, rr := range resp.Answer {
		fmt.Println(" ", rr.String())
	}
	if resp.Rcode != mdns.RcodeSuccess {
		return 1
	}
	return 0
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	path := fs.String("c", "", "config file (optional)")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rep := doctor.Run(doctor.Options{ConfigPath: *path})
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(rep)
	} else {
		for _, c := range rep.Checks {
			fmt.Printf("%-4s %-18s %s\n", c.Status, c.Name, c.Detail)
			if c.Hint != "" && c.Status != doctor.Pass {
				fmt.Printf("     %-18s hint: %s\n", "", c.Hint)
			}
		}
		fmt.Println()
		if rep.OK() {
			fmt.Println("doctor: all checks passed")
		} else {
			fmt.Println("doctor: blocking issues found (see FAIL above)")
		}
	}
	if !rep.OK() {
		return 1
	}
	return 0
}

type runtimeSnapshot struct {
	cfg *config.Config
	art *compiler.Artifact
	rev string
}

func cmdRun(args []string, defaultConfig string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	path := fs.String("c", defaultConfig, "config file")
	apiOnly := fs.Bool("api-only", false, "run the control plane without loading the datapath")
	listen := fs.String("listen", "", "override api.listen")
	object := fs.String("object", "", "path to rock_bpfel.o (default: embedded)")
	stateDir := fs.String("state-dir", defaultStateDir, "directory holding rock.db (accounts, settings, audit)")
	noUI := fs.Bool("no-ui", false, "disable the embedded web console")
	uiDir := fs.String("ui-dir", "", "serve the console from this directory instead of the embedded assets")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" {
		f, _ := filepath.Abs("rock.conf")
		*path = f
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	st, statePath, err := openStoreWithFallback(*stateDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "state:", err)
		return 1
	}
	defer st.Close()
	go sweepSessions(ctx, st)

	cfg, art, err := loadAndCompileWithStore(ctx, st, *path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid config:", err)
		return 1
	}
	rev := configRevision(*path)
	logf := func(format string, args ...any) { log.Printf(format, args...) }

	var (
		dp       *dpHandle
		dh       *dns.Handler
		dsStatus = "disabled (api-only)"
	)

	// current is the single immutable snapshot the HTTP callbacks read.
	// reload replaces it with one atomic Store after the datapath and DNS have
	// been updated, so the API never observes a half-written cfg/art/rev.
	var current atomic.Pointer[runtimeSnapshot]
	current.Store(&runtimeSnapshot{cfg: cfg, art: art, rev: rev})

	var reloadMu sync.Mutex

	// reloadLocked re-reads the config file plus persisted settings overrides.
	// Callers must hold reloadMu. It never assigns the startup locals: every
	// reader outside this function either runs before Serve or reads current.
	reloadLocked := func() error {
		newCfg, newArt, err := loadAndCompileWithStore(ctx, st, *path)
		if err != nil {
			return err
		}
		cur := current.Load()
		if cur == nil {
			return fmt.Errorf("runtime snapshot is missing")
		}
		if newCfg.API.Listen != cur.cfg.API.Listen || newCfg.API.Secret != cur.cfg.API.Secret {
			return fmt.Errorf("api.listen/api.secret changes require a restart")
		}
		if newCfg.API.UI != cur.cfg.API.UI || newCfg.API.ConfigWrite != cur.cfg.API.ConfigWrite ||
			newCfg.API.AllowAnonymousLoopback != cur.cfg.API.AllowAnonymousLoopback {
			return fmt.Errorf("api.ui/api.config_write/api.allow_anonymous_loopback changes require a restart")
		}
		if newCfg.Global.TPROXYPort != cur.cfg.Global.TPROXYPort {
			return fmt.Errorf("global.tproxy_port changes require a restart")
		}
		if newCfg.DNS.Listen != cur.cfg.DNS.Listen {
			return fmt.Errorf("dns.listen changes require a restart")
		}
		if !topologyEqual(cur.cfg, newCfg) {
			return fmt.Errorf("outbound or group changes require a restart (proxy.Router is built at startup)")
		}
		if dp != nil {
			if err := dp.Update(ctx, newArt); err != nil {
				return err
			}
		}
		if dh != nil {
			if err := refreshDNSHandler(dh, newCfg, newArt); err != nil {
				return err
			}
		}
		current.Store(&runtimeSnapshot{cfg: newCfg, art: newArt, rev: configRevision(*path)})
		return nil
	}
	reload := func() error {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		return reloadLocked()
	}
	writeConfig := func(content string) error {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		if err := validateConfigContent(content); err != nil {
			return err
		}
		backup, err := replaceConfig(*path, content)
		if err != nil {
			return err
		}
		if err := reloadLocked(); err != nil {
			if backup != "" {
				if rbErr := os.Rename(backup, *path); rbErr == nil {
					_ = reloadLocked()
				}
			}
			return err
		}
		return nil
	}

	addr := cfg.API.Listen
	if *listen != "" {
		addr = *listen
	}
	srv := api.New(api.Options{
		Listen:                 addr,
		Secret:                 cfg.API.Secret,
		AllowAnonymousLoopback: cfg.API.AllowAnonymousLoopback,
		Version:                Version,
		ConfigRevision:         rev,
		Revision: func() string {
			if s := current.Load(); s != nil {
				return s.rev
			}
			return ""
		},
		DatapathStatus: func() string { return dsStatus },
		Store:          st,
		ConfigWrite:    cfg.API.ConfigWrite,
		UI:             cfg.API.UI && !*noUI,
		UIDir:          *uiDir,
		ConfigPath:     *path,
		Artifact: func() *compiler.Artifact {
			if s := current.Load(); s != nil {
				return s.art
			}
			return nil
		},
		Runtime: func() map[string]any {
			out := map[string]any{
				"pid":       os.Getpid(),
				"config":    *path,
				"state_dir": statePath,
				"api_only":  *apiOnly,
			}
			if s := current.Load(); s != nil {
				out["dns_listen"] = s.cfg.DNS.Listen
			}
			if dp != nil {
				out["generation"] = dp.Manager.Generation()
			}
			return out
		},
		Reload:         reload,
		ValidateConfig: validateConfigContent,
		WriteConfig:    writeConfig,
		DNSUpstreams: func() map[string]string {
			if s := current.Load(); s != nil {
				return s.cfg.DNS.Upstreams
			}
			return nil
		},
		Groups: func() []config.Group {
			if s := current.Load(); s != nil {
				return s.cfg.Groups
			}
			return nil
		},
		Stats: func() map[uint32]uint64 {
			if dp == nil {
				return nil
			}
			m, err := dp.Backend.Stats(context.Background())
			if err != nil {
				return nil
			}
			return m
		},
	})
	log.SetOutput(io.MultiWriter(os.Stderr, srv.Logs()))

	if *apiOnly {
		dh, err = newDNSHandler(cfg, art, nil, logf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "dns:", err)
			return 1
		}
	} else {
		h, err := startDataplane(ctx, cfg, art, *object)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		dp = h
		defer dp.Close()
		go sweepLoop(dp.Backend)
		dsStatus = dp.Status
		dh = dp.DNS
		fmt.Printf("datapath: ready, generation %d, %d match sets, %s\n",
			dp.Manager.Generation(), art.RuleCount(), dsStatus)
	}

	if cfg.DNS.Listen != "" {
		if cfg.DNS.RequestFallback == "" || cfg.DNS.RequestFallback == "asis" {
			fmt.Fprintln(os.Stderr, "warning: dns.listen with an asis request fallback answers SERVFAIL; "+
				"set dns.routing.request fallback to a named upstream")
		}
		dnsSrv, err := startDNSListener(ctx, dh, cfg.DNS.Listen, logf)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer dnsSrv.Close()
		fmt.Printf("dns.listen: %s (udp+tcp)\n", dnsSrv.Addr())
	}
	srv.SetDNS(dh)

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()
	fmt.Printf("rock %s: api on http://%s (datapath %s)\n", Version, addr, dsStatus)
	if cfg.API.UI && !*noUI {
		fmt.Printf("web console: http://%s/ui/\n", addr)
	}
	fmt.Printf("state: %s\n", filepath.Join(statePath, "rock.db"))

	for {
		select {
		case <-ctx.Done():
			<-serveErr
			return 0
		case err := <-serveErr:
			if err != nil && !errors.Is(err, context.Canceled) {
				fmt.Fprintln(os.Stderr, "api:", err)
				return 1
			}
			return 0
		case <-hup:
			if err := reload(); err != nil {
				fmt.Fprintf(os.Stderr, "reload rejected (old policy stays active): %v\n", err)
				continue
			}
			cur := current.Load()
			if dp != nil {
				fmt.Printf("reload: generation %d, %d match sets, revision %s\n",
					dp.Manager.Generation(), cur.art.RuleCount(), cur.art.Hash[:16])
			} else {
				fmt.Printf("reload: %d match sets, revision %s\n", cur.art.RuleCount(), cur.art.Hash[:16])
			}
		}
	}
}

type connSweeper interface {
	SweepConnState(nowNS, ttlNS uint64) (int, error)
}

func sweepLoop(b datapath.Backend) {
	sw, ok := b.(connSweeper)
	if !ok {
		return
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for range tick.C {
		_, _ = sw.SweepConnState(uint64(time.Now().UnixNano()), uint64(5*time.Minute))
	}
}

func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP %q", s)
	}
	return a, nil
}
