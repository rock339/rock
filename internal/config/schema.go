package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Config is the fully decoded, validated configuration.
type Config struct {
	Version   int
	Global    Global
	DNS       DNS
	Outbounds []Outbound
	Groups    []Group
	Routing   Routing
	API       API
	Sources   []string
}

type Global struct {
	TPROXYPort                uint16
	LANInterfaces             []string
	WANInterfaces             []string
	LogLevel                  string
	DialMode                  string
	SniffingTimeout           time.Duration
	AutoConfigKernelParameter bool
	SoMark                    uint32
	DisableTHP                bool
	ConnStateSize             uint32
	TCPCheckURL               []string
	TCPCheckHTTPMethod        string
	UDPCheckDNS               []string
	CheckInterval             time.Duration
	CheckTolerance            time.Duration
}

type DNS struct {
	Mode             string
	Listen           string
	Upstreams        map[string]string
	// UpstreamVia maps an upstream name to the outbound or group its queries
	// must be dialed through (dns.upstream.<name>.via).
	UpstreamVia map[string]string
	// Bootstrap is the direct resolver used for upstream host names. It is
	// always queried without an outbound, so a proxied upstream cannot recurse
	// through rock's own DNS path.
	Bootstrap        string
	RequestRules     []Rule
	RequestFallback  string
	ResponseRules    []Rule
	ResponseFallback string
	Optimistic       bool
	OptimisticTTL    int
	StaleReplyTTL    int
	MaxSize          int
	FakeIP           bool
}

type Outbound struct {
	Name string
	Link string
}

type Group struct {
	Name    string
	Members []string
	Policy  string
}

type Routing struct {
	Rules    []Rule
	Fallback string
}

type API struct {
	Listen                 string
	Secret                 string
	UI                     bool
	ConfigWrite            bool
	AllowAnonymousLoopback bool
}

// DefaultSoMark marks sockets rock creates for its own traffic (outbound
// dialers and DNS upstreams) so the egress hook skips them.
const DefaultSoMark uint32 = 0x8000000

// Defaults returns the documented defaults.
func Defaults() Config {
	return Config{
		Version: 1,
		Global: Global{
			TPROXYPort:      12345,
			LogLevel:        "info",
			DialMode:        "domain",
			SniffingTimeout: 30 * time.Millisecond,
			SoMark:          DefaultSoMark,
			ConnStateSize:   DefaultConnStates(),
		},
		DNS: DNS{
			Mode:          "realip",
			Optimistic:    true,
			OptimisticTTL: 60,
			StaleReplyTTL: 30,
			MaxSize:       8192,
		},
		API: API{Listen: "127.0.0.1:9527", UI: true},
	}
}

func DefaultConnStates() uint32 { return 16384 }

// Decode turns the merged blocks into a Config and performs shape checks.
// Semantic checks that need the compiler live in Validate.
func Decode(files []*File) (*Config, error) {
	cfg := Defaults()
	var all []*Block
	for _, f := range files {
		cfg.Sources = append(cfg.Sources, f.Path)
		if f.Version != 0 && f.Version != 1 {
			return nil, fmt.Errorf("%s: unsupported config version %d (supported: 1)", f.Path, f.Version)
		}
		all = append(all, f.Blocks...)
	}

	seen := map[string]bool{}
	for _, b := range all {
		switch b.Name {
		case "global", "dns", "outbound", "group", "routing", "api":
			if b.Name != "group" && b.Name != "outbound" && seen[b.Name] {
				return nil, fmt.Errorf("%s:%d: duplicate section %q", b.Pos.String(), b.Pos.Line, b.Name)
			}
			seen[b.Name] = true
		default:
			return nil, fmt.Errorf("%s:%d: unknown section %q", b.Pos.String(), b.Pos.Line, b.Name)
		}
	}

	for _, b := range all {
		var err error
		switch b.Name {
		case "global":
			err = decodeGlobal(b, &cfg)
		case "dns":
			err = decodeDNS(b, &cfg, files)
		case "outbound":
			err = decodeOutbound(b, &cfg)
		case "group":
			err = decodeGroup(b, &cfg)
		case "routing":
			err = decodeRouting(b, &cfg, files)
		case "api":
			err = decodeAPI(b, &cfg)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := validateShape(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func decodeGlobal(b *Block, cfg *Config) error {
	if err := b.allow("tproxy_port", "lan_interface", "wan_interface", "log_level", "dial_mode", "sniffing_timeout", "auto_config_kernel_parameter", "so_mark", "disable_thp", "conn_state_size", "tcp_check_url", "tcp_check_http_method", "udp_check_dns", "check_interval", "check_tolerance"); err != nil {
		return err
	}
	var err error
	if cfg.Global.TPROXYPort, err = b.uint16("tproxy_port", cfg.Global.TPROXYPort); err != nil {
		return err
	}
	if cfg.Global.LANInterfaces, err = b.ifaceList("lan_interface"); err != nil {
		return err
	}
	if cfg.Global.WANInterfaces, err = b.ifaceList("wan_interface"); err != nil {
		return err
	}
	if cfg.Global.LogLevel, err = b.str("log_level", cfg.Global.LogLevel); err != nil {
		return err
	}
	if cfg.Global.DialMode, err = b.str("dial_mode", cfg.Global.DialMode); err != nil {
		return err
	}
	if cfg.Global.SniffingTimeout, err = b.duration("sniffing_timeout", cfg.Global.SniffingTimeout); err != nil {
		return err
	}
	if cfg.Global.AutoConfigKernelParameter, err = b.boolean("auto_config_kernel_parameter", cfg.Global.AutoConfigKernelParameter); err != nil {
		return err
	}
	if cfg.Global.SoMark, err = b.uint32("so_mark", cfg.Global.SoMark); err != nil {
		return err
	}
	if cfg.Global.DisableTHP, err = b.boolean("disable_thp", cfg.Global.DisableTHP); err != nil {
		return err
	}
	if cfg.Global.ConnStateSize, err = b.uint32("conn_state_size", cfg.Global.ConnStateSize); err != nil {
		return err
	}
	if v, ok := b.entry("tcp_check_url"); ok {
		cfg.Global.TCPCheckURL = splitValues(v)
	}
	if cfg.Global.TCPCheckHTTPMethod, err = b.str("tcp_check_http_method", cfg.Global.TCPCheckHTTPMethod); err != nil {
		return err
	}
	if v, ok := b.entry("udp_check_dns"); ok {
		cfg.Global.UDPCheckDNS = splitValues(v)
	}
	if cfg.Global.CheckInterval, err = b.duration("check_interval", cfg.Global.CheckInterval); err != nil {
		return err
	}
	if cfg.Global.CheckTolerance, err = b.duration("check_tolerance", cfg.Global.CheckTolerance); err != nil {
		return err
	}
	return nil
}

func decodeDNS(b *Block, cfg *Config, files []*File) error {
	if err := b.allow("mode", "listen", "upstream", "bootstrap", "routing", "cache", "fakeip"); err != nil {
		return err
	}
	var err error
	if cfg.DNS.Mode, err = b.str("mode", cfg.DNS.Mode); err != nil {
		return err
	}
	if cfg.DNS.Listen, err = b.str("listen", cfg.DNS.Listen); err != nil {
		return err
	}
	if cfg.DNS.Bootstrap, err = b.str("bootstrap", cfg.DNS.Bootstrap); err != nil {
		return err
	}
	if ub, ok := b.block("upstream"); ok {
		cfg.DNS.Upstreams = map[string]string{}
		cfg.DNS.UpstreamVia = map[string]string{}
		for _, e := range ub.Entries {
			if e.Block != nil {
				url, via, err := decodeUpstreamBlock(e)
				if err != nil {
					return err
				}
				cfg.DNS.Upstreams[e.Key] = url
				if via != "" {
					cfg.DNS.UpstreamVia[e.Key] = via
				}
				continue
			}
			if e.Rule != nil || len(e.Values) == 0 {
				return fmt.Errorf("dns.upstream.%s: expected a single URL or a { url: ... } block", e.Key)
			}
			switch {
			case len(e.Values) == 1:
				cfg.DNS.Upstreams[e.Key] = e.Values[0].Text
			case len(e.Values) == 3 && strings.EqualFold(e.Values[1].Text, "via"):
				// Terse form: 'tls://dns.google:853' via proxy
				cfg.DNS.Upstreams[e.Key] = e.Values[0].Text
				cfg.DNS.UpstreamVia[e.Key] = e.Values[2].Text
			default:
				return fmt.Errorf("dns.upstream.%s: expected 'url', 'url' via <outbound> or a { url: ...; via: ... } block", e.Key)
			}
		}
	}
	if rb, ok := b.block("routing"); ok {
		if req, ok := rb.block("request"); ok {
			cfg.DNS.RequestRules, cfg.DNS.RequestFallback, err = decodeDNSRouting(req)
			if err != nil {
				return err
			}
		}
		if resp, ok := rb.block("response"); ok {
			cfg.DNS.ResponseRules, cfg.DNS.ResponseFallback, err = decodeDNSRouting(resp)
			if err != nil {
				return err
			}
		}
	}
	if cb, ok := b.block("cache"); ok {
		if cfg.DNS.Optimistic, err = cb.boolean("optimistic", cfg.DNS.Optimistic); err != nil {
			return err
		}
		if cfg.DNS.MaxSize, err = cb.integer("max_size", cfg.DNS.MaxSize); err != nil {
			return err
		}
		if cfg.DNS.OptimisticTTL, err = cb.integer("optimistic_ttl", cfg.DNS.OptimisticTTL); err != nil {
			return err
		}
		if cfg.DNS.StaleReplyTTL, err = cb.integer("stale_reply_ttl", cfg.DNS.StaleReplyTTL); err != nil {
			return err
		}
	}
	if fb, ok := b.block("fakeip"); ok {
		if cfg.DNS.FakeIP, err = fb.boolean("enable", false); err != nil {
			return err
		}
	}
	return nil
}

// decodeUpstreamBlock reads the long form of one dns.upstream entry:
//
//	upstream {
//	  secure {
//	    url: 'tls://dns.google:853'
//	    via: proxy
//	  }
//	}
func decodeUpstreamBlock(e Entry) (string, string, error) {
	b := e.Block
	if err := b.allow("url", "via"); err != nil {
		return "", "", err
	}
	urlv, ok := b.value("url")
	if !ok {
		return "", "", fmt.Errorf("dns.upstream.%s: url is required in the block form", e.Key)
	}
	via, _ := b.str("via", "")
	return urlv.Text, via, nil
}

func decodeDNSRouting(b *Block) ([]Rule, string, error) {
	var rules []Rule
	fallback := ""
	for _, e := range b.Entries {
		switch {
		case e.Rule != nil:
			rules = append(rules, *e.Rule)
		case e.Key == "fallback":
			if len(e.Values) == 0 {
				return nil, "", fmt.Errorf("%d:%d: fallback requires a value", e.Pos.Line, e.Pos.Col)
			}
			fallback = e.Values[0].Text
		default:
			return nil, "", fmt.Errorf("%d:%d: unexpected %q in dns routing", e.Pos.Line, e.Pos.Col, e.Key)
		}
	}
	return rules, fallback, nil
}

func decodeOutbound(b *Block, cfg *Config) error {
	seen := map[string]bool{}
	for _, e := range b.Entries {
		if seen[e.Key] {
			return fmt.Errorf("%d:%d: duplicate outbound %q", e.Pos.Line, e.Pos.Col, e.Key)
		}
		seen[e.Key] = true
		o := Outbound{Name: e.Key}
		switch {
		case e.Block != nil:
			if len(e.Block.Entries) != 0 {
				return fmt.Errorf("%d:%d: outbound %q must be empty or a URL", e.Pos.Line, e.Pos.Col, e.Key)
			}
		case len(e.Values) == 1:
			o.Link = e.Values[0].Text
		default:
			return fmt.Errorf("%d:%d: outbound %q needs a URL", e.Pos.Line, e.Pos.Col, e.Key)
		}
		cfg.Outbounds = append(cfg.Outbounds, o)
	}
	return nil
}

func decodeGroup(b *Block, cfg *Config) error {
	for _, sub := range b.subBlocks() {
		g := Group{Name: sub.Name, Policy: "select"}
		var err error
		if g.Members, err = sub.ifaceList("members"); err != nil {
			return err
		}
		if g.Policy, err = sub.str("policy", g.Policy); err != nil {
			return err
		}
		cfg.Groups = append(cfg.Groups, g)
	}
	return nil
}

func decodeRouting(b *Block, cfg *Config, files []*File) error {
	for _, e := range b.Entries {
		switch {
		case e.Rule != nil:
			cfg.Routing.Rules = append(cfg.Routing.Rules, *e.Rule)
		case e.Key == "fallback":
			if len(e.Values) == 0 {
				return fmt.Errorf("%d:%d: routing fallback requires a value", e.Pos.Line, e.Pos.Col)
			}
			cfg.Routing.Fallback = e.Values[0].Text
		default:
			return fmt.Errorf("%d:%d: unexpected %q in routing (rules need '->')", e.Pos.Line, e.Pos.Col, e.Key)
		}
	}
	return nil
}

func decodeAPI(b *Block, cfg *Config) error {
	if err := b.allow("listen", "secret", "ui", "config_write", "allow_anonymous_loopback"); err != nil {
		return err
	}
	var err error
	if cfg.API.Listen, err = b.str("listen", cfg.API.Listen); err != nil {
		return err
	}
	if cfg.API.Secret, err = b.str("secret", cfg.API.Secret); err != nil {
		return err
	}
	if cfg.API.UI, err = b.boolean("ui", cfg.API.UI); err != nil {
		return err
	}
	if cfg.API.ConfigWrite, err = b.boolean("config_write", cfg.API.ConfigWrite); err != nil {
		return err
	}
	if cfg.API.AllowAnonymousLoopback, err = b.boolean("allow_anonymous_loopback", cfg.API.AllowAnonymousLoopback); err != nil {
		return err
	}
	return nil
}

// GroupPolicies lists every outbound group policy accepted by
// outbound.NewGroup. Keep this in sync with the group implementation, the API
// settings validator, the OpenAPI schema and the web console.
var GroupPolicies = []string{"select", "fixed", "min", "min_avg10", "min_moving_avg", "random"}

// ValidGroupPolicy reports whether policy is supported.
func ValidGroupPolicy(policy string) bool {
	for _, p := range GroupPolicies {
		if p == policy {
			return true
		}
	}
	return false
}

func validateShape(cfg *Config) error {
	switch cfg.Global.DialMode {
	case "domain":
	default:
		return fmt.Errorf("global.dial_mode: %q is not supported in v1 (only domain)", cfg.Global.DialMode)
	}
	if cfg.Global.ConnStateSize != 0 && (cfg.Global.ConnStateSize < 1024 || cfg.Global.ConnStateSize > 1<<20) {
		return fmt.Errorf("global.conn_state_size must be between 1024 and 1048576, got %d", cfg.Global.ConnStateSize)
	}
	switch cfg.DNS.Mode {
	case "realip", "fakeip":
	default:
		return fmt.Errorf("dns.mode: unsupported value %q", cfg.DNS.Mode)
	}
	if cfg.DNS.Mode == "fakeip" || cfg.DNS.FakeIP {
		return fmt.Errorf("dns.mode=fakeip is not part of v1 (decision D2); use realip")
	}
	if cfg.API.Secret == "" && !isLoopbackListen(cfg.API.Listen) {
		return fmt.Errorf("api.secret is required when api.listen %q is not loopback", cfg.API.Listen)
	}
	if cfg.API.Listen != "" {
		if _, _, err := net.SplitHostPort(cfg.API.Listen); err != nil {
			return fmt.Errorf("api.listen %q: %v", cfg.API.Listen, err)
		}
	}
	for _, g := range cfg.Groups {
		if !ValidGroupPolicy(g.Policy) {
			return fmt.Errorf("group %q: unsupported policy %q (accepted: %s)",
				g.Name, g.Policy, strings.Join(GroupPolicies, ", "))
		}
	}
	return nil
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (b *Block) allow(keys ...string) error {
	ok := map[string]bool{}
	for _, k := range keys {
		ok[k] = true
	}
	for _, e := range b.Entries {
		if e.Block != nil {
			if !ok[e.Key] {
				return fmt.Errorf("%d:%d: unknown section %q in %q", e.Pos.Line, e.Pos.Col, e.Key, b.Name)
			}
			continue
		}
		if e.Rule != nil {
			continue
		}
		if !ok[e.Key] {
			return fmt.Errorf("%d:%d: unknown key %q in %q (accepted: %s)", e.Pos.Line, e.Pos.Col, e.Key, b.Name, strings.Join(keys, ", "))
		}
	}
	return nil
}

func (b *Block) value(key string) (Value, bool) {
	e, ok := b.entry(key)
	if !ok || len(e.Values) == 0 {
		return Value{}, false
	}
	return e.Values[0], true
}

func (b *Block) str(key, def string) (string, error) {
	v, ok := b.value(key)
	if !ok {
		return def, nil
	}
	return v.Text, nil
}

func (b *Block) integer(key string, def int) (int, error) {
	v, ok := b.value(key)
	if !ok {
		return def, nil
	}
	n, err := strconv.Atoi(v.Text)
	if err != nil {
		return 0, fmt.Errorf("%d:%d: %s must be an integer, got %q", v.Pos.Line, v.Pos.Col, key, v.Text)
	}
	return n, nil
}

func (b *Block) uint32(key string, def uint32) (uint32, error) {
	v, ok := b.value(key)
	if !ok {
		return def, nil
	}
	n, err := strconv.ParseUint(v.Text, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("%d:%d: %s must be a 32-bit integer, got %q", v.Pos.Line, v.Pos.Col, key, v.Text)
	}
	return uint32(n), nil
}

func (b *Block) uint16(key string, def uint16) (uint16, error) {
	v, ok := b.value(key)
	if !ok {
		return def, nil
	}
	n, err := strconv.ParseUint(v.Text, 0, 16)
	if err != nil {
		return 0, fmt.Errorf("%d:%d: %s must be a 16-bit port, got %q", v.Pos.Line, v.Pos.Col, key, v.Text)
	}
	return uint16(n), nil
}

func (b *Block) boolean(key string, def bool) (bool, error) {
	v, ok := b.value(key)
	if !ok {
		return def, nil
	}
	switch strings.ToLower(v.Text) {
	case "true", "yes", "1", "on":
		return true, nil
	case "false", "no", "0", "off":
		return false, nil
	}
	return false, fmt.Errorf("%d:%d: %s must be true or false, got %q", v.Pos.Line, v.Pos.Col, key, v.Text)
}

func (b *Block) duration(key string, def time.Duration) (time.Duration, error) {
	v, ok := b.value(key)
	if !ok {
		return def, nil
	}
	d, err := time.ParseDuration(v.Text)
	if err != nil {
		return 0, fmt.Errorf("%d:%d: invalid duration %q", v.Pos.Line, v.Pos.Col, v.Text)
	}
	return d, nil
}

func splitValues(e Entry) []string {
	var out []string
	for _, v := range e.Values {
		for _, part := range strings.Split(v.Text, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

func (b *Block) ifaceList(key string) ([]string, error) {
	e, ok := b.entry(key)
	if !ok {
		return nil, nil
	}
	var out []string
	for _, v := range e.Values {
		for _, part := range strings.Split(v.Text, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out, nil
}
