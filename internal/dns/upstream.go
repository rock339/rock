package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// Upstream is one DNS server.
type Upstream interface {
	Name() string
	Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error)
	Close() error
}

// Dialer is the subset of outbound.Dialer that DNS needs. *outbound.SOCKS5,
// *outbound.Shadowsocks and *outbound.Group all satisfy it, so a DoT/DoH
// upstream can be dialed through a proxy without importing the outbound
// package here.
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// DialerFunc adapts a function to Dialer.
type DialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f DialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

type clientUpstream struct {
	name     string
	scheme   string
	network  string // udp, tcp, tcp-tls
	addr     string
	host     string
	retryTCP bool
	dialer   *net.Dialer
	client   *mdns.Client
	tlsConf  *tls.Config
	dohURL   string
	http     *http.Client

	// via is the outbound that carries this upstream's queries; nil means the
	// query leaves directly with SO_MARK.
	via       Dialer
	bootstrap *Bootstrap
}

type upstreamOptions struct {
	insecure  bool
	mark      uint32
	via       Dialer
	bootstrap *Bootstrap
}

// UpstreamOption customizes TLS verification (tests/local upstreams).
type UpstreamOption func(*upstreamOptions)

func WithInsecureTLS() UpstreamOption {
	return func(o *upstreamOptions) { o.insecure = true }
}

// WithMark sets SO_MARK on upstream sockets so rock's own resolver queries
// bypass the datapath egress hook instead of being intercepted again.
func WithMark(mark uint32) UpstreamOption {
	return func(o *upstreamOptions) { o.mark = mark }
}

// WithVia dials this upstream through an outbound instead of leaving directly.
// Only stream schemes are allowed (tcp, tls, https).
func WithVia(d Dialer) UpstreamOption {
	return func(o *upstreamOptions) { o.via = d }
}

// WithBootstrap supplies the direct resolver used for the upstream host name
// when WithVia is in effect.
func WithBootstrap(b *Bootstrap) UpstreamOption {
	return func(o *upstreamOptions) { o.bootstrap = b }
}

func upstreamDialer(mark uint32) *net.Dialer {
	if mark == 0 {
		return nil
	}
	return &net.Dialer{Timeout: 5 * time.Second, Control: markControl(mark)}
}

func NewUpstream(name, raw string, options ...UpstreamOption) (Upstream, error) {
	o := &upstreamOptions{}
	for _, fn := range options {
		fn(o)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("dns upstream %q: %w", name, err)
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("dns upstream %q: missing host", name)
	}
	port := u.Port()
	dialer := upstreamDialer(o.mark)
	up := &clientUpstream{
		name:      name,
		scheme:    scheme,
		host:      host,
		dialer:    dialer,
		via:       o.via,
		bootstrap: o.bootstrap,
	}
	switch scheme {
	case "udp":
		if o.via != nil {
			return nil, fmt.Errorf("dns upstream %q: via is not supported for udp, use tcp, tls or https", name)
		}
		if port == "" {
			port = "53"
		}
		up.network, up.addr, up.retryTCP = "udp", net.JoinHostPort(host, port), true
		up.client = &mdns.Client{Net: "udp", Timeout: 5 * time.Second, Dialer: dialer}
	case "tcp":
		if port == "" {
			port = "53"
		}
		up.network, up.addr = "tcp", net.JoinHostPort(host, port)
		if o.via == nil {
			up.client = &mdns.Client{Net: "tcp", Timeout: 5 * time.Second, Dialer: dialer}
		}
	case "tcp+udp", "udp+tcp":
		if o.via != nil {
			return nil, fmt.Errorf("dns upstream %q: via is not supported for %s, use tcp, tls or https", name, scheme)
		}
		if port == "" {
			port = "53"
		}
		up.network, up.addr, up.retryTCP = "udp", net.JoinHostPort(host, port), true
		up.client = &mdns.Client{Net: "udp", Timeout: 5 * time.Second, Dialer: dialer}
	case "tls":
		if port == "" {
			port = "853"
		}
		up.network, up.addr = "tcp-tls", net.JoinHostPort(host, port)
		up.tlsConf = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: o.insecure}
		if o.via == nil {
			up.client = &mdns.Client{
				Net:       "tcp-tls",
				Timeout:   5 * time.Second,
				Dialer:    dialer,
				TLSConfig: up.tlsConf,
			}
		}
	case "https":
		if port == "" {
			port = "443"
		}
		path := u.Path
		if path == "" {
			path = "/dns-query"
		}
		up.dohURL = (&url.URL{Scheme: "https", Host: net.JoinHostPort(host, port), Path: path, RawQuery: u.RawQuery}).String()
		transport := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: o.insecure,
			},
		}
		if dialer != nil {
			transport.DialContext = dialer.DialContext
		}
		if o.via != nil {
			// The configured outbound is the only proxy for this upstream;
			// an environment proxy would bypass it.
			transport.Proxy = nil
			transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				target, err := up.dialTarget(ctx, addr)
				if err != nil {
					return nil, err
				}
				return o.via.DialContext(ctx, "tcp", target)
			}
		}
		up.http = &http.Client{Timeout: 8 * time.Second, Transport: transport}
	default:
		return nil, fmt.Errorf("dns upstream %q: unsupported scheme %q", name, scheme)
	}
	return up, nil
}

func (u *clientUpstream) Name() string { return u.name }

func (u *clientUpstream) Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	if u.dohURL != "" {
		return u.exchangeDoH(ctx, req)
	}
	if u.via != nil {
		return u.exchangeStream(ctx, req)
	}
	resp, _, err := u.client.ExchangeContext(ctx, req, u.addr)
	if err != nil {
		return nil, err
	}
	if resp.Truncated && u.retryTCP {
		tcp := &mdns.Client{Net: "tcp", Timeout: 5 * time.Second, Dialer: u.dialer}
		resp, _, err = tcp.ExchangeContext(ctx, req, u.addr)
		return resp, err
	}
	return resp, nil
}

// exchangeStream performs one DNS exchange over a proxy-carried stream. The
// TLS handshake happens inside WriteMsg, so the deadline covers both.
func (u *clientUpstream) exchangeStream(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	target, err := u.dialTarget(ctx, u.addr)
	if err != nil {
		return nil, err
	}
	conn, err := u.via.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("dns upstream %s via outbound: %w", u.name, err)
	}
	defer func() { _ = conn.Close() }()
	if u.tlsConf != nil {
		conn = tls.Client(conn, u.tlsConf)
	}
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	co := &mdns.Conn{Conn: conn}
	if err := co.WriteMsg(req); err != nil {
		return nil, err
	}
	return co.ReadMsg()
}

// dialTarget resolves addr through the direct bootstrap resolver when its host
// is a name. The outbound therefore always receives an IP:port, which keeps
// the resolution path independent of the proxy and of rock's own DNS.
func (u *clientUpstream) dialTarget(ctx context.Context, addr string) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return addr, nil
	}
	if u.bootstrap == nil {
		return "", fmt.Errorf("dns upstream %s: via needs dns.bootstrap to resolve %q directly", u.name, host)
	}
	return u.bootstrap.Resolve(ctx, addr)
}

func (u *clientUpstream) exchangeDoH(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.dohURL, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/dns-message")
	hreq.Header.Set("Accept", "application/dns-message")
	resp, err := u.http.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh %s: status %d", u.name, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	out := new(mdns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, err
	}
	return out, nil
}

func (u *clientUpstream) Close() error {
	if u.http != nil {
		u.http.CloseIdleConnections()
	}
	return nil
}

// asisUpstream queries the address the client originally asked for.
func asisUpstream(dst string, mark uint32) Upstream {
	dialer := upstreamDialer(mark)
	return &clientUpstream{
		name:    "asis",
		network: "udp",
		addr:    dst,
		dialer:  dialer,
		client:  &mdns.Client{Net: "udp", Timeout: 5 * time.Second, Dialer: dialer},
	}
}
