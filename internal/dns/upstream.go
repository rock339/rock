package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// Upstream is one DNS server.
type Upstream interface {
	Name() string
	Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error)
	Close() error
}

type clientUpstream struct {
	name     string
	network  string // udp, tcp, tcp-tls
	addr     string
	retryTCP bool
	client   *mdns.Client
	dohURL   string
	http     *http.Client
}

type upstreamOptions struct {
	insecure bool
	mark     uint32
}

// UpstreamOption customizes TLS verification and socket marking.
type UpstreamOption func(*upstreamOptions)

func WithInsecureTLS() UpstreamOption {
	return func(o *upstreamOptions) { o.insecure = true }
}

// WithMark applies SO_MARK to every socket created for this upstream so the
// query bypasses rock's own WAN egress hook instead of being routed again.
func WithMark(mark uint32) UpstreamOption {
	return func(o *upstreamOptions) { o.mark = mark }
}

func markControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var setErr error
		if err := c.Control(func(fd uintptr) {
			setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		return setErr
	}
}

func markDialer(mark uint32) *net.Dialer {
	if mark == 0 {
		return nil
	}
	return &net.Dialer{Control: markControl(mark)}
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
	up := &clientUpstream{name: name}
	dialer := markDialer(o.mark)
	switch scheme {
	case "udp":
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
		up.client = &mdns.Client{Net: "tcp", Timeout: 5 * time.Second, Dialer: dialer}
	case "tcp+udp", "udp+tcp":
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
		up.client = &mdns.Client{
			Net:       "tcp-tls",
			Timeout:   5 * time.Second,
			Dialer:    dialer,
			TLSConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: o.insecure},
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
		tr := &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: o.insecure,
			},
		}
		if dialer != nil {
			tr.DialContext = dialer.DialContext
		}
		up.http = &http.Client{Timeout: 8 * time.Second, Transport: tr}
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
	resp, _, err := u.client.ExchangeContext(ctx, req, u.addr)
	if err != nil {
		return nil, err
	}
	if resp.Truncated && u.retryTCP {
		tcp := &mdns.Client{Net: "tcp", Timeout: 5 * time.Second}
		resp, _, err = tcp.ExchangeContext(ctx, req, u.addr)
		return resp, err
	}
	return resp, nil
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
	defer resp.Body.Close()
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

func (u *clientUpstream) Close() error { return nil }

// asisUpstream queries the address the client originally asked for.
func asisUpstream(dst string, mark uint32) Upstream {
	return &clientUpstream{
		name:    "asis",
		network: "udp",
		addr:    dst,
		client:  &mdns.Client{Net: "udp", Timeout: 5 * time.Second, Dialer: markDialer(mark)},
	}
}
