package outbound

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	mdns "github.com/miekg/dns"
)

// Checker probes dialers and reports latency/health. The group policies use
// the reported TCP latency; the UDP probe validates proxy datagram paths.
type Checker struct {
	Interval time.Duration
	Timeout  time.Duration
	TCPURLs  []string
	UDPDNS   []string
	Method   string
	Log      func(format string, args ...any)
}

func (c *Checker) interval() time.Duration {
	if c.Interval <= 0 {
		return 30 * time.Second
	}
	return c.Interval
}

func (c *Checker) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 5 * time.Second
	}
	return c.Timeout
}

func (c *Checker) logf(format string, args ...any) {
	if c.Log != nil {
		c.Log(format, args...)
	}
}

// Run probes each dialer until ctx is cancelled.
func (c *Checker) Run(ctx context.Context, dialers []Dialer, report func(Dialer, bool, time.Duration)) {
	for _, d := range dialers {
		d := d
		go func() {
			tick := time.NewTicker(c.interval())
			defer tick.Stop()
			c.probeAndReport(ctx, d, report)
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					c.probeAndReport(ctx, d, report)
				}
			}
		}()
	}
}

func (c *Checker) probeAndReport(ctx context.Context, d Dialer, report func(Dialer, bool, time.Duration)) {
	lat, err := c.ProbeOnce(ctx, d)
	if err != nil {
		c.logf("health %s: %v", d.Name(), err)
		report(d, false, 0)
		return
	}
	report(d, true, lat)
}

// ProbeOnce runs one probe: TCP/HTTP if configured, otherwise UDP DNS.
func (c *Checker) ProbeOnce(ctx context.Context, d Dialer) (time.Duration, error) {
	if len(c.TCPURLs) > 0 {
		var lastErr error
		for _, raw := range c.TCPURLs {
			lat, err := c.probeTCP(ctx, d, raw)
			if err == nil {
				return lat, nil
			}
			lastErr = err
		}
		return 0, lastErr
	}
	if len(c.UDPDNS) > 0 {
		return c.probeUDP(ctx, d, c.UDPDNS[0])
	}
	return 0, fmt.Errorf("no check target configured")
}

func (c *Checker) probeTCP(ctx context.Context, d Dialer, raw string) (time.Duration, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, fmt.Errorf("check url %q: %w", raw, err)
	}
	if u.Hostname() == "" {
		return 0, fmt.Errorf("check url %q has no host", raw)
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: c.timeout()}
	method := c.Method
	if method == "" {
		method = http.MethodHead
	}
	req, err := http.NewRequestWithContext(ctx, method, raw, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	lat := time.Since(start)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return 0, fmt.Errorf("check %s: status %d", raw, resp.StatusCode)
	}
	return lat, nil
}

func (c *Checker) probeUDP(ctx context.Context, d Dialer, target string) (time.Duration, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, "53"
	}
	q := new(mdns.Msg)
	q.SetQuestion(mdns.Fqdn(host), mdns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		return 0, err
	}
	pc, err := d.NewPacketConn(ctx)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	if err := pc.WriteTo(wire, net.JoinHostPort(host, port)); err != nil {
		_ = pc.Close()
		return 0, err
	}
	type result struct {
		payload []byte
		err     error
	}
	ch := make(chan result, 1)
	go func() {
		b, _, err := pc.ReadFrom()
		ch <- result{b, err}
	}()
	select {
	case <-ctx.Done():
		_ = pc.Close()
		return 0, ctx.Err()
	case <-time.After(c.timeout()):
		_ = pc.Close()
		return 0, fmt.Errorf("udp check %s: timeout", target)
	case r := <-ch:
		_ = pc.Close()
		if r.err != nil {
			return 0, r.err
		}
		resp := new(mdns.Msg)
		if err := resp.Unpack(r.payload); err != nil {
			return 0, err
		}
		if resp.Rcode != mdns.RcodeSuccess {
			return 0, fmt.Errorf("udp check %s: rcode %d", target, resp.Rcode)
		}
		return time.Since(start), nil
	}
}

// UniqueDialers deduplicates dialers so each is probed once.
func UniqueDialers(ds []Dialer) []Dialer {
	seen := map[Dialer]bool{}
	var out []Dialer
	for _, d := range ds {
		if d == nil || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}
