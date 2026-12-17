package api

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/dns"
)

type fakeUpstream struct {
	name string
	ip   net.IP
	err  error
}

func (f *fakeUpstream) Name() string { return f.name }
func (f *fakeUpstream) Close() error { return nil }
func (f *fakeUpstream) Exchange(_ context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	if f.err != nil {
		return nil, f.err
	}
	resp := new(mdns.Msg)
	resp.SetReply(req)
	if len(req.Question) > 0 {
		resp.Answer = []mdns.RR{&mdns.A{
			Hdr: mdns.RR_Header{Name: req.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
			A:   f.ip,
		}}
	}
	return resp, nil
}

func dnsEnv(t *testing.T) (*testEnv, *dns.Handler) {
	t.Helper()
	cfg := &config.Config{DNS: config.DNS{
		Upstreams:       map[string]string{"up": "udp://127.0.0.1:1"},
		RequestFallback: "up",
	}}
	rt, err := dns.BuildRouting(cfg, map[string]bool{"up": true})
	if err != nil {
		t.Fatal(err)
	}
	up := &fakeUpstream{name: "up", ip: net.ParseIP("9.9.9.9").To4()}
	h := &dns.Handler{Routing: rt, Cache: dns.NewCache(16), Upstreams: map[string]dns.Upstream{"up": up}}
	e := newEnv(t, func(o *Options) {
		o.DNS = h
		o.DNSUpstreams = func() map[string]string {
			return map[string]string{"up": "udp://127.0.0.1:1"}
		}
	})
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")
	return e, h
}

func TestDNSAPIs(t *testing.T) {
	e, h := dnsEnv(t)

	resp, body := e.authed(http.MethodGet, "/api/v1/dns/upstreams", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("upstreams = %d %v", resp.StatusCode, body)
	}
	items := body["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "up" {
		t.Fatalf("items = %v", items)
	}

	resp, body = e.authed(http.MethodPost, "/api/v1/dns/query", map[string]string{"name": "example.com"})
	if resp.StatusCode != 200 {
		t.Fatalf("query = %d %v", resp.StatusCode, body)
	}
	ips := body["ips"].([]any)
	if len(ips) != 1 || ips[0] != "9.9.9.9" || body["upstream"] != "up" {
		t.Fatalf("query body = %v", body)
	}
	resp, body = e.authed(http.MethodPost, "/api/v1/dns/query", map[string]string{"name": "example.com", "upstream": "up"})
	if resp.StatusCode != 200 {
		t.Fatalf("forced query = %d %v", resp.StatusCode, body)
	}
	if resp, body := e.authed(http.MethodPost, "/api/v1/dns/query", map[string]string{"name": "example.com", "upstream": "nope"}); resp.StatusCode != 400 {
		t.Fatalf("unknown upstream = %d %v", resp.StatusCode, body)
	}
	if resp, body := e.authed(http.MethodPost, "/api/v1/dns/query", map[string]string{"name": "bad..name"}); resp.StatusCode != 400 {
		t.Fatalf("bad name = %d %v", resp.StatusCode, body)
	}

	msgs := new(mdns.Msg)
	msgs.SetQuestion("cached.example.", mdns.TypeA)
	msgs.Answer = []mdns.RR{&mdns.A{
		Hdr: mdns.RR_Header{Name: "cached.example.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
		A:   net.ParseIP("1.2.3.4").To4(),
	}}
	h.Cache.Put("cached.example", mdns.TypeA, msgs, []uint32{1, 0}, nil, time.Minute, time.Now())
	resp, body = e.authed(http.MethodGet, "/api/v1/dns/cache", nil)
	if resp.StatusCode != 200 || body["count"].(float64) < 1 {
		t.Fatalf("cache = %d %v", resp.StatusCode, body)
	}
	resp, body = e.authed(http.MethodDelete, "/api/v1/dns/cache", nil)
	if resp.StatusCode != 200 || body["flushed"].(float64) < 1 {
		t.Fatalf("flush = %d %v", resp.StatusCode, body)
	}

	resp, body = e.authed(http.MethodGet, "/api/v1/dns/log?limit=20", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("dns log = %d %v", resp.StatusCode, body)
	}
	logItems := body["items"].([]any)
	if len(logItems) == 0 || logItems[0].(map[string]any)["name"] != "example.com" {
		t.Fatalf("dns log = %v", logItems)
	}
}

func TestDNSAPIsUnavailable(t *testing.T) {
	e := newEnv(t, nil)
	e.seedUser("admin", "password123", "")
	e.login("admin", "password123")
	for _, path := range []string{"/api/v1/dns/cache", "/api/v1/dns/upstreams", "/api/v1/dns/log"} {
		if resp, body := e.authed(http.MethodGet, path, nil); resp.StatusCode != http.StatusNotImplemented ||
			errCode(body) != "capability_not_supported" {
			t.Fatalf("%s = %d %v", path, resp.StatusCode, body)
		}
	}
}

func readSSEUntil(t *testing.T, r io.Reader, want string) string {
	t.Helper()
	type result struct{ s string }
	ch := make(chan result, 1)
	go func() {
		br := bufio.NewReader(r)
		var b strings.Builder
		for {
			line, err := br.ReadString('\n')
			b.WriteString(line)
			if strings.Contains(b.String(), want) || err != nil {
				ch <- result{b.String()}
				return
			}
		}
	}()
	select {
	case got := <-ch:
		if !strings.Contains(got.s, want) {
			t.Fatalf("SSE stream did not contain %q:\n%s", want, got.s)
		}
		return got.s
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %q", want)
		return ""
	}
}

func TestEventsSSE(t *testing.T) {
	e, _ := dnsEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.srv.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+e.token)
	client := &http.Client{Timeout: 0}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream; charset=utf-8" {
		t.Fatalf("content type = %q", resp.Header.Get("Content-Type"))
	}
	readSSEUntil(t, resp.Body, "event: hello")
	e.api.Events().Publish("test.ping", map[string]any{"x": 1})
	got := readSSEUntil(t, resp.Body, `"x":1`)
	if !strings.Contains(got, "event: test.ping") {
		t.Fatalf("payload = %s", got)
	}
}

func TestLogsSSE(t *testing.T) {
	e, _ := dnsEnv(t)
	e.api.Logf("warn", "hello from the log hub")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.srv.URL+"/api/v1/logs", nil)
	req.Header.Set("Authorization", "Bearer "+e.token)
	client := &http.Client{Timeout: 0}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got := readSSEUntil(t, resp.Body, "hello from the log hub")
	if !strings.Contains(got, `"level":"warn"`) {
		t.Fatalf("logs = %s", got)
	}
}

// TestHubUnsubscribeDuringPublish exercises the race between a subscriber
// cancelling and a publisher fanning out. It used to panic with "send on
// closed channel"; it must now complete without panicking.
func TestHubUnsubscribeDuringPublish(t *testing.T) {
	t.Run("bus", func(t *testing.T) {
		for i := 0; i < 200; i++ {
			b := NewBus()
			ch, cancel := b.Subscribe()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				for j := 0; j < 50; j++ {
					b.Publish("x", nil)
				}
			}()
			go func() { defer wg.Done(); cancel() }()
			wg.Wait()
			_ = ch
		}
	})
	t.Run("logs", func(t *testing.T) {
		for i := 0; i < 200; i++ {
			l := NewLogHub(8)
			_, ch, cancel := l.Subscribe()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				for j := 0; j < 50; j++ {
					l.Add("info", "line")
				}
			}()
			go func() { defer wg.Done(); cancel() }()
			wg.Wait()
			_ = ch
		}
	})
	t.Run("dns", func(t *testing.T) {
		for i := 0; i < 200; i++ {
			l := NewDNSLog(8)
			ch, cancel := l.Subscribe()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				for j := 0; j < 50; j++ {
					l.Add(dns.QueryEvent{Name: "example.com"})
				}
			}()
			go func() { defer wg.Done(); cancel() }()
			wg.Wait()
			_ = ch
		}
	})
}
