package dns

import (
	"context"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/config"
)

func TestListenServesUDPAndTCP(t *testing.T) {
	addr, _, closeUp := startUpstream(t, "5.6.7.8")
	defer closeUp()
	cfg := cfgFor(addr, "")
	up, err := NewUpstream("up", cfg.DNS.Upstreams["up"])
	if err != nil {
		t.Fatal(err)
	}
	rt, err := BuildRouting(cfg, map[string]bool{"up": true})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{Routing: rt, Cache: NewCache(8), Upstreams: map[string]Upstream{"up": up}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := StartServer(ctx, h, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	if srv.Addr() == "" || srv.Addr() == "127.0.0.1:0" {
		t.Fatalf("addr = %q", srv.Addr())
	}

	req := new(mdns.Msg)
	req.SetQuestion("example.com.", mdns.TypeA)
	for _, network := range []string{"udp", "tcp"} {
		c := &mdns.Client{Net: network, Timeout: 3 * time.Second}
		resp, _, err := c.Exchange(req, srv.Addr())
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		if len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "5.6.7.8" {
			t.Fatalf("%s answer = %+v", network, resp.Answer)
		}
	}
}

func TestListenAsisFailsInsteadOfLooping(t *testing.T) {
	rt, err := BuildRouting(&config.Config{}, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{Routing: rt, Cache: NewCache(8), Upstreams: map[string]Upstream{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := StartServer(ctx, h, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	req := new(mdns.Msg)
	req.SetQuestion("loop.example.", mdns.TypeA)
	c := &mdns.Client{Net: "udp", Timeout: 2 * time.Second}
	resp, _, err := c.Exchange(req, srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if resp.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL", resp.Rcode)
	}
}

func TestListenRejectsEmptyAddress(t *testing.T) {
	if _, err := StartServer(context.Background(), &Handler{}, "", nil); err == nil {
		t.Fatal("empty address accepted")
	}
	if _, err := StartServer(context.Background(), nil, "127.0.0.1:0", nil); err == nil {
		t.Fatal("nil handler accepted")
	}
}

func TestListenQueryEvent(t *testing.T) {
	addr, _, closeUp := startUpstream(t, "9.9.9.9")
	defer closeUp()
	cfg := cfgFor(addr, "")
	up, _ := NewUpstream("up", cfg.DNS.Upstreams["up"])
	rt, _ := BuildRouting(cfg, map[string]bool{"up": true})
	events := make(chan QueryEvent, 4)
	h := &Handler{
		Routing: rt, Cache: NewCache(8), Upstreams: map[string]Upstream{"up": up},
		OnQuery: func(ev QueryEvent) { events <- ev },
	}
	srv, err := StartServer(context.Background(), h, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	req := new(mdns.Msg)
	req.SetQuestion("event.example.", mdns.TypeA)
	if _, _, err := (&mdns.Client{Net: "udp", Timeout: time.Second}).Exchange(req, srv.Addr()); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-events:
		if ev.Name != "event.example" || ev.Upstream != "up" || ev.Cached || ev.Err != "" {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no query event")
	}
}
