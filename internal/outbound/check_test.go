package outbound

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

func TestProbeTCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c := &Checker{Timeout: 2 * time.Second, TCPURLs: []string{srv.URL}}
	lat, err := c.ProbeOnce(context.Background(), NewDirect(0))
	if err != nil {
		t.Fatal(err)
	}
	if lat <= 0 || lat > 2*time.Second {
		t.Fatalf("latency = %v", lat)
	}
}

func TestProbeTCPFailure(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	c := &Checker{Timeout: 500 * time.Millisecond, TCPURLs: []string{"http://" + addr}}
	if _, err := c.ProbeOnce(context.Background(), NewDirect(0)); err == nil {
		t.Fatal("expected failure")
	}
}

func startDNS(t *testing.T) (string, func()) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(req)
		rr, _ := mdns.NewRR(req.Question[0].Name + " 30 IN A 1.1.1.1")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
}

func TestProbeUDP(t *testing.T) {
	addr, closeFn := startDNS(t)
	defer closeFn()
	c := &Checker{Timeout: 2 * time.Second, UDPDNS: []string{addr}}
	lat, err := c.ProbeOnce(context.Background(), NewDirect(0))
	if err != nil {
		t.Fatal(err)
	}
	if lat <= 0 {
		t.Fatalf("latency = %v", lat)
	}
}

func TestCheckerRunReports(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var got atomic.Int32
	c := &Checker{Interval: 50 * time.Millisecond, Timeout: time.Second, TCPURLs: []string{srv.URL}}
	c.Run(ctx, []Dialer{NewDirect(0)}, func(d Dialer, ok bool, lat time.Duration) {
		if ok {
			got.Add(1)
		}
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && got.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if got.Load() == 0 {
		t.Fatal("no successful probe")
	}
}

func TestUniqueDialers(t *testing.T) {
	a := NewDirect(0)
	ds := UniqueDialers([]Dialer{a, a, nil})
	if len(ds) != 1 {
		t.Fatalf("unique = %d", len(ds))
	}
}
