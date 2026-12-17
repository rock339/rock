package dns

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/outbound"
)

// fakeSOCKS5 is a minimal CONNECT-only SOCKS5 server. It records the target of
// every request so a test can prove the dial went through the proxy.
type fakeSOCKS5 struct {
	ln      net.Listener
	mu      sync.Mutex
	targets []string
}

func startFakeSOCKS5(t *testing.T) *fakeSOCKS5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSOCKS5{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *fakeSOCKS5) Addr() string { return s.ln.Addr().String() }

// socks5Dialer returns the production SOCKS5 outbound pointed at the fake
// server, so the test exercises the same handshake code as the datapath.
func socks5Dialer(t *testing.T, s *fakeSOCKS5) Dialer {
	t.Helper()
	d, err := outbound.FromURL("socks5://"+s.Addr(), outbound.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func (s *fakeSOCKS5) Targets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.targets...)
}

func (s *fakeSOCKS5) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 5 {
		return
	}
	methods := make([]byte, int(greet[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil || head[0] != 5 || head[1] != 1 {
		return
	}
	var host string
	switch head[3] {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		name := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, name); err != nil {
			return
		}
		host = string(name)
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return
		}
		host = net.IP(b[:]).String()
	default:
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:]))))
	s.mu.Lock()
	s.targets = append(s.targets, target)
	s.mu.Unlock()

	up, err := net.Dial("tcp", target)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = up.Close() }()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, c)
		close(done)
	}()
	_, _ = io.Copy(c, up)
	<-done
}

// startBootstrapDNS serves A records for the given names over UDP.
func startBootstrapDNS(t *testing.T, records map[string]string) *Bootstrap {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(req)
		q := req.Question[0]
		if q.Qtype == mdns.TypeA {
			if ip, ok := records[normalizeName(q.Name)]; ok {
				rr, _ := mdns.NewRR(q.Name + " 60 IN A " + ip)
				m.Answer = append(m.Answer, rr)
			}
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	b, err := NewBootstrap("udp://"+pc.LocalAddr().String(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// startDoTUpstream serves DNS over TLS on 127.0.0.1 with a self-signed cert.
func startDoTUpstream(t *testing.T) string {
	t.Helper()
	cert := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{Listener: ln, Handler: mdns.HandlerFunc(answerA)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

// startTCPUpstream serves plain DNS over TCP on 127.0.0.1.
func startTCPUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{Listener: ln, Handler: mdns.HandlerFunc(answerA)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

// TestUpstreamViaSOCKS5 proves the whole path: the upstream host name is
// resolved by the direct bootstrap server, the connection is made through the
// SOCKS5 outbound to the resolved IP, and the TLS answer comes back.
func TestUpstreamViaSOCKS5(t *testing.T) {
	socks := startFakeSOCKS5(t)
	boot := startBootstrapDNS(t, map[string]string{"dot.rock.test": "127.0.0.1"})
	dotAddr := startDoTUpstream(t)
	_, port, err := net.SplitHostPort(dotAddr)
	if err != nil {
		t.Fatal(err)
	}
	up, err := NewUpstream("secure", "tls://dot.rock.test:"+port,
		WithInsecureTLS(),
		WithBootstrap(boot),
		WithVia(socks5Dialer(t, socks)),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = up.Close() }()

	req := new(mdns.Msg)
	req.SetQuestion("via.test.", mdns.TypeA)
	resp, err := up.Exchange(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "9.9.9.9" {
		t.Fatalf("answers = %+v", resp.Answer)
	}
	targets := socks.Targets()
	if len(targets) != 1 || targets[0] != net.JoinHostPort("127.0.0.1", port) {
		t.Fatalf("socks targets = %v, want the bootstrap-resolved IP", targets)
	}
}

// TestUpstreamViaDoH covers the DoH dial path through an outbound.
func TestUpstreamViaDoH(t *testing.T) {
	socks := startFakeSOCKS5(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := new(mdns.Msg)
		if err := req.Unpack(body); err != nil {
			http.Error(w, "bad dns", http.StatusBadRequest)
			return
		}
		m := new(mdns.Msg)
		m.SetReply(req)
		rr, _ := mdns.NewRR(req.Question[0].Name + " 60 IN A 8.8.4.4")
		m.Answer = append(m.Answer, rr)
		wire, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer srv.Close()
	up, err := NewUpstream("doh-via", srv.URL+"/dns-query",
		WithInsecureTLS(),
		WithVia(socks5Dialer(t, socks)),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = up.Close() }()
	req := new(mdns.Msg)
	req.SetQuestion("doh-via.test.", mdns.TypeA)
	resp, err := up.Exchange(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "8.8.4.4" {
		t.Fatalf("answers = %+v", resp.Answer)
	}
	if len(socks.Targets()) != 1 {
		t.Fatalf("doh did not go through the proxy: %v", socks.Targets())
	}
}

// TestHandlerViaEndToEnd runs the full DNS pipeline over dns.listen: client ->
// UDP listener -> handler -> SOCKS5 outbound -> bootstrap-resolved upstream.
func TestHandlerViaEndToEnd(t *testing.T) {
	socks := startFakeSOCKS5(t)
	boot := startBootstrapDNS(t, map[string]string{"dns.rock.test": "127.0.0.1"})
	upstreamAddr := startTCPUpstream(t)
	_, port, err := net.SplitHostPort(upstreamAddr)
	if err != nil {
		t.Fatal(err)
	}
	dialer := socks5Dialer(t, socks)
	h := &Handler{
		Cache:     NewCache(8),
		Bootstrap: boot,
		DialerFor: func(name string) (Dialer, bool) {
			if name == "proxy" {
				return dialer, true
			}
			return nil, false
		},
	}
	rt, err := BuildRouting(&config.Config{DNS: config.DNS{RequestFallback: "secure"}}, map[string]bool{"secure": true})
	if err != nil {
		t.Fatal(err)
	}
	h.SetRouting(rt)
	if err := h.SetUpstreamSpecs([]UpstreamSpec{{
		Name: "secure",
		URL:  "tcp://dns.rock.test:" + port,
		Via:  "proxy",
	}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := StartServer(ctx, h, "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	req := new(mdns.Msg)
	req.SetQuestion("through.proxy.test.", mdns.TypeA)
	c := &mdns.Client{Net: "udp", Timeout: 5 * time.Second}
	resp, _, err := c.Exchange(req, srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "9.9.9.9" {
		t.Fatalf("answers = %+v", resp.Answer)
	}
	targets := socks.Targets()
	if len(targets) != 1 || targets[0] != net.JoinHostPort("127.0.0.1", port) {
		t.Fatalf("socks targets = %v", targets)
	}
}

func TestUpstreamViaRejectsUDP(t *testing.T) {
	via := DialerFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, io.ErrClosedPipe
	})
	if _, err := NewUpstream("plain", "udp://1.1.1.1:53", WithVia(via)); err == nil {
		t.Fatal("expected an error for udp with via")
	}
}

func TestUpstreamViaNeedsBootstrapForNames(t *testing.T) {
	via := DialerFunc(func(context.Context, string, string) (net.Conn, error) {
		return nil, io.ErrClosedPipe
	})
	up, err := NewUpstream("secure", "tls://dns.google:853", WithInsecureTLS(), WithVia(via))
	if err != nil {
		t.Fatalf("construction must not need the bootstrap: %v", err)
	}
	defer func() { _ = up.Close() }()
	req := new(mdns.Msg)
	req.SetQuestion("x.test.", mdns.TypeA)
	if _, err := up.Exchange(context.Background(), req); err == nil {
		t.Fatal("expected a bootstrap error")
	}
}
