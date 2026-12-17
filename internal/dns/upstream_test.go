package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

func answerA(w mdns.ResponseWriter, req *mdns.Msg) {
	m := new(mdns.Msg)
	m.SetReply(req)
	rr, _ := mdns.NewRR(req.Question[0].Name + " 60 IN A 9.9.9.9")
	m.Answer = append(m.Answer, rr)
	_ = w.WriteMsg(m)
}

func TestUDPTruncatedRetriesTCP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	udpSrv := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, req *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(req)
		m.Truncated = true
		_ = w.WriteMsg(m)
	})}
	tcpSrv := &mdns.Server{Listener: ln, Handler: mdns.HandlerFunc(answerA)}
	go udpSrv.ActivateAndServe()
	go tcpSrv.ActivateAndServe()
	defer udpSrv.Shutdown()
	defer tcpSrv.Shutdown()

	up, err := NewUpstream("u", "udp://"+addr)
	if err != nil {
		t.Fatal(err)
	}
	q := new(mdns.Msg)
	q.SetQuestion("example.com.", mdns.TypeA)
	resp, err := up.Exchange(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Truncated || len(resp.Answer) != 1 {
		t.Fatalf("truncated=%v answers=%d", resp.Truncated, len(resp.Answer))
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "rock-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestDoT(t *testing.T) {
	cert := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{Listener: ln, Handler: mdns.HandlerFunc(answerA)}
	go srv.ActivateAndServe()
	defer srv.Shutdown()

	up, err := NewUpstream("dot", "tls://"+ln.Addr().String(), WithInsecureTLS())
	if err != nil {
		t.Fatal(err)
	}
	q := new(mdns.Msg)
	q.SetQuestion("dot.test.", mdns.TypeA)
	resp, err := up.Exchange(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answers = %d", len(resp.Answer))
	}
}

func TestDoH(t *testing.T) {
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
	up, err := NewUpstream("doh", srv.URL+"/dns-query", WithInsecureTLS())
	if err != nil {
		t.Fatal(err)
	}
	q := new(mdns.Msg)
	q.SetQuestion("doh.test.", mdns.TypeA)
	resp, err := up.Exchange(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*mdns.A).A.String() != "8.8.4.4" {
		t.Fatalf("answers = %+v", resp.Answer)
	}
}

func TestUpstreamMarkWiring(t *testing.T) {
	for _, raw := range []string{
		"udp://127.0.0.1:53",
		"tcp://127.0.0.1:53",
		"tls://127.0.0.1:853",
		"https://dns.example/dns-query",
	} {
		up, err := NewUpstream("marked", raw, WithMark(0x12345))
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		cu, ok := up.(*clientUpstream)
		if !ok {
			t.Fatalf("%s: type %T", raw, up)
		}
		if cu.dohURL != "" {
			tr, ok := cu.http.Transport.(*http.Transport)
			if !ok || tr.DialContext == nil {
				t.Fatalf("%s: DoH transport has no marked DialContext", raw)
			}
		} else if cu.client.Dialer == nil || cu.client.Dialer.Control == nil {
			t.Fatalf("%s: DNS client dialer has no SO_MARK control", raw)
		}
		_ = up.Close()
	}
	plain, err := NewUpstream("plain", "udp://127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	if cu := plain.(*clientUpstream); cu.client.Dialer != nil {
		t.Fatal("unmarked upstream should not install a custom dialer")
	}
	_ = plain.Close()
	asis := asisUpstream("127.0.0.1:53", 0x12345)
	if cu := asis.(*clientUpstream); cu.client.Dialer == nil || cu.client.Dialer.Control == nil {
		t.Fatal("asis upstream has no SO_MARK control")
	}
}

func TestMarkControlSetsSOMARK(t *testing.T) {
	lc := net.ListenConfig{Control: markControl(0x23456)}
	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("SO_MARK requires CAP_NET_ADMIN: %v", err)
		}
		t.Fatal(err)
	}
	defer pc.Close()
	rc, err := pc.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var getErr error
	if err := rc.Control(func(fd uintptr) {
		got, getErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}); err != nil {
		t.Fatal(err)
	}
	if getErr != nil {
		t.Fatal(getErr)
	}
	if uint32(got) != 0x23456 {
		t.Fatalf("SO_MARK = %#x, want 0x23456", got)
	}
}
