package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/rockproxy/rock/internal/outbound"
	"github.com/rockproxy/rock/pkg/ebpfabi"
)

type fixedResolver struct {
	d      outbound.Dialer
	target string
}

func (f fixedResolver) Resolve(client, dst netip.AddrPort, proto uint8) (outbound.Dialer, string, error) {
	return f.d, f.target, nil
}

func echoServer(t *testing.T) (string, func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestRelayTCP(t *testing.T) {
	echo, closeEcho := echoServer(t)
	defer closeEcho()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{TCP: ln, Resolver: fixedResolver{d: outbound.NewDirect(0), target: echo}}
	go func() { _ = r.Serve(ctx) }()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("relay")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "relay" {
		t.Fatalf("echo = %q", buf)
	}
}

func TestRelayTCPHalfClose(t *testing.T) {
	// The upstream waits for EOF (client FIN) before writing its answer.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		data, _ := io.ReadAll(c)
		_, _ = c.Write(append([]byte("reply:"), data...))
	}()
	target := ln.Addr().String()

	rl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{TCP: rl, Resolver: fixedResolver{d: outbound.NewDirect(0), target: target}}
	go func() { _ = r.Serve(ctx) }()

	c, err := net.Dial("tcp", rl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "reply:request" {
		t.Fatalf("half-close response = %q, want %q", got, "reply:request")
	}
}

type recordingResolver struct {
	protos chan uint8
}

func (r *recordingResolver) Resolve(_, _ netip.AddrPort, proto uint8) (outbound.Dialer, string, error) {
	r.protos <- proto
	return nil, "", errors.New("stop after recording the protocol")
}

func TestRelayPassesABIL4Protocol(t *testing.T) {
	protos := make(chan uint8, 2)
	resolver := &recordingResolver{protos: protos}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpRelay := &Relay{TCP: ln, Resolver: resolver}
	go func() { _ = tcpRelay.Serve(ctx) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	src := netip.MustParseAddrPort("127.0.0.1:40000")
	dst := netip.MustParseAddrPort("127.0.0.1:40001")
	fake := newFakeUDP(src, dst)
	udpRelay := &Relay{UDP: fake, Resolver: resolver}
	go func() { _ = udpRelay.Serve(ctx) }()
	fake.in <- []byte("x")

	seen := map[uint8]int{}
	for i := 0; i < 2; i++ {
		select {
		case got := <-protos:
			seen[got]++
		case <-time.After(3 * time.Second):
			t.Fatal("timeout waiting for relay protocol calls")
		}
	}
	if seen[ebpfabi.L4ProtoTCP] != 1 || seen[ebpfabi.L4ProtoUDP] != 1 || len(seen) != 2 {
		t.Fatalf("protocol calls = %v, want one TCP and one UDP", seen)
	}
}

type fakeUDPSource struct {
	in   chan []byte
	out  chan []byte
	src  netip.AddrPort
	dst  netip.AddrPort
	done chan struct{}
}

func newFakeUDP(src, dst netip.AddrPort) *fakeUDPSource {
	return &fakeUDPSource{in: make(chan []byte, 4), out: make(chan []byte, 4), src: src, dst: dst, done: make(chan struct{})}
}
func (f *fakeUDPSource) ReadPacket() ([]byte, netip.AddrPort, netip.AddrPort, error) {
	select {
	case p := <-f.in:
		return p, f.src, f.dst, nil
	case <-f.done:
		return nil, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
	}
}
func (f *fakeUDPSource) WriteBack(p []byte, src, dst netip.AddrPort) error {
	select {
	case f.out <- append([]byte(nil), p...):
	case <-f.done:
	}
	return nil
}
func (f *fakeUDPSource) Close() error { close(f.done); return nil }

func TestRelayUDP(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], from)
		}
	}()
	src := netip.MustParseAddrPort("127.0.0.1:40000")
	dst := netip.MustParseAddrPort("127.0.0.1:40001")
	fake := newFakeUDP(src, dst)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{UDP: fake, Resolver: fixedResolver{d: outbound.NewDirect(0), target: echo.LocalAddr().String()}, IdleUDP: time.Second}
	go func() { _ = r.Serve(ctx) }()

	fake.in <- []byte("udp-relay")
	select {
	case got := <-fake.out:
		if string(got) != "udp-relay" {
			t.Fatalf("reply = %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}

type fakeDNS struct {
	udpCalls int
	tcpCalls int
}

func (f *fakeDNS) HandleUDP(payload []byte, client, dst netip.AddrPort) []byte {
	f.udpCalls++
	return append([]byte("dns:"), payload...)
}
func (f *fakeDNS) HandleTCP(ctx context.Context, conn net.Conn, client, dst netip.AddrPort) {
	f.tcpCalls++
	defer func() { _ = conn.Close() }()
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return
	}
	n := int(l[0])<<8 | int(l[1])
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return
	}
	resp := append([]byte("tcp:"), buf...)
	out := append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...)
	_, _ = conn.Write(out)
}

func TestRelayDNSIntercept(t *testing.T) {
	src := netip.MustParseAddrPort("127.0.0.1:40000")
	dst := netip.MustParseAddrPort("127.0.0.1:53")
	fake := newFakeUDP(src, dst)
	fd := &fakeDNS{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{UDP: fake, DNS: fd, Resolver: fixedResolver{d: outbound.NewDirect(0), target: "127.0.0.1:9"}}
	go func() { _ = r.Serve(ctx) }()
	fake.in <- []byte("query")
	select {
	case got := <-fake.out:
		if string(got) != "dns:query" || fd.udpCalls != 1 {
			t.Fatalf("got %q calls=%d", got, fd.udpCalls)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r2 := &Relay{TCP: ln, DNS: fd, Dst: func(net.Conn) netip.AddrPort {
		return netip.MustParseAddrPort("192.0.2.1:53")
	}, Resolver: fixedResolver{d: outbound.NewDirect(0), target: "127.0.0.1:9"}}
	go func() { _ = r2.Serve(ctx) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte{0, 3, 'a', 'b', 'c'})
	var l [2]byte
	_, _ = io.ReadFull(c, l[:])
	n := int(l[0])<<8 | int(l[1])
	buf := make([]byte, n)
	_, _ = io.ReadFull(c, buf)
	if string(buf) != "tcp:abc" || fd.tcpCalls != 1 {
		t.Fatalf("tcp got %q calls=%d", buf, fd.tcpCalls)
	}
}

func TestRelayTCP6(t *testing.T) {
	echo, closeEcho := echoServer(t)
	defer closeEcho()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{TCP6: ln, Resolver: fixedResolver{d: outbound.NewDirect(0), target: echo}}
	go func() { _ = r.Serve(ctx) }()
	c, err := net.Dial("tcp6", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte("v6"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "v6" {
		t.Fatalf("echo = %q", buf)
	}
}
