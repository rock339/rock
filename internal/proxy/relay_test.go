package proxy

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/rockproxy/rock/internal/outbound"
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
			go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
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
	go r.Serve(ctx)

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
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
	defer echo.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			echo.WriteToUDP(b[:n], from)
		}
	}()
	src := netip.MustParseAddrPort("127.0.0.1:40000")
	dst := netip.MustParseAddrPort("127.0.0.1:40001")
	fake := newFakeUDP(src, dst)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{UDP: fake, Resolver: fixedResolver{d: outbound.NewDirect(0), target: echo.LocalAddr().String()}, IdleUDP: time.Second}
	go r.Serve(ctx)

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
	defer conn.Close()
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
	conn.Write(out)
}

func TestRelayDNSIntercept(t *testing.T) {
	src := netip.MustParseAddrPort("127.0.0.1:40000")
	dst := netip.MustParseAddrPort("127.0.0.1:53")
	fake := newFakeUDP(src, dst)
	fd := &fakeDNS{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{UDP: fake, DNS: fd, Resolver: fixedResolver{d: outbound.NewDirect(0), target: "127.0.0.1:9"}}
	go r.Serve(ctx)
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
	go r2.Serve(ctx)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{0, 3, 'a', 'b', 'c'})
	var l [2]byte
	io.ReadFull(c, l[:])
	n := int(l[0])<<8 | int(l[1])
	buf := make([]byte, n)
	io.ReadFull(c, buf)
	if string(buf) != "tcp:abc" || fd.tcpCalls != 1 {
		t.Fatalf("tcp got %q calls=%d", buf, fd.tcpCalls)
	}
}

// scriptedUDP is a UDPSource driven by explicit datagrams. It also implements
// replyAcquirer so tests can observe reply-socket lifetimes.
type scriptedUDP struct {
	in       chan scriptedPacket
	out      chan []byte
	done     chan struct{}
	closeOne sync.Once

	mu       sync.Mutex
	acquired int
	released int
}

type scriptedPacket struct {
	payload []byte
	src     netip.AddrPort
	dst     netip.AddrPort
}

func newScriptedUDP() *scriptedUDP {
	return &scriptedUDP{
		in:   make(chan scriptedPacket, 8),
		out:  make(chan []byte, 8),
		done: make(chan struct{}),
	}
}

func (s *scriptedUDP) ReadPacket() ([]byte, netip.AddrPort, netip.AddrPort, error) {
	select {
	case p := <-s.in:
		return p.payload, p.src, p.dst, nil
	case <-s.done:
		return nil, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
	}
}

func (s *scriptedUDP) WriteBack(p []byte, src, dst netip.AddrPort) error {
	select {
	case s.out <- append([]byte(nil), p...):
	case <-s.done:
	}
	return nil
}

func (s *scriptedUDP) Close() error {
	s.closeOne.Do(func() { close(s.done) })
	return nil
}

func (s *scriptedUDP) AcquireReply(netip.AddrPort) (*net.UDPConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acquired++
	return nil, nil
}

func (s *scriptedUDP) ReleaseReply(netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released++
}

func (s *scriptedUDP) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acquired, s.released
}

// TestRelayUDPReleasesReplySocket checks that reclaiming a UDP flow hands its
// reply-socket reference back, which is what keeps the fd count bounded.
func TestRelayUDPReleasesReplySocket(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	src := netip.MustParseAddrPort("127.0.0.1:40000")
	dst := netip.MustParseAddrPort("127.0.0.1:40001")
	fake := newScriptedUDP()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{UDP: fake, Resolver: fixedResolver{d: outbound.NewDirect(0), target: echo.LocalAddr().String()}, IdleUDP: time.Second}
	serveDone := make(chan struct{})
	go func() { defer close(serveDone); _ = r.Serve(ctx) }()

	fake.in <- scriptedPacket{payload: []byte("x"), src: src, dst: dst}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if a, _ := fake.counts(); a == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("flow never acquired a reply socket")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The janitor must reclaim the idle flow and release the reference.
	for {
		if _, rel := fake.counts(); rel == 1 {
			break
		}
		if time.Now().After(deadline.Add(4 * time.Second)) {
			t.Fatal("janitor never released the reply socket")
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.Close()
	select {
	case <-serveDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
	if a, rel := fake.counts(); a != 1 || rel != 1 {
		t.Fatalf("acquire/release = %d/%d, want 1/1", a, rel)
	}
}

// blockingDNS blocks in HandleUDP. The relay must keep forwarding ordinary
// datagrams while a DNS lookup is stuck on a slow upstream.
type blockingDNS struct {
	release chan struct{}
	entered chan struct{}
	once    sync.Once
}

func (b *blockingDNS) HandleUDP(payload []byte, client, dst netip.AddrPort) []byte {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return append([]byte("dns:"), payload...)
}

func (b *blockingDNS) HandleTCP(ctx context.Context, conn net.Conn, client, dst netip.AddrPort) {
	conn.Close()
}

func TestRelayDNSDoesNotBlockUDP(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			echo.WriteToUDP(b[:n], from)
		}
	}()
	fake := newScriptedUDP()
	dnsHandler := &blockingDNS{release: make(chan struct{}), entered: make(chan struct{})}
	defer close(dnsHandler.release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{UDP: fake, DNS: dnsHandler, Resolver: fixedResolver{d: outbound.NewDirect(0), target: echo.LocalAddr().String()}}
	go r.Serve(ctx)

	client := netip.MustParseAddrPort("127.0.0.1:40000")
	fake.in <- scriptedPacket{payload: []byte("query"), src: client, dst: netip.MustParseAddrPort("127.0.0.1:53")}
	select {
	case <-dnsHandler.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("DNS handler never ran")
	}

	// DNS is still blocked; a normal datagram must be relayed regardless.
	fake.in <- scriptedPacket{payload: []byte("payload"), src: client, dst: netip.MustParseAddrPort("127.0.0.1:40001")}
	select {
	case got := <-fake.out:
		if string(got) != "payload" {
			t.Fatalf("reply = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("UDP forwarding was blocked by the DNS lookup")
	}
}

// TestRelayCloseClosesAcceptedTCP makes sure Close tears down live sessions and
// that a closed relay refuses new work.
func TestRelayCloseClosesAcceptedTCP(t *testing.T) {
	echo, closeEcho := echoServer(t)
	defer closeEcho()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := &Relay{TCP: ln, Resolver: fixedResolver{d: outbound.NewDirect(0), target: echo}}
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Serve(ctx) }()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	r.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
	// Close must actively tear the session down, so the read fails immediately
	// instead of waiting for the test deadline.
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	if _, err := c.Read(buf); err == nil {
		t.Fatal("client connection was not closed by Relay.Close")
	}
	if waited := time.Since(start); waited > 500*time.Millisecond {
		t.Fatalf("Close did not close the accepted connection (read waited %s)", waited)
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
	go r.Serve(ctx)
	c, err := net.Dial("tcp6", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte("v6"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "v6" {
		t.Fatalf("echo = %q", buf)
	}
}
