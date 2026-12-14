package proxy

import (
	"context"
	"io"
	"net"
	"net/netip"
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
