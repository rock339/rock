package outbound

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

func echoTCP(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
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
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func echoUDP(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(buf[:n], from)
		}
	}()
	return c.LocalAddr().String(), func() { c.Close() }
}

func roundTripTCP(t *testing.T, d Dialer, target string, payload []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}
}

// startSocks5 runs a minimal RFC1928 server supporting CONNECT and UDP
// ASSOCIATE. auth may be empty.
func startSocks5(t *testing.T, user, pass string) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var closers []io.Closer
	closers = append(closers, ln)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSocks5(c, user, pass, &closers)
		}
	}()
	return ln.Addr().String(), func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}
}

func serveSocks5(c net.Conn, user, pass string, closers *[]io.Closer) {
	defer c.Close()
	var head [2]byte
	if _, err := io.ReadFull(c, head[:]); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	method := byte(0)
	if user != "" {
		method = 2
	}
	if _, err := c.Write([]byte{5, method}); err != nil {
		return
	}
	if method == 2 {
		var v [2]byte
		if _, err := io.ReadFull(c, v[:]); err != nil {
			return
		}
		u := make([]byte, int(v[1]))
		if _, err := io.ReadFull(c, u); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return
		}
		p := make([]byte, int(pl[0]))
		if _, err := io.ReadFull(c, p); err != nil {
			return
		}
		ok := string(u) == user && string(p) == pass
		status := byte(0)
		if !ok {
			status = 1
		}
		_, _ = c.Write([]byte{1, status})
		if !ok {
			return
		}
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 {
		return
	}
	host, err := decodeAddr(c, req[3])
	if err != nil {
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:]))))

	switch req[1] {
	case socks5Connect:
		up, err := net.Dial("tcp", target)
		if err != nil {
			_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		go io.Copy(up, c)
		_, _ = io.Copy(c, up)
	case socks5UDP:
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		*closers = append(*closers, udp)
		la := udp.LocalAddr().(*net.UDPAddr)
		reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(reply[8:], uint16(la.Port))
		if _, err := c.Write(reply); err != nil {
			return
		}
		go func() {
			b := make([]byte, 65535)
			for {
				n, from, err := udp.ReadFromUDP(b)
				if err != nil {
					return
				}
				if n < 4 || b[2] != 0 {
					continue
				}
				rd := bytesReader(b[4:n])
				th, err := decodeAddr(rd, b[3])
				if err != nil {
					continue
				}
				var tp [2]byte
				if _, err := io.ReadFull(rd, tp[:]); err != nil {
					continue
				}
				payload, _ := io.ReadAll(rd)
				dst := net.JoinHostPort(th, strconv.Itoa(int(binary.BigEndian.Uint16(tp[:]))))
				ua, err := net.ResolveUDPAddr("udp", dst)
				if err != nil {
					continue
				}
				if _, err := udp.WriteToUDP(payload, ua); err != nil {
					continue
				}
				_ = udp.SetReadDeadline(time.Now().Add(2 * time.Second))
				rn, _, err := udp.ReadFromUDP(b)
				if err != nil {
					continue
				}
				reply := append([]byte{0, 0, 0}, encodeAddrUnchecked(dst)...)
				reply = append(reply, b[:rn]...)
				_, _ = udp.WriteToUDP(reply, from)
			}
		}()
		// Keep the control connection open until the client closes.
		_, _ = io.Copy(io.Discard, c)
	}
}

func encodeAddrUnchecked(target string) []byte {
	b, _ := encodeAddr(target)
	return b
}

func TestSOCKS5Connect(t *testing.T) {
	target, closeEcho := echoTCP(t)
	defer closeEcho()
	addr, closeSrv := startSocks5(t, "", "")
	defer closeSrv()
	d, err := FromURL("socks5://"+addr, Options{})
	if err != nil {
		t.Fatal(err)
	}
	roundTripTCP(t, d, target, []byte("hello socks5"))
}

func TestSOCKS5Auth(t *testing.T) {
	target, closeEcho := echoTCP(t)
	defer closeEcho()
	addr, closeSrv := startSocks5(t, "user", "pass")
	defer closeSrv()
	d, err := FromURL("socks5://user:pass@"+addr, Options{})
	if err != nil {
		t.Fatal(err)
	}
	roundTripTCP(t, d, target, []byte("auth ok"))
}

func TestSOCKS5UDP(t *testing.T) {
	target, closeEcho := echoUDP(t)
	defer closeEcho()
	addr, closeSrv := startSocks5(t, "", "")
	defer closeSrv()
	d, err := FromURL("socks5://"+addr, Options{})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := d.NewPacketConn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if err := pc.WriteTo([]byte("udp-hello"), target); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		payload, src, err := pc.ReadFrom()
		if err != nil {
			close(done)
			return
		}
		if string(payload) != "udp-hello" || src != target {
			t.Errorf("udp reply = %q from %q, want %q from %q", payload, src, "udp-hello", target)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for udp reply")
	}
}

type syscallConner interface {
	SyscallConn() (syscall.RawConn, error)
}

func socketMark(t *testing.T, c syscallConner) uint32 {
	t.Helper()
	rc, err := c.SyscallConn()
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
	return uint32(got)
}

func TestOutboundMarkWiring(t *testing.T) {
	if d := NewDirect(0x1a2b3c); d.dialer.Control == nil {
		t.Fatal("direct dialer has no SO_MARK control")
	}
	if d := NewDirect(0); d.dialer.Control != nil {
		t.Fatal("direct dialer should not install a control without a mark")
	}
	s, err := FromURL("socks5://127.0.0.1:1080", Options{Mark: 0x1a2b3c})
	if err != nil {
		t.Fatal(err)
	}
	if s5, ok := s.(*SOCKS5); !ok || s5.dialer.Control == nil {
		t.Fatal("socks5 dialer has no SO_MARK control")
	}
}

// TestOutboundSOMark verifies every outbound socket family carries SO_MARK so
// rock's own traffic bypasses its WAN egress hook.
func TestOutboundSOMark(t *testing.T) {
	const mark = 0x1a2b3c
	// SO_MARK needs CAP_NET_ADMIN; skip on unprivileged test hosts. The
	// production unit grants it and rock itself requires root.
	probe := net.ListenConfig{Control: markControl(1)}
	ppc, err := probe.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("SO_MARK requires CAP_NET_ADMIN: %v", err)
		}
		t.Fatal(err)
	}
	_ = ppc.Close()

	check := func(name string, c syscallConner) {
		t.Helper()
		if got := socketMark(t, c); got != mark {
			t.Fatalf("%s SO_MARK = %#x, want %#x", name, got, mark)
		}
	}

	target, closeEcho := echoTCP(t)
	defer closeEcho()
	d := NewDirect(mark)
	tc, err := d.DialContext(context.Background(), "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	check("direct tcp", tc.(syscallConner))
	_ = tc.Close()
	pc, err := d.NewPacketConn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	check("direct udp", pc.(*directPacketConn).conn)
	_ = pc.Close()

	addr, closeSrv := startSocks5(t, "", "")
	defer closeSrv()
	s, err := FromURL("socks5://"+addr, Options{Mark: mark})
	if err != nil {
		t.Fatal(err)
	}
	sc, err := s.DialContext(context.Background(), "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	check("socks5 tcp", sc.(syscallConner))
	_ = sc.Close()
	spc, err := s.NewPacketConn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s5 := spc.(*socks5PacketConn)
	check("socks5 udp", s5.conn)
	check("socks5 control", s5.ctrl.(syscallConner))
	_ = spc.Close()
}

// --- Shadowsocks 2022 ---

type ssHandler struct{}

func (ssHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	defer conn.Close()
	up, err := net.Dial("tcp", metadata.Destination.String())
	if err != nil {
		return err
	}
	defer up.Close()
	go io.Copy(up, conn)
	_, _ = io.Copy(conn, up)
	return nil
}

func (ssHandler) NewPacket(ctx context.Context, conn N.PacketConn, b *buf.Buffer, metadata M.Metadata) error {
	defer b.Release()
	conn.WritePacket(b, metadata.Source)
	return nil
}

func (ssHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	defer conn.Close()
	for {
		b := buf.NewPacket()
		dst, err := conn.ReadPacket(b)
		if err != nil {
			b.Release()
			return err
		}
		payload := append([]byte(nil), b.Bytes()...)
		b.Release()
		if err := conn.WritePacket(buf.As(payload), dst); err != nil {
			return err
		}
	}
}

func (ssHandler) NewError(ctx context.Context, err error) {}

func startSS2022(t *testing.T, method, password string) (addr string, closeFn func()) {
	t.Helper()
	svc, err := shadowaead_2022.NewServiceWithPassword(method, password, 0, ssHandler{}, nil)
	if err != nil {
		t.Fatal(err)
	}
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
				_ = svc.NewConnection(context.Background(), c, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr())})
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func ssURL(method, password, addr string) string {
	user := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + password))
	return "ss://" + user + "@" + addr
}

func TestSS2022TCP(t *testing.T) {
	target, closeEcho := echoTCP(t)
	defer closeEcho()
	const method = "2022-blake3-aes-256-gcm"
	password := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	addr, closeSrv := startSS2022(t, method, password)
	defer closeSrv()

	d, err := FromURL(ssURL(method, password, addr), Options{})
	if err != nil {
		t.Fatal(err)
	}
	roundTripTCP(t, d, target, []byte("hello ss2022"))
}

type fakeNetPacketConn struct {
	written   []byte
	writtenTo string
	payload   []byte
	source    M.Socksaddr
}

func (f *fakeNetPacketConn) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	_, err := b.Write(f.payload)
	return f.source, err
}
func (f *fakeNetPacketConn) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	// Simulate SIP022 prepending its header.
	b.ExtendHeader(900)
	f.written = append([]byte(nil), b.Bytes()...)
	f.writtenTo = dst.String()
	b.Release()
	return nil
}
func (f *fakeNetPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return copy(p, f.payload), &net.UDPAddr{}, nil
}

func (f *fakeNetPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return len(p), nil
}

func (f *fakeNetPacketConn) Close() error                     { return nil }
func (f *fakeNetPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (f *fakeNetPacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeNetPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeNetPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestSS2022UDPAdapter(t *testing.T) {
	fake := &fakeNetPacketConn{payload: []byte("reply"), source: M.ParseSocksaddr("1.1.1.1:53")}
	pc := &ssPacketConn{pc: fake}
	if err := pc.WriteTo([]byte("query"), "example.com:53"); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(fake.written, []byte("query")) || len(fake.written) != 905 || fake.writtenTo != "example.com:53" {
		t.Fatalf("written len=%d suffix=%q to %q", len(fake.written), fake.written[len(fake.written)-5:], fake.writtenTo)
	}
	got, src, err := pc.ReadFrom()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "reply" || src != "1.1.1.1:53" {
		t.Fatalf("read = %q from %q", got, src)
	}
}
