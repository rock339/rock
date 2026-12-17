//go:build linux

package outbound

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func udpSocketMark(t *testing.T, pc PacketConn) int {
	t.Helper()
	var conn *net.UDPConn
	switch v := pc.(type) {
	case *directPacketConn:
		conn = v.conn
	case *socks5PacketConn:
		conn = v.conn
	default:
		t.Fatalf("unexpected PacketConn %T", pc)
	}
	rc, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var mark int
	var getErr error
	if err := rc.Control(func(fd uintptr) {
		mark, getErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
	}); err != nil {
		t.Fatal(err)
	}
	if getErr != nil {
		t.Fatal(getErr)
	}
	return mark
}

func TestUDPOutboundSocketsCarryMark(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("SO_MARK requires CAP_NET_ADMIN")
	}
	const mark = 0x12345
	direct := NewDirect(mark)
	dpc, err := direct.NewPacketConn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dpc.Close() }()
	if got := udpSocketMark(t, dpc); got != mark {
		t.Fatalf("direct UDP SO_MARK = %#x, want %#x", got, mark)
	}

	addr, closeSrv := startSocks5(t, "", "")
	defer closeSrv()
	d, err := FromURL("socks5://"+addr, Options{Mark: mark})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := d.NewPacketConn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	if got := udpSocketMark(t, pc); got != mark {
		t.Fatalf("socks5 UDP SO_MARK = %#x, want %#x", got, mark)
	}
}

func TestSOCKS5HandshakeDeadline(t *testing.T) {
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
		_, _ = io.Copy(io.Discard, c)
	}()
	d, err := FromURL("socks5://"+ln.Addr().String(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := d.DialContext(ctx, "tcp", "127.0.0.1:9"); err == nil {
		t.Fatal("expected a handshake timeout")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("handshake took %v, want it bounded by the context deadline", elapsed)
	}
}
