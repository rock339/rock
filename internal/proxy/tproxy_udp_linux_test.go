//go:build linux

package proxy

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func newUDPReplyTestSource(t *testing.T) *TProxyUDPSource {
	t.Helper()
	main, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &TProxyUDPSource{conn: main, replies: map[netip.AddrPort]*udpReplyConn{}}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func newUDPReplyConn(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func requireUDPClosed(t *testing.T, c *net.UDPConn) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now()); err == nil {
		t.Fatal("expected reply socket to be closed")
	}
}

func TestSweepIdleRepliesKeepsFreshAndActiveWriters(t *testing.T) {
	s := newUDPReplyTestSource(t)
	now := time.Now()
	ttl := time.Minute

	idleDst := netip.MustParseAddrPort("198.51.100.1:443")
	freshDst := netip.MustParseAddrPort("198.51.100.2:443")
	activeDst := netip.MustParseAddrPort("198.51.100.3:443")

	idleConn := newUDPReplyConn(t)
	freshConn := newUDPReplyConn(t)
	activeConn := newUDPReplyConn(t)
	s.replies[idleDst] = &udpReplyConn{conn: idleConn, lastSeen: now.Add(-2 * ttl)}
	s.replies[freshDst] = &udpReplyConn{conn: freshConn, lastSeen: now.Add(-time.Second)}
	s.replies[activeDst] = &udpReplyConn{conn: activeConn, lastSeen: now.Add(-2 * ttl), refs: 1}

	if n := s.SweepIdleReplies(now, ttl); n != 1 {
		t.Fatalf("first sweep removed %d, want 1", n)
	}
	if _, ok := s.replies[idleDst]; ok {
		t.Fatal("idle destination was not removed from cache")
	}
	if _, ok := s.replies[freshDst]; !ok {
		t.Fatal("fresh destination was removed")
	}
	if _, ok := s.replies[activeDst]; !ok {
		t.Fatal("destination with an active writer was removed")
	}
	requireUDPClosed(t, idleConn)

	// Once the writer releases its reference and the entry is still idle, the
	// next sweep may close it.
	s.mu.Lock()
	s.replies[activeDst].refs = 0
	s.mu.Unlock()
	if n := s.SweepIdleReplies(now, ttl); n != 1 {
		t.Fatalf("second sweep removed %d, want 1", n)
	}
	requireUDPClosed(t, activeConn)
	if _, ok := s.replies[freshDst]; !ok {
		t.Fatal("fresh destination was removed by second sweep")
	}
}

func TestRelaySweepClosesIdleReplySockets(t *testing.T) {
	s := newUDPReplyTestSource(t)
	dst := netip.MustParseAddrPort("203.0.113.9:53")
	replyConn := newUDPReplyConn(t)
	s.replies[dst] = &udpReplyConn{
		conn:     replyConn,
		lastSeen: time.Now().Add(-10 * time.Minute),
	}

	r := &Relay{UDP: s, IdleUDP: time.Minute, flows: map[udpKey]*udpFlow{}}
	r.sweepIdleUDP(time.Now())

	s.mu.Lock()
	_, ok := s.replies[dst]
	s.mu.Unlock()
	if ok {
		t.Fatal("relay sweep did not evict the idle reply socket")
	}
	requireUDPClosed(t, replyConn)
}

func makeCmsg(level, typ int32, data []byte) []byte {
	cmsgLen := 16 + len(data)
	b := make([]byte, (cmsgLen+7)&^7)
	binary.NativeEndian.PutUint64(b[0:8], uint64(cmsgLen))
	binary.NativeEndian.PutUint32(b[8:12], uint32(level))
	binary.NativeEndian.PutUint32(b[12:16], uint32(typ))
	copy(b[16:], data)
	return b
}

func TestParseOrigDstIPv4AndIPv6(t *testing.T) {
	unrelated := makeCmsg(unix.SOL_SOCKET, 29 /* SO_TIMESTAMP */, make([]byte, 16))

	v4 := make([]byte, 16) // sockaddr_in: family(2) port(2) addr(4) pad
	binary.BigEndian.PutUint16(v4[2:4], 8080)
	copy(v4[4:8], []byte{192, 168, 1, 9})
	oob4 := append(append([]byte(nil), unrelated...), makeCmsg(unix.SOL_IP, unix.IP_ORIGDSTADDR, v4)...)
	got, ok := parseOrigDst(oob4)
	if !ok || got.String() != "192.168.1.9:8080" {
		t.Fatalf("ipv4 origdst = %v ok=%v", got, ok)
	}

	v6 := make([]byte, 28) // sockaddr_in6: family(2) port(2) flowinfo(4) addr(16) scope(4)
	binary.BigEndian.PutUint16(v6[2:4], 5353)
	copy(v6[8:24], net.ParseIP("2001:db8::1").To16())
	oob6 := append(append([]byte(nil), unrelated...), makeCmsg(unix.SOL_IPV6, unix.IPV6_ORIGDSTADDR, v6)...)
	got, ok = parseOrigDst(oob6)
	if !ok || got.String() != "[2001:db8::1]:5353" {
		t.Fatalf("ipv6 origdst = %v ok=%v", got, ok)
	}
	if _, ok := parseOrigDst(unrelated); ok {
		t.Fatal("unrelated cmsg must not match")
	}
}

func TestAcquireAndReleaseReplySharesSocket(t *testing.T) {
	s := newUDPReplyTestSource(t)
	dst := netip.MustParseAddrPort("203.0.113.10:443")
	created := 0
	s.Listen = func(network, addr string) (*net.UDPConn, error) {
		created++
		return newUDPReplyConn(t), nil
	}

	first, err := s.acquireReply(dst)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.acquireReply(dst)
	if err != nil {
		t.Fatal(err)
	}
	if first != second || created != 1 {
		t.Fatalf("acquire did not share socket: same=%v created=%d", first == second, created)
	}
	if first.refs != 2 {
		t.Fatalf("refs = %d, want 2", first.refs)
	}
	s.releaseReply(first)
	if first.refs != 1 {
		t.Fatalf("refs after release = %d, want 1", first.refs)
	}
	s.releaseReply(second)
	if first.refs != 0 {
		t.Fatalf("refs after final release = %d, want 0", first.refs)
	}
}
