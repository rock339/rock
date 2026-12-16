//go:build linux

package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// TProxyUDPSource reads the original destination of tproxy'd datagrams through
// IP_ORIGDSTADDR and writes replies from a transparent socket bound to that
// destination. IPv4 and IPv6 are both parsed; P2 exercises IPv4.
type TProxyUDPSource struct {
	conn *net.UDPConn
	// Listen creates the transparent reply socket. Production sets it to a
	// listener inside rockns; nil falls back to the current namespace.
	Listen func(network, addr string) (*net.UDPConn, error)

	mu      sync.Mutex
	replies map[netip.AddrPort]*udpReplyConn
	closed  bool
}

// udpReplyConn is shared by all clients using the same original destination.
// refs prevents the janitor from closing it while WriteBack is using it;
// lastSeen is touched by both inbound packets and replies.
type udpReplyConn struct {
	conn     *net.UDPConn
	lastSeen time.Time
	refs     int
}

func NewTProxyUDPSource(conn *net.UDPConn) (*TProxyUDPSource, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var setErr error
	if err := rc.Control(func(fd uintptr) {
		if e := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1); e != nil {
			setErr = e
		}
		// Best effort for IPv6; IPv4 is the P2 path.
		_ = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
	}); err != nil {
		return nil, err
	}
	if setErr != nil {
		return nil, fmt.Errorf("IP_RECVORIGDSTADDR: %w", setErr)
	}
	return &TProxyUDPSource{conn: conn, replies: map[netip.AddrPort]*udpReplyConn{}}, nil
}

func (s *TProxyUDPSource) ReadPacket() ([]byte, netip.AddrPort, netip.AddrPort, error) {
	buf := make([]byte, 65535)
	oob := make([]byte, 256)
	n, oobn, _, src, err := s.conn.ReadMsgUDP(buf, oob)
	if err != nil {
		return nil, netip.AddrPort{}, netip.AddrPort{}, err
	}
	srcAP, ok := addrPortOK(src)
	if !ok {
		return nil, netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("udp source %v", src)
	}
	dst, ok := parseOrigDst(oob[:oobn])
	if !ok {
		return nil, netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("udp packet has no IP_ORIGDSTADDR")
	}
	s.touchReply(dst)
	return buf[:n], srcAP, dst, nil
}

func (s *TProxyUDPSource) WriteBack(payload []byte, src, dst netip.AddrPort) error {
	rc, err := s.acquireReply(dst)
	if err != nil {
		return err
	}
	_, writeErr := rc.conn.WriteToUDP(payload, net.UDPAddrFromAddrPort(src))
	s.releaseReply(rc)
	return writeErr
}

// acquireReply returns a shared transparent socket and marks it in use. The
// caller must release it after WriteToUDP so the janitor never closes a socket
// mid-write.
func (s *TProxyUDPSource) acquireReply(dst netip.AddrPort) (*udpReplyConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if rc, ok := s.replies[dst]; ok {
		rc.refs++
		rc.lastSeen = time.Now()
		return rc, nil
	}
	network := "udp4"
	if dst.Addr().Is6() {
		network = "udp6"
	}
	var c *net.UDPConn
	var err error
	if s.Listen != nil {
		c, err = s.Listen(network, dst.String())
	} else {
		var pc net.PacketConn
		lc := net.ListenConfig{Control: transparentControl}
		pc, err = lc.ListenPacket(context.Background(), network, dst.String())
		if err == nil {
			c = pc.(*net.UDPConn)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("transparent reply socket %s: %w", dst, err)
	}
	rc := &udpReplyConn{conn: c, lastSeen: time.Now(), refs: 1}
	s.replies[dst] = rc
	return rc, nil
}

func (s *TProxyUDPSource) releaseReply(rc *udpReplyConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rc.refs > 0 {
		rc.refs--
	}
	rc.lastSeen = time.Now()
}

func (s *TProxyUDPSource) touchReply(dst netip.AddrPort) {
	s.mu.Lock()
	if rc, ok := s.replies[dst]; ok {
		rc.lastSeen = time.Now()
	}
	s.mu.Unlock()
}

// SweepIdleReplies closes reply sockets that have been idle for at least ttl.
// Sockets with an active writer are retained regardless of lastSeen.
func (s *TProxyUDPSource) SweepIdleReplies(now time.Time, ttl time.Duration) int {
	if ttl <= 0 {
		return 0
	}
	s.mu.Lock()
	var dead []*net.UDPConn
	for dst, rc := range s.replies {
		if rc.refs == 0 && now.Sub(rc.lastSeen) >= ttl {
			delete(s.replies, dst)
			dead = append(dead, rc.conn)
		}
	}
	s.mu.Unlock()
	for _, c := range dead {
		_ = c.Close()
	}
	return len(dead)
}

func (s *TProxyUDPSource) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conns := make([]*net.UDPConn, 0, len(s.replies))
	for dst, rc := range s.replies {
		conns = append(conns, rc.conn)
		delete(s.replies, dst)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	return s.conn.Close()
}

func transparentControl(network, address string, c syscall.RawConn) error {
	var setErr error
	if err := c.Control(func(fd uintptr) {
		if e := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); e != nil {
			setErr = e
		}
		_ = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return setErr
}

func parseOrigDst(oob []byte) (netip.AddrPort, bool) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_ORIGDSTADDR && len(m.Data) >= 8:
			port := binary.BigEndian.Uint16(m.Data[2:4])
			var a [4]byte
			copy(a[:], m.Data[4:8])
			return netip.AddrPortFrom(netip.AddrFrom4(a), port), true
		case m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_ORIGDSTADDR && len(m.Data) >= 24:
			port := binary.BigEndian.Uint16(m.Data[2:4])
			var a [16]byte
			copy(a[:], m.Data[8:24])
			return netip.AddrPortFrom(netip.AddrFrom16(a), port), true
		}
	}
	return netip.AddrPort{}, false
}

func addrPortOK(a net.Addr) (netip.AddrPort, bool) {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.AddrPort(), true
	case *net.TCPAddr:
		return v.AddrPort(), true
	}
	ap, err := netip.ParseAddrPort(a.String())
	return ap, err == nil
}
