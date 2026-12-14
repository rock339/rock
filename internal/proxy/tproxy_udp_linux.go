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

	"golang.org/x/sys/unix"
)

// TProxyUDPSource reads the original destination of tproxy'd datagrams through
// IP_ORIGDSTADDR and writes replies from a transparent socket bound to that
// destination. IPv4 and IPv6 are both parsed; P2 exercises IPv4.
type TProxyUDPSource struct {
	conn *net.UDPConn
	// Listen creates the transparent reply socket. Production sets it to a
	// listener inside rockns; nil falls back to the current namespace.
	Listen  func(network, addr string) (*net.UDPConn, error)
	mu      sync.Mutex
	replies map[netip.AddrPort]*net.UDPConn
	closed  bool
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
	return &TProxyUDPSource{conn: conn, replies: map[netip.AddrPort]*net.UDPConn{}}, nil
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
	return buf[:n], srcAP, dst, nil
}

func (s *TProxyUDPSource) WriteBack(payload []byte, src, dst netip.AddrPort) error {
	c, err := s.replyConn(dst)
	if err != nil {
		return err
	}
	_, err = c.WriteToUDP(payload, net.UDPAddrFromAddrPort(src))
	return err
}

func (s *TProxyUDPSource) replyConn(dst netip.AddrPort) (*net.UDPConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if c, ok := s.replies[dst]; ok {
		return c, nil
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
	s.replies[dst] = c
	return c, nil
}

func (s *TProxyUDPSource) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	for _, c := range s.replies {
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
