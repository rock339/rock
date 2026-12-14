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
	replies map[netip.AddrPort]*replySocket
	closed  bool

	// ReadPacket is called by a single relay loop. Return buffers to these
	// pools after WriteTo/WriteBack so the 64 KiB datagram buffer is reused.
	bufPool sync.Pool
	oobPool sync.Pool
}

type replySocket struct {
	conn *net.UDPConn
	refs int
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
	s := &TProxyUDPSource{
		conn:    conn,
		replies: map[netip.AddrPort]*replySocket{},
	}
	s.bufPool.New = func() any { return make([]byte, 65535) }
	s.oobPool.New = func() any { return make([]byte, 256) }
	return s, nil
}

func (s *TProxyUDPSource) ReadPacket() ([]byte, netip.AddrPort, netip.AddrPort, error) {
	buf := s.bufPool.Get().([]byte)
	oob := s.oobPool.Get().([]byte)
	n, oobn, _, src, err := s.conn.ReadMsgUDP(buf, oob)
	if err != nil {
		s.bufPool.Put(buf)
		s.oobPool.Put(oob)
		return nil, netip.AddrPort{}, netip.AddrPort{}, err
	}
	srcAP, ok := addrPortOK(src)
	if !ok {
		s.bufPool.Put(buf)
		s.oobPool.Put(oob)
		return nil, netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("udp source %v", src)
	}
	dst, ok := parseOrigDst(oob[:oobn])
	s.oobPool.Put(oob)
	if !ok {
		s.bufPool.Put(buf)
		return nil, netip.AddrPort{}, netip.AddrPort{}, fmt.Errorf("udp packet has no IP_ORIGDSTADDR")
	}
	return buf[:n], srcAP, dst, nil
}

// ReleasePacket returns a payload from ReadPacket to the pool. It is safe to
// call on payloads from other UDPSource implementations and is a no-op there.
func (s *TProxyUDPSource) ReleasePacket(payload []byte) {
	if payload == nil || cap(payload) < 65535 {
		return
	}
	s.bufPool.Put(payload[:cap(payload)])
}

func (s *TProxyUDPSource) WriteBack(payload []byte, src, dst netip.AddrPort) error {
	c, err := s.AcquireReply(dst)
	if err != nil {
		return err
	}
	defer s.ReleaseReply(dst)
	_, err = c.WriteToUDP(payload, net.UDPAddrFromAddrPort(src))
	return err
}

// AcquireReply adds a reference to the transparent reply socket for dst. A
// relay flow holds one reference for its lifetime; WriteBack takes a short
// reference so concurrent replies and flow expiry cannot close a socket in use.
func (s *TProxyUDPSource) AcquireReply(dst netip.AddrPort) (*net.UDPConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	r := s.replies[dst]
	if r == nil {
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
		r = &replySocket{conn: c}
		s.replies[dst] = r
	}
	r.refs++
	return r.conn, nil
}

// ReleaseReply drops one reference and closes the socket at zero.
func (s *TProxyUDPSource) ReleaseReply(dst netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.replies[dst]
	if r == nil {
		return
	}
	r.refs--
	if r.refs <= 0 {
		delete(s.replies, dst)
		_ = r.conn.Close()
	}
}

func (s *TProxyUDPSource) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	for dst, r := range s.replies {
		_ = r.conn.Close()
		delete(s.replies, dst)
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
