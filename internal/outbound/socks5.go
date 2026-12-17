package outbound

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

const (
	socks5Version = 0x05
	socks5Connect = 0x01
	socks5UDP     = 0x03
	atypIPv4      = 0x01
	atypDomain    = 0x03
	atypIPv6      = 0x04
)

// SOCKS5 is an RFC 1928 client with optional username/password auth and UDP
// ASSOCIATE.
type SOCKS5 struct {
	name   string
	server string
	user   string
	pass   string
	dialer *net.Dialer
}

func newSOCKS5(u *url.URL, opts Options) (*SOCKS5, error) {
	server, err := hostPort(u, "1080")
	if err != nil {
		return nil, err
	}
	s := &SOCKS5{name: u.String(), server: server, dialer: baseDialer(opts.Mark)}
	if u.User != nil {
		s.user = u.User.Username()
		s.pass, _ = u.User.Password()
	}
	return s, nil
}

func (s *SOCKS5) Name() string { return s.name }

func (s *SOCKS5) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedNet, network)
	}
	c, err := s.dialer.DialContext(ctx, "tcp", s.server)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", s.server, err)
	}
	_ = c.SetDeadline(handshakeDeadline(ctx))
	if _, err := s.handshake(c, socks5Connect, addr); err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func (s *SOCKS5) NewPacketConn(ctx context.Context) (PacketConn, error) {
	ctrl, err := s.dialer.DialContext(ctx, "tcp", s.server)
	if err != nil {
		return nil, fmt.Errorf("socks5 control dial: %w", err)
	}
	_ = ctrl.SetDeadline(handshakeDeadline(ctx))
	relay, err := s.handshake(ctrl, socks5UDP, "0.0.0.0:0")
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	_ = ctrl.SetDeadline(time.Time{})
	host, _, _ := net.SplitHostPort(s.server)
	if h, p, err := net.SplitHostPort(relay); err == nil {
		if h == "0.0.0.0" || h == "::" || h == "" {
			relay = net.JoinHostPort(host, p)
		}
	}
	udpConn, err := s.dialer.DialContext(ctx, "udp", relay)
	if err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("socks5 udp relay %q: %w", relay, err)
	}
	udp, ok := udpConn.(*net.UDPConn)
	if !ok {
		_ = udpConn.Close()
		_ = ctrl.Close()
		return nil, fmt.Errorf("socks5 udp relay %q: unexpected conn %T", relay, udpConn)
	}
	return &socks5PacketConn{
		ctrl: ctrl,
		conn: udp,
		rbuf: make([]byte, 65535),
		wbuf: make([]byte, 0, 2048),
	}, nil
}

func (s *SOCKS5) Close() error { return nil }

// handshake performs the greeting, optional auth and the request. It returns
// the BND.ADDR:BND.PORT from the reply.
func (s *SOCKS5) handshake(c net.Conn, cmd byte, target string) (string, error) {
	methods := []byte{0x00}
	if s.user != "" {
		methods = []byte{0x00, 0x02}
	}
	greet := append([]byte{socks5Version, byte(len(methods))}, methods...)
	if _, err := c.Write(greet); err != nil {
		return "", err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return "", fmt.Errorf("socks5 greeting: %w", err)
	}
	if resp[0] != socks5Version {
		return "", fmt.Errorf("socks5: bad version 0x%x", resp[0])
	}
	switch resp[1] {
	case 0x00:
	case 0x02:
		if s.user == "" {
			return "", errors.New("socks5: server requires authentication")
		}
		auth := []byte{0x01, byte(len(s.user))}
		auth = append(auth, s.user...)
		auth = append(auth, byte(len(s.pass)))
		auth = append(auth, s.pass...)
		if _, err := c.Write(auth); err != nil {
			return "", err
		}
		var ar [2]byte
		if _, err := io.ReadFull(c, ar[:]); err != nil {
			return "", fmt.Errorf("socks5 auth: %w", err)
		}
		if ar[1] != 0x00 {
			return "", errors.New("socks5: authentication rejected")
		}
	case 0xff:
		return "", errors.New("socks5: no acceptable auth method")
	default:
		return "", fmt.Errorf("socks5: unsupported auth method 0x%x", resp[1])
	}

	addrBytes, err := encodeAddr(target)
	if err != nil {
		return "", err
	}
	req := append([]byte{socks5Version, cmd, 0x00}, addrBytes...)
	if _, err := c.Write(req); err != nil {
		return "", err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return "", fmt.Errorf("socks5 reply: %w", err)
	}
	if head[0] != socks5Version {
		return "", fmt.Errorf("socks5: bad reply version 0x%x", head[0])
	}
	if head[1] != 0x00 {
		return "", fmt.Errorf("socks5: request failed with code 0x%x", head[1])
	}
	host, err := decodeAddr(c, head[3])
	if err != nil {
		return "", err
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))), nil
}

func appendSocksAddr(dst []byte, target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return dst, fmt.Errorf("socks5 target %q: %w", target, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return dst, fmt.Errorf("socks5 port %q: %w", portStr, err)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			a := ip.As4()
			dst = append(dst, atypIPv4)
			dst = append(dst, a[:]...)
		} else {
			a := ip.As16()
			dst = append(dst, atypIPv6)
			dst = append(dst, a[:]...)
		}
	} else {
		if len(host) > 255 {
			return dst, errors.New("socks5: domain too long")
		}
		dst = append(dst, atypDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	return append(dst, byte(port>>8), byte(port)), nil
}

func encodeAddr(target string) ([]byte, error) {
	out, err := appendSocksAddr(nil, target)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func decodeAddr(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case atypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		return net.IP(b[:]).String(), nil
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		name := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, name); err != nil {
			return "", err
		}
		return string(name), nil
	default:
		return "", fmt.Errorf("socks5: unknown address type 0x%x", atyp)
	}
}

type socks5PacketConn struct {
	ctrl net.Conn
	conn *net.UDPConn
	rbuf []byte
	wbuf []byte

	lastAddr    string
	lastAddrRaw []byte
}

func (c *socks5PacketConn) WriteTo(payload []byte, dst string) error {
	pkt := append(c.wbuf[:0], 0x00, 0x00, 0x00)
	pkt, err := appendSocksAddr(pkt, dst)
	if err != nil {
		return err
	}
	pkt = append(pkt, payload...)
	c.wbuf = pkt[:0]
	_, err = c.conn.Write(pkt)
	return err
}

func (c *socks5PacketConn) ReadFrom() ([]byte, string, error) {
	n, err := c.conn.Read(c.rbuf)
	if err != nil {
		return nil, "", err
	}
	if n < 4 {
		return nil, "", errors.New("socks5 udp: short packet")
	}
	buf := c.rbuf[:n]
	if buf[0] != 0 || buf[1] != 0 {
		return nil, "", errors.New("socks5 udp: bad reserved bytes")
	}
	if buf[2] != 0 {
		return nil, "", errors.New("socks5 udp: fragmented datagrams are not supported")
	}
	addrLen, err := socksAddrLen(buf[3:n])
	if err != nil {
		return nil, "", err
	}
	if 3+addrLen > n {
		return nil, "", errors.New("socks5 udp: short address")
	}
	raw := buf[3 : 3+addrLen]
	payload := buf[3+addrLen:]
	if len(c.lastAddrRaw) == len(raw) && bytes.Equal(raw, c.lastAddrRaw) {
		return payload, c.lastAddr, nil
	}
	host, port, err := decodeSocksAddrBytes(raw)
	if err != nil {
		return nil, "", err
	}
	dst := net.JoinHostPort(host, strconv.Itoa(int(port)))
	c.lastAddr = dst
	c.lastAddrRaw = append(c.lastAddrRaw[:0], raw...)
	return payload, dst, nil
}

func socksAddrLen(b []byte) (int, error) {
	if len(b) < 1 {
		return 0, errors.New("socks5 udp: short address")
	}
	switch b[0] {
	case atypIPv4:
		return 1 + 4 + 2, nil
	case atypIPv6:
		return 1 + 16 + 2, nil
	case atypDomain:
		if len(b) < 2 {
			return 0, errors.New("socks5 udp: short domain")
		}
		return 2 + int(b[1]) + 2, nil
	default:
		return 0, fmt.Errorf("socks5: unknown address type 0x%x", b[0])
	}
}

func decodeSocksAddrBytes(b []byte) (string, uint16, error) {
	switch b[0] {
	case atypIPv4:
		if len(b) < 7 {
			return "", 0, errors.New("socks5: short ipv4 address")
		}
		ip, ok := netip.AddrFromSlice(b[1:5])
		if !ok {
			return "", 0, errors.New("socks5: bad ipv4 address")
		}
		return ip.String(), binary.BigEndian.Uint16(b[5:7]), nil
	case atypIPv6:
		if len(b) < 19 {
			return "", 0, errors.New("socks5: short ipv6 address")
		}
		ip, ok := netip.AddrFromSlice(b[1:17])
		if !ok {
			return "", 0, errors.New("socks5: bad ipv6 address")
		}
		return ip.String(), binary.BigEndian.Uint16(b[17:19]), nil
	case atypDomain:
		if len(b) < 2 {
			return "", 0, errors.New("socks5: short domain")
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return "", 0, errors.New("socks5: short domain")
		}
		return string(b[2 : 2+l]), binary.BigEndian.Uint16(b[2+l : 4+l]), nil
	default:
		return "", 0, fmt.Errorf("socks5: unknown address type 0x%x", b[0])
	}
}

func (c *socks5PacketConn) Close() error {
	err1 := c.conn.Close()
	err2 := c.ctrl.Close()
	if err1 != nil {
		return err1
	}
	return err2
}
