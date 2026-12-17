package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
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
	if _, err := s.handshake(c, socks5Connect, addr); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (s *SOCKS5) NewPacketConn(ctx context.Context) (PacketConn, error) {
	ctrl, err := s.dialer.DialContext(ctx, "tcp", s.server)
	if err != nil {
		return nil, fmt.Errorf("socks5 control dial: %w", err)
	}
	relay, err := s.handshake(ctrl, socks5UDP, "0.0.0.0:0")
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	host, _, _ := net.SplitHostPort(s.server)
	if h, p, err := net.SplitHostPort(relay); err == nil {
		if h == "0.0.0.0" || h == "::" || h == "" {
			relay = net.JoinHostPort(host, p)
		}
	}
	// Dial through the configured dialer so SO_MARK is applied to the UDP
	// socket too; an unmarked socket would be routed back into rock's own
	// WAN egress hook.
	udpConn, err := s.dialer.DialContext(ctx, "udp", relay)
	if err != nil {
		ctrl.Close()
		return nil, fmt.Errorf("socks5 udp relay %q: %w", relay, err)
	}
	udp, ok := udpConn.(*net.UDPConn)
	if !ok {
		udpConn.Close()
		ctrl.Close()
		return nil, fmt.Errorf("socks5 udp relay %q: not a UDP connection", relay)
	}
	return &socks5PacketConn{ctrl: ctrl, conn: udp}, nil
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

func encodeAddr(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("socks5 target %q: %w", target, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("socks5 port %q: %w", portStr, err)
	}
	var out []byte
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		out = append([]byte{atypIPv4}, ip.To4()...)
	case ip != nil:
		out = append([]byte{atypIPv6}, ip.To16()...)
	default:
		if len(host) > 255 {
			return nil, errors.New("socks5: domain too long")
		}
		out = append([]byte{atypDomain, byte(len(host))}, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	return append(out, pb[:]...), nil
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
}

func (c *socks5PacketConn) WriteTo(payload []byte, dst string) error {
	addr, err := encodeAddr(dst)
	if err != nil {
		return err
	}
	pkt := append([]byte{0x00, 0x00, 0x00}, addr...)
	pkt = append(pkt, payload...)
	_, err = c.conn.Write(pkt)
	return err
}

func (c *socks5PacketConn) ReadFrom() ([]byte, string, error) {
	buf := make([]byte, 65535)
	n, err := c.conn.Read(buf)
	if err != nil {
		return nil, "", err
	}
	if n < 4 {
		return nil, "", errors.New("socks5 udp: short packet")
	}
	if buf[0] != 0 || buf[1] != 0 {
		return nil, "", errors.New("socks5 udp: bad reserved bytes")
	}
	if buf[2] != 0 {
		return nil, "", errors.New("socks5 udp: fragmented datagrams are not supported")
	}
	rd := bytesReader(buf[4:n])
	host, err := decodeAddr(rd, buf[3])
	if err != nil {
		return nil, "", err
	}
	var pb [2]byte
	if _, err := io.ReadFull(rd, pb[:]); err != nil {
		return nil, "", err
	}
	dst := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:]))))
	payload, _ := io.ReadAll(rd)
	out := append([]byte(nil), payload...)
	return out, dst, nil
}

func (c *socks5PacketConn) Close() error {
	err1 := c.conn.Close()
	err2 := c.ctrl.Close()
	if err1 != nil {
		return err1
	}
	return err2
}

// bytesReader avoids importing bytes for one call site while keeping the
// decoder streaming.
type byteReader struct {
	b []byte
	i int
}

func bytesReader(b []byte) *byteReader { return &byteReader{b: b} }

func (r *byteReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}
