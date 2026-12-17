package outbound

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Shadowsocks is a SIP022 (2022-blake3-*) client. Legacy AEAD methods are
// rejected: the decision for v1 is direct/socks5/ss2022.
type Shadowsocks struct {
	name   string
	server string
	method shadowsocks.Method
	dialer *net.Dialer
}

func newShadowsocks(u *url.URL, opts Options) (*Shadowsocks, error) {
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return nil, fmt.Errorf("ss: missing host")
	}
	if port == "" {
		port = "8388"
	}
	method, password, err := parseSSUser(u)
	if err != nil {
		return nil, err
	}
	if !isSS2022(method) {
		return nil, fmt.Errorf("ss: method %q is not a 2022-blake3 method", method)
	}
	m, err := shadowaead_2022.NewWithPassword(method, password, nil)
	if err != nil {
		return nil, fmt.Errorf("ss: %w", err)
	}
	return &Shadowsocks{
		name:   u.String(),
		server: net.JoinHostPort(host, port),
		method: m,
		dialer: baseDialer(opts.Mark),
	}, nil
}

func isSS2022(method string) bool {
	for _, m := range shadowaead_2022.List {
		if m == method {
			return true
		}
	}
	return false
}

// parseSSUser accepts both SIP002 forms:
//
//	ss://BASE64URL(method:password)@host:port
//	ss://method:password@host:port
func parseSSUser(u *url.URL) (method, password string, err error) {
	if u.User == nil {
		return "", "", fmt.Errorf("ss: missing method:password")
	}
	user := u.User.Username()
	if pass, ok := u.User.Password(); ok {
		return user, pass, nil
	}
	decoded, derr := base64.RawURLEncoding.DecodeString(user)
	if derr != nil {
		decoded, derr = base64.StdEncoding.DecodeString(user)
	}
	if derr != nil {
		return "", "", fmt.Errorf("ss: userinfo is neither method:password nor base64: %w", derr)
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("ss: decoded userinfo has no ':'")
	}
	return parts[0], parts[1], nil
}

func (s *Shadowsocks) Name() string { return s.name }

func (s *Shadowsocks) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedNet, network)
	}
	conn, err := s.dialer.DialContext(ctx, "tcp", s.server)
	if err != nil {
		return nil, fmt.Errorf("ss dial %s: %w", s.server, err)
	}
	_ = conn.SetDeadline(handshakeDeadline(ctx))
	wrapped, err := s.method.DialConn(conn, M.ParseSocksaddr(addr))
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ss handshake: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return wrapped, nil
}

func (s *Shadowsocks) NewPacketConn(ctx context.Context) (PacketConn, error) {
	conn, err := s.dialer.DialContext(ctx, "udp", s.server)
	if err != nil {
		return nil, fmt.Errorf("ss udp dial %s: %w", s.server, err)
	}
	return &ssPacketConn{pc: s.method.DialPacketConn(conn)}, nil
}

func (s *Shadowsocks) Close() error { return nil }

type ssPacketConn struct {
	pc   N.NetPacketConn
	rbuf []byte
}

func (c *ssPacketConn) WriteTo(payload []byte, dst string) error {
	// SIP022 prepends a header, so the buffer needs headroom.
	b := buf.NewSize(65535)
	b.Resize(1024, 0)
	if _, err := b.Write(payload); err != nil {
		b.Release()
		return err
	}
	return c.pc.WritePacket(b, M.ParseSocksaddr(dst))
}

func (c *ssPacketConn) ReadFrom() ([]byte, string, error) {
	b := buf.NewSize(65535)
	defer b.Release()
	src, err := c.pc.ReadPacket(b)
	if err != nil {
		return nil, "", err
	}
	c.rbuf = append(c.rbuf[:0], b.Bytes()...)
	return c.rbuf, src.String(), nil
}

func (c *ssPacketConn) Close() error { return c.pc.Close() }
