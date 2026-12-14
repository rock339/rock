// Package outbound implements the P2 dialer set: direct, SOCKS5 and
// Shadowsocks 2022. A Dialer either produces a stream connection or a packet
// connection for the UDP relay.
package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

var (
	ErrNoMember       = errors.New("group has no member")
	ErrUnsupported    = errors.New("unsupported outbound scheme")
	ErrUnsupportedNet = errors.New("outbound does not support this network")
)

// PacketConn is a datagram channel to a proxy. WriteTo carries the final
// destination for each packet; ReadFrom returns the source the proxy reported.
type PacketConn interface {
	WriteTo(payload []byte, dst string) error
	ReadFrom() ([]byte, string, error)
	Close() error
}

// Dialer is one outbound.
type Dialer interface {
	Name() string
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	NewPacketConn(ctx context.Context) (PacketConn, error)
	Close() error
}

// Options are shared by all dialers.
type Options struct {
	// Mark is SO_MARK applied to outbound sockets; it keeps rock's own traffic
	// out of the datapath hook.
	Mark uint32
}

// FromURL builds a dialer from a config link.
func FromURL(link string, opts Options) (Dialer, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("parse outbound %q: %w", link, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks":
		return newSOCKS5(u, opts)
	case "ss", "ss2022":
		return newShadowsocks(u, opts)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupported, u.Scheme)
	}
}

func hostPort(u *url.URL, defaultPort string) (string, error) {
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return "", fmt.Errorf("missing host in %q", u.String())
	}
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(host, port), nil
}

// Validate parses a link and constructs the dialer; no network I/O happens.
func Validate(link string) error {
	d, err := FromURL(link, Options{})
	if err != nil {
		return err
	}
	return d.Close()
}
