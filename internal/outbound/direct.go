package outbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

// Direct dials the destination without a proxy. TCP direct traffic normally
// stays in the kernel; this dialer exists for tests and for future userspace
// paths (marks, sniffed re-routing).
type Direct struct {
	name   string
	mark   uint32
	dialer *net.Dialer
}

func NewDirect(mark uint32) *Direct {
	return &Direct{name: "direct", mark: mark, dialer: baseDialer(mark)}
}

func (d *Direct) Name() string { return d.name }

func (d *Direct) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, addr)
}

func (d *Direct) NewPacketConn(ctx context.Context) (PacketConn, error) {
	lc := net.ListenConfig{Control: markControl(d.mark)}
	pc, err := lc.ListenPacket(ctx, "udp", "")
	if err != nil {
		return nil, err
	}
	c, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("direct udp: unexpected packet conn %T", pc)
	}
	return &directPacketConn{conn: c, rbuf: make([]byte, 65535)}, nil
}

func (d *Direct) Close() error { return nil }

type directPacketConn struct {
	conn *net.UDPConn
	rbuf []byte
}

func (c *directPacketConn) WriteTo(payload []byte, dst string) error {
	if ap, err := netip.ParseAddrPort(dst); err == nil {
		_, err = c.conn.WriteToUDPAddrPort(payload, ap)
		return err
	}
	addr, err := net.ResolveUDPAddr("udp", dst)
	if err != nil {
		return fmt.Errorf("direct udp %q: %w", dst, err)
	}
	_, err = c.conn.WriteToUDP(payload, addr)
	return err
}

func (c *directPacketConn) ReadFrom() ([]byte, string, error) {
	n, addr, err := c.conn.ReadFromUDP(c.rbuf)
	if err != nil {
		return nil, "", err
	}
	return c.rbuf[:n], addr.String(), nil
}

func (c *directPacketConn) Close() error { return c.conn.Close() }
