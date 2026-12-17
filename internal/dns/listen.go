package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Server exposes a Handler on an explicit UDP+TCP listen address. It is used
// for dns.listen, e.g. when dnsmasq or systemd-resolved forwards to rock.
//
// Unlike transparent interception there is no original destination, so a
// request routed to the built-in "asis" upstream fails with SERVFAIL instead of
// looping back into the listener.
type Server struct {
	Handler *Handler
	Log     func(format string, args ...any)

	tcp    *net.TCPListener
	udp    *net.UDPConn
	done   chan struct{}
	wg     sync.WaitGroup
	closed atomic.Bool
}

// StartServer binds addr for UDP and TCP and serves until ctx is cancelled.
func StartServer(ctx context.Context, h *Handler, addr string, logf func(format string, args ...any)) (*Server, error) {
	if h == nil {
		return nil, errors.New("dns: nil handler")
	}
	if addr == "" {
		return nil, errors.New("dns: empty listen address")
	}
	tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dns.listen %q: %w", addr, err)
	}
	tcp, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		return nil, fmt.Errorf("dns.listen %q (tcp): %w", addr, err)
	}
	udpAddr := net.UDPAddr{IP: tcpAddr.IP, Port: tcp.Addr().(*net.TCPAddr).Port, Zone: tcpAddr.Zone}
	udp, err := net.ListenUDP("udp", &udpAddr)
	if err != nil {
		_ = tcp.Close()
		return nil, fmt.Errorf("dns.listen %q (udp): %w", addr, err)
	}
	s := &Server{Handler: h, Log: logf, tcp: tcp, udp: udp, done: make(chan struct{})}
	s.wg.Add(2)
	go s.serveUDP(ctx)
	go s.serveTCP(ctx)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.done:
		}
	}()
	return s, nil
}

// Addr is the bound address, useful when listen used port 0.
func (s *Server) Addr() string {
	if s == nil || s.tcp == nil {
		return ""
	}
	return s.tcp.Addr().String()
}

func (s *Server) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log(format, args...)
	}
}

func (s *Server) serveUDP(ctx context.Context) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, client, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !s.closed.Load() && ctx.Err() == nil {
				s.logf("dns.listen udp: %v", err)
			}
			return
		}
		payload := append([]byte(nil), buf[:n]...)
		clientAP := netip.AddrPortFrom(client.Addr(), client.Port())
		go func() {
			resp := s.Handler.HandleUDP(payload, clientAP, netip.AddrPort{})
			if len(resp) == 0 {
				return
			}
			_ = s.udp.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = s.udp.WriteToUDPAddrPort(resp, client)
		}()
	}
}

func (s *Server) serveTCP(ctx context.Context) {
	defer s.wg.Done()
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			if !s.closed.Load() && ctx.Err() == nil {
				s.logf("dns.listen tcp: %v", err)
			}
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			client := conn.RemoteAddr().(*net.TCPAddr)
			src, _ := netip.AddrFromSlice(client.IP)
			hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			s.Handler.HandleTCP(hctx, conn, netip.AddrPortFrom(src, uint16(client.Port)), netip.AddrPort{})
		}()
	}
}

// Close stops both listeners.
func (s *Server) Close() error {
	if s == nil || s.closed.Swap(true) {
		return nil
	}
	close(s.done)
	var errs []error
	if s.tcp != nil {
		if err := s.tcp.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if s.udp != nil {
		if err := s.udp.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	s.wg.Wait()
	return errors.Join(errs...)
}
