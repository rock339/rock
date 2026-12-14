//go:build linux

// Package netns creates the rock network namespace and the tproxy listeners.
// Every operation here needs CAP_NET_ADMIN (and CAP_SYS_ADMIN for the mount
// namespace); unit tests only exercise the command plan.
package netns

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	DefaultNS       = "rockns"
	DefaultHostVeth = "rock0"
	DefaultPeerVeth = "rock0peer"
	PolicyTable     = 2023
	Mark            = 0x8000000
)

type Runner func(name string, args ...string) error

type Setup struct {
	Runner   Runner
	NS       string
	HostVeth string
	PeerVeth string
	Port     uint16
}

func New(run Runner, port uint16) *Setup {
	return &Setup{Runner: run, NS: DefaultNS, HostVeth: DefaultHostVeth, PeerVeth: DefaultPeerVeth, Port: port}
}

// Plan returns the commands in execution order. IPv6 is best effort.
func (s *Setup) Plan() [][]string {
	ns := s.NS
	return [][]string{
		{"ip", "netns", "add", ns},
		{"ip", "link", "add", s.HostVeth, "type", "veth", "peer", "name", s.PeerVeth},
		{"ip", "link", "set", s.HostVeth, "up"},
		{"ip", "link", "set", s.PeerVeth, "netns", ns},
		{"ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"},
		{"ip", "netns", "exec", ns, "ip", "link", "set", s.PeerVeth, "up"},
		{"ip", "netns", "exec", ns, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1"},
		{"ip", "netns", "exec", ns, "ip", "rule", "add", "fwmark", fmt.Sprintf("0x%x/0x%x", Mark, Mark), "table", fmt.Sprint(PolicyTable)},
		{"ip", "netns", "exec", ns, "ip", "route", "add", "local", "default", "dev", "lo", "table", fmt.Sprint(PolicyTable)},
		{"ip", "netns", "exec", ns, "ip", "-6", "rule", "add", "fwmark", fmt.Sprintf("0x%x/0x%x", Mark, Mark), "table", fmt.Sprint(PolicyTable)},
		{"ip", "netns", "exec", ns, "ip", "-6", "route", "add", "local", "default", "dev", "lo", "table", fmt.Sprint(PolicyTable)},
	}
}

func (s *Setup) Up() error {
	if s.Runner == nil {
		return fmt.Errorf("netns: no command runner")
	}
	// Best effort: remove leftovers from a previous crash. A running instance
	// is not supported; startup is single-writer.
	_ = s.Runner("ip", "netns", "del", s.NS)
	_ = s.Runner("ip", "link", "del", s.HostVeth)
	for _, cmd := range s.Plan() {
		if err := s.Runner(cmd[0], cmd[1:]...); err != nil {
			if isIPv6(cmd) {
				continue // IPv6 may be disabled in the namespace
			}
			return fmt.Errorf("%v: %w", cmd, err)
		}
	}
	return nil
}

func isIPv6(cmd []string) bool {
	for _, a := range cmd {
		if a == "-6" {
			return true
		}
	}
	return false
}

func (s *Setup) Down() {
	if s.Runner == nil {
		return
	}
	_ = s.Runner("ip", "netns", "del", s.NS)
	_ = s.Runner("ip", "link", "del", s.HostVeth)
}

// With runs fn inside the named netns on a locked OS thread.
func (s *Setup) With(fn func() error) error {
	path := "/run/netns/" + s.NS
	nsFD, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open netns %s: %w", path, err)
	}
	defer unix.Close(nsFD)
	hostFD, err := unix.Open("/proc/self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(hostFD)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Setns(nsFD, unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("enter netns %s: %w", s.NS, err)
	}
	defer func() { _ = unix.Setns(hostFD, unix.CLONE_NEWNET) }()
	return fn()
}

func (s *Setup) HostVethIndex() (int, error) {
	ifi, err := net.InterfaceByName(s.HostVeth)
	if err != nil {
		return 0, fmt.Errorf("lookup %s: %w", s.HostVeth, err)
	}
	return ifi.Index, nil
}

func (s *Setup) PeerMAC() ([6]byte, error) {
	var mac [6]byte
	err := s.With(func() error {
		ifi, err := net.InterfaceByName(s.PeerVeth)
		if err != nil {
			return err
		}
		copy(mac[:], ifi.HardwareAddr)
		if len(ifi.HardwareAddr) != 6 {
			return fmt.Errorf("%s has no 6-byte MAC", s.PeerVeth)
		}
		return nil
	})
	return mac, err
}

// Listeners are created inside the namespace and returned to the daemon.
type Listeners struct {
	TCP4 *net.TCPListener
	TCP6 *net.TCPListener
	UDP  *net.UDPConn
}

func (s *Setup) ListenTProxy() (*Listeners, error) {
	var out Listeners
	err := s.With(func() error {
		lc := net.ListenConfig{Control: transparentControl}
		addr := fmt.Sprintf(":%d", s.Port)
		l4, err := lc.Listen(context.Background(), "tcp4", addr)
		if err != nil {
			return fmt.Errorf("tcp4 tproxy: %w", err)
		}
		out.TCP4 = l4.(*net.TCPListener)
		l6, err := lc.Listen(context.Background(), "tcp6", addr)
		if err == nil {
			out.TCP6 = l6.(*net.TCPListener)
		}
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			return fmt.Errorf("udp tproxy: %w", err)
		}
		out.UDP = pc.(*net.UDPConn)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListenTransparent creates a UDP socket inside the namespace. Used for the
// per-destination reply sockets of the UDP relay.
func (s *Setup) ListenTransparent(network, addr string) (*net.UDPConn, error) {
	var out *net.UDPConn
	err := s.With(func() error {
		lc := net.ListenConfig{Control: transparentControl}
		pc, err := lc.ListenPacket(context.Background(), network, addr)
		if err != nil {
			return err
		}
		out = pc.(*net.UDPConn)
		return nil
	})
	return out, err
}

func transparentControl(network, address string, c syscall.RawConn) error {
	var setErr error
	if err := c.Control(func(fd uintptr) {
		if e := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); e != nil {
			setErr = e
		}
		_ = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		if network == "udp" {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_V6ONLY, 0)
		}
	}); err != nil {
		return err
	}
	return setErr
}

// Close closes all listeners.
func (l *Listeners) Close() {
	if l == nil {
		return
	}
	if l.TCP4 != nil {
		l.TCP4.Close()
	}
	if l.TCP6 != nil {
		l.TCP6.Close()
	}
	if l.UDP != nil {
		l.UDP.Close()
	}
}

func execCommand(name string, args ...string) *exec.Cmd { return exec.Command(name, args...) }

// ExecRunner runs external commands (ip, sysctl).
func ExecRunner(name string, args ...string) error {
	cmd := execCommand(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}
