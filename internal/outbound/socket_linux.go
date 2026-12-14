//go:build linux

package outbound

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func markControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if mark == 0 {
			return nil
		}
		var setErr error
		if err := c.Control(func(fd uintptr) {
			setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		return setErr
	}
}

func baseDialer(mark uint32) *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Control: markControl(mark)}
}
