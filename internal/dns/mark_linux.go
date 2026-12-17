//go:build linux

package dns

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// markControl sets SO_MARK on rock's upstream DNS sockets so the WAN egress
// hook skips its own resolver queries.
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
