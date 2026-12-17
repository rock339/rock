//go:build !linux

package dns

import "syscall"

// markControl is a no-op outside Linux; SO_MARK only exists there.
func markControl(mark uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}
