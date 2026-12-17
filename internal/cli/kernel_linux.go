package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

var (
	procSysRoot   = "/proc/sys"
	thpEnabled    = "/sys/kernel/mm/transparent_hugepage/enabled"
	kernelSysctls = []struct {
		name  string
		value string
	}{
		{"net/ipv4/ip_forward", "1\n"},
		{"net/ipv6/conf/all/forwarding", "1\n"},
		{"net/ipv4/conf/all/send_redirects", "0\n"},
		{"net/ipv4/conf/default/send_redirects", "0\n"},
	}
)

// applyKernelParameters applies the gateway sysctls documented in
// debian/90-rock.conf. It returns the first error, if any.
func applyKernelParameters() error {
	var firstErr error
	for _, s := range kernelSysctls {
		if err := os.WriteFile(filepath.Join(procSysRoot, s.name), []byte(s.value), 0o644); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", s.name, err)
		}
	}
	return firstErr
}

// disableTHP switches transparent huge pages to "never" when the kernel
// exposes the knob. A kernel without THP support is treated as a no-op.
func disableTHP() error {
	if err := os.WriteFile(thpEnabled, []byte("never\n"), 0o644); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return nil
}
