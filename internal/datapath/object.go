package datapath

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

//go:embed all:bpf
var bpfFS embed.FS

// ObjectName is the little-endian BPF object produced by `make ebpf`.
const ObjectName = "bpf/rock_bpfel.o"

// ErrObjectMissing means the repository was built without `make ebpf`, or the
// installation is missing /usr/lib/rock/rock_bpfel.o.
var ErrObjectMissing = errors.New("eBPF object not found: run `make ebpf` (requires clang and libbpf headers) or install /usr/lib/rock/rock_bpfel.o")

// ErrUnavailable means the backend cannot operate in this environment.
var ErrUnavailable = errors.New("datapath unavailable")

// HasEmbeddedObject reports whether the binary was built with an object.
func HasEmbeddedObject() bool {
	_, err := fs.Stat(bpfFS, ObjectName)
	return err == nil
}

// ObjectBytes returns the object from an explicit path when set, otherwise
// from the embedded filesystem.
func ObjectBytes(explicitPath string) ([]byte, error) {
	if explicitPath != "" {
		b, err := os.ReadFile(explicitPath)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, fmt.Errorf("%w (looked at %s)", ErrObjectMissing, explicitPath)
			}
			return nil, err
		}
		return b, nil
	}
	b, err := bpfFS.ReadFile(ObjectName)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w (embedded %s)", ErrObjectMissing, ObjectName)
		}
		return nil, err
	}
	return b, nil
}
