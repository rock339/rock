package datapath

// New returns the kernel backend. Loading fails with ErrObjectMissing when the
// repository or installation has no compiled object.
func New() Backend { return NewEBPF() }
