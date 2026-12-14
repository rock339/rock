# P1 datapath object

`rock.c` is compiled to `rock_bpfel.o` by `make ebpf` and embedded into the Go
binary with `go:embed all:bpf`.

Requirements:

- clang with the BPF target
- libbpf headers (`bpf/bpf_helpers.h`), Debian package `libbpf-dev`
- no kernel BTF or `vmlinux.h` is needed: the program does not use CO-RE and
  only touches UAPI structures plus its own map value types

Without the object the binary still builds and runs; `rock doctor` reports
`ebpf_object FAIL` and `rock run` exits with `ErrObjectMissing`.

The object is little-endian (`bpfel`). Big-endian targets are out of scope for
P1; see docs/P1-VERIFY.md.
