# Building `rock_bpfel.o`

The committed object is a convenience artifact: it lets the Go binary embed a
real datapath even on machines without clang. Rebuild it whenever `rock.c`
changes.

## Recommended toolchain (production)

Debian 13:

```sh
sudo apt install clang llvm libbpf-dev
make ebpf
```

`make ebpf` runs:

```sh
clang -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 \
      -I/usr/include -I/usr/include/$(uname -m)-linux-gnu \
      -c internal/datapath/bpf/rock.c -o internal/datapath/bpf/rock_bpfel.o
```

## Toolchain used for the committed object

The task environment had no clang and no `libbpf-dev`; Debian's mirror was
unreachable at usable speed. The object was produced with:

- `zig cc` 0.16.0 (LLVM-based C frontend), target `bpfel-linux`
- libbpf **v1.5.0** headers (`src/bpf_helpers.h`, `bpf_helper_defs.h`,
  `bpf_endian.h`)
- Linux UAPI headers bundled with Zig 0.16
  (`lib/libc/include/any-linux-any`), plus an `asm/` shim that maps
  `asm/types.h`, `asm/posix_types.h`, `asm/int-ll64.h`, `asm/bitsperlong.h`,
  `asm/errno.h` to their `asm-generic` counterparts and `asm/byteorder.h` to
  `linux/byteorder/little_endian.h`

Command (paths abbreviated):

```sh
zig cc -target bpfel-linux -O2 -g -Wall -Werror \
       -I<shim> -I<zig-uapi> \
       -c internal/datapath/bpf/rock.c \
       -o internal/datapath/bpf/rock_bpfel.o
```

Committed object:

```
sha256  56256bd36ea0ddc3bc07a699bf011d351dddc335fe646fe48b09d617fcf1e859
size    100280 bytes
```

`go test ./internal/datapath -run TestEmbeddedObjectSpec` parses the object with
cilium/ebpf and asserts the map types, the inner LPM trie and the two programs.
That test is the ABI gate: if a struct layout or map definition changes without
updating `pkg/ebpfabi` and this object, it fails.

## Notes

- The object uses BTF map definitions (needed for map-in-map) but **no CO-RE**:
  there is no `vmlinux.h` and no kernel BTF dependency. A kernel without
  `/sys/kernel/btf/vmlinux` can load it. `rock doctor` still fails on missing
  BTF by decision D3, to keep one supported platform contract.
- At load time cilium/ebpf failed with `EPERM` on map creation in the development
  container (no `CAP_BPF`), before the verifier ran. The verifier is therefore
  still unverified; see `docs/P1-VERIFY.md`.
- `rock_lpm_key_proto` exists only to force BTF emission of the inner map key;
  without it Zig/LLVM pruned the definition and cilium/ebpf rejected the inner
  map as `type *btf.Fwd`.
