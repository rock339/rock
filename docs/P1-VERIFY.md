# P1 verification

This file records what was actually executed in the development environment
and what remains unverified, with the exact commands and expected results.

## Environment used for P0/P1 development

```
Debian GNU/Linux 13 (trixie)
Linux 6.18.5
uid=1000 (sudo available, but the container has no CAP_BPF/CAP_NET_ADMIN/CAP_SYS_ADMIN)
/sys/kernel/btf/vmlinux: absent
clang/bpftool: absent at the start of the task
```

## Executed (real output)

| Step | Command | Result |
|---|---|---|
| Build | `go build ./...` | PASS |
| Unit tests | `go test ./...` | PASS (see CI log; 8 packages) |
| Validate | `./bin/rock validate -c examples/p1.conf` | `ok: 4 rules, 7 match sets, 11 LPM prefixes, 3 LPM tries` |
| Compile | `./bin/rock compile -c examples/p1.conf --json` | JSON artifact with hash |
| Trace direct | `./bin/rock trace ... --dip 10.1.2.3 --dport 443` | `direct via match set 0` |
| Trace block | `./bin/rock trace ... --dip 1.1.1.1 --dport 23` | `block via match set 3` |
| Doctor (this host) | `./bin/rock doctor` | exit 1: BTF, cap_bpf, cap_net_admin, ebpf_object FAIL; cap_sys_admin WARN |
| Object build | `zig cc -target bpfel-linux ...` | 69008-byte `rock_bpfel.o`, sha256 `ce7594...` |
| Object spec | `go test ./internal/datapath -run TestEmbeddedObjectSpec` | PASS: maps, inner LPM trie and both tc programs parse |
| Run with object | `./bin/rock run -c examples/p1.conf` | exit 1: `map create: operation not permitted`, before the verifier |
| Vet | `go vet ./...` | PASS |
| Reload (api-only) | `kill -HUP <rockd>` | log: `reload: api-only mode, no policy to publish`; SIGTERM exits 0 |
| Bad config | `rock validate -c examples/bad.conf` | exit 1 with `3:3: expected "key: value"` |
| Unimplemented rule | `rock validate -c examples/full.conf` | rejected in P1; domain rules are supported from P3 |
| API discovery | `rockd --api-only` + `curl /api` | 200, `api=rock` |
| API auth | `curl /api/v1/health` (no token) | 401 `authentication_required` |
| API auth | `curl -H 'Authorization: Bearer test-token' ...` | 200 `{"status":"ok"}` |

## Not executed, and why

### 1. eBPF object compilation

`make ebpf` (clang + libbpf-dev) is the supported path. The container had no
compiler, and `apt-get install clang libbpf-dev` through the sandbox proxy ran at
about **2.5 kB/s** (13.2 MB `libclang-cpp19` took over 15 minutes), so it was
stopped. To avoid leaving P1 without an object, `rock_bpfel.o` was produced with
`zig cc` 0.16 (LLVM) and the libbpf v1.5.0 headers; exact paths and versions are
in `internal/datapath/bpf/BUILDING.md`. The object is committed (sha256
`ce759478...`), and `TestEmbeddedObjectSpec` parses it with cilium/ebpf.

This does **not** prove the verifier accepts the program. It proves the ELF,
BTF map definitions, LPM-in-map template and program sections are well formed.

`go test -race` could not run either: the container has `CGO_ENABLED=0` and no
C compiler, and `-race` requires cgo.

Expected on a prepared host:

```
clang -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 -c rock.c -o rock_bpfel.o
built internal/datapath/bpf/rock_bpfel.o
```

### 2. Verifier / program load (blocked before the verifier)

```
sudo ./bin/rock doctor            # must be all PASS
sudo ./bin/rock run -c examples/p1.conf
```

Requires `CAP_BPF` + `CAP_NET_ADMIN`, a kernel >= 5.17 (TCX >= 6.6), and the
object. In this container `CapEff=0x0` for the relevant bits. With the embedded
object present, `rock run` now fails at the first `BPF_MAP_CREATE`:

```
datapath: load eBPF collection: map rock_lpm: inner map: map create:
operation not permitted (MEMLOCK may be too low, consider rlimit.RemoveMemlock)
```

The failure happens before `BPF_PROG_LOAD`, so the **verifier is still
unverified**. `rock doctor` reports `ebpf_object PASS` and `cap_bpf`,
`cap_net_admin`, `btf` FAIL.

Expected on success:

```
datapath: loaded, generation 1, N match sets
rock 0.1.0-p0: api on http://127.0.0.1:9527 (datapath ready)
```

### 3. TC attachment and real forwarding

```
sudo go test -tags integration ./test/integration -run TestLoadProgramAndAttach -v
```

The test skips with an explicit reason when not root, without BTF, without the
object, or when `ip link add ... type veth` is denied. It loads the object,
programs a fallback rule, publishes slot 1, attaches ingress to a veth, and
checks the active slot.

Packet-level forwarding (client -> gateway -> server) additionally needs:

```
ip netns add cli
ip netns add srv
ip link add cli0 type veth peer name gw0
ip link add gw1 type veth peer name srv0
ip link set cli0 netns cli
ip link set srv0 netns srv
# addresses, routes, then:
sudo ./bin/rock run -c /etc/rock/p1.conf
# from cli:
ip netns exec cli curl -sS http://<srv-ip>/
# expect: direct traffic keeps the original source address (no SNAT),
#         dport 23 is dropped, /api/v1/runtime reports the counters
```

This was **not executed** here because netns and veth creation are denied
(`unshare: Operation not permitted`, `RTNETLINK answers: Operation not permitted`).

### 4. Performance

No pps/latency/RSS numbers are claimed. The benchmark harness and targets live
in the design document (section 5.4) and will be filled in P7.

## P1 limitations

- No tproxy redirect: a non-direct/block outbound is forwarded and counted as
  `proxy_passthrough`, not proxied.
- No DNS interception, no domain bitmap, no fakeip.
- `domain()`, `pname()`, `mac()`, `dscp()` are rejected by the compiler.
- IPv6 extension headers are passed through unparsed.
- Bridges are attached as-is; member-port expansion is not implemented.
- No TCP state machine; entries expire only through the janitor TTL.
- `conn_state` overflow is counted, not back-pressured.
