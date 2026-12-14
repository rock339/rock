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
| Run without object | `./bin/rock run -c examples/p1.conf` | exit 1: `ErrObjectMissing` with `make ebpf` hint |
| Vet | `go vet ./...` | PASS |
| Reload (api-only) | `kill -HUP <rockd>` | log: `reload: api-only mode, no policy to publish`; SIGTERM exits 0 |
| Bad config | `rock validate -c examples/bad.conf` | exit 1 with `3:3: expected "key: value"` |
| Unimplemented rule | `rock validate -c examples/full.conf` | exit 1 with `domain() is not part of P1` |
| API discovery | `rockd --api-only` + `curl /api` | 200, `api=rock` |
| API auth | `curl /api/v1/health` (no token) | 401 `authentication_required` |
| API auth | `curl -H 'Authorization: Bearer test-token' ...` | 200 `{"status":"ok"}` |

## Not executed, and why

### 1. eBPF object compilation

```
make ebpf
```

Requires clang with the BPF target and `libbpf-dev`. The container had no
compiler. `apt-get install clang libbpf-dev` was attempted through the sandbox
HTTP proxy against `deb.debian.org`; measured throughput was about **2.5 kB/s**
(`libclang-cpp19`, 13.2 MB, took over 15 minutes; `libasan8`, 2.7 MB, was still
incomplete after another 10 minutes). The install was stopped after roughly 40
minutes because LLVM's remaining libraries would have taken hours. This is a
**blocker**, not a passing check. No `rock_bpfel.o` is committed; the Go tree
builds and all P0 logic runs without it.

`go test -race` could not run either: the container has `CGO_ENABLED=0` and no
C compiler, and `-race` requires cgo.

Expected on a prepared host:

```
clang -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 -c rock.c -o rock_bpfel.o
built internal/datapath/bpf/rock_bpfel.o
```

### 2. Verifier / program load

```
sudo ./bin/rock doctor            # must be all PASS
sudo ./bin/rock run -c examples/p1.conf
```

Requires `CAP_BPF` + `CAP_NET_ADMIN`, a kernel >= 5.17 (TCX >= 6.6), and the
object. In this container `CapEff=0x0` for the relevant bits, so the program
cannot be loaded. `rock doctor` proves the rejection path.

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
