# rock

Transparent traffic splitter for Linux gateways and routers, built on tc/eBPF.
This repository currently contains **P0 + P1**:

- P0: config parser/validator, rule compiler, userspace evaluator, `rock doctor`,
  api-standardize subset (discovery/health/version), dual-slot manager.
- P1: tc ingress/egress eBPF program, connection state, LPM rule sets,
  direct/block forwarding, userspace loading and map programming.
- P2: rockns + veth, tproxy listeners, eBPF redirect/reply path, userspace
  TCP/UDP relay, direct/SOCKS5/SS2022 outbounds, groups (`fixed`/`select`).
- P3: DNS interception, cache/optimistic cache, request/response routing,
  realip domain bitmap (`DNS answer -> bitmap -> lookup by destination IP`),
  IPv6 TCP relay, stale `rockns` cleanup.
- P4: outbound health checks, `min`/`min_avg10`/`min_moving_avg` policies with
  tolerance, UDP TC=1 -> TCP retry, DoT/DoH interop tests, `rock dns query`.

Not implemented yet: fakeip, geosite/geoip data beyond `geoip:private`,
process-name/MAC/DSCP matching, IPv6 extension headers, TCP offload,
`dns.listen`.

## Build

```sh
go build ./...
make build            # -> bin/rock, bin/rockd
make test
```

A prebuilt `internal/datapath/bpf/rock_bpfel.o` is committed and embedded with
`go:embed`, so `make build` works without a compiler. Rebuild it after changing
`rock.c`:

```sh
sudo apt install clang libbpf-dev    # Debian
make ebpf
make test                            # includes TestEmbeddedObjectSpec
```

`internal/datapath/bpf/BUILDING.md` records how the committed object was built
(zig cc, libbpf 1.5 headers) and its sha256. Without an object the binary still
builds; `rock run` exits with `ErrObjectMissing` and `rock doctor` reports
`ebpf_object FAIL`.

## Use

```sh
./bin/rock validate -c examples/p1.conf
./bin/rock compile  -c examples/p1.conf --json
./bin/rock trace    -c examples/p1.conf --sip 192.168.1.10 --dip 1.1.1.1 --dport 23
./bin/rock doctor -c examples/p1.conf
./bin/rock validate -c examples/p2.conf
./bin/rock validate -c examples/p3.conf
./bin/rock dns query -c examples/p3.conf --name example.com --upstream doh
sudo ./bin/rock run -c examples/p3.conf
```

`rockd` is the daemon form and defaults to `/etc/rock/rock.conf`.

## Config (P1 subset)

```
version: 1
global {
  lan_interface: br-lan
  wan_interface: eth0
}
routing {
  dip(geoip:private) -> direct
  sip(10.0.0.0/8) && dport(80, 443) -> block
  fallback: direct
}
api {
  listen: 127.0.0.1:9527
  secret: 'change-me'
}
```

Rules are evaluated top to bottom. `direct` and `block` are built-in;
`domain()`, `pname()`, `mac()`, `dscp()` and `geosite:`/`geoip:` (except
`geoip:private`) are rejected in P1.

## API (P0 subset)

- `GET /api` - public discovery
- `GET /healthz` - public health
- `GET /api/v1/health`, `/version`, `/capabilities`, `/runtime` - bearer token

Errors use `{"error":{"code":...,"message":...}}`.

## Layout

```
cmd/rock, cmd/rockd          CLI and daemon entry points
internal/config              lexer, parser, schema, includes, validation
internal/compiler            rules -> match sets + LPM sets
internal/policy              userspace evaluator (trace/tests)
internal/datapath            object embedding, eBPF loader, memory backend
internal/datapath/bpf        rock.c, Makefile target `ebpf`
internal/ctrl                dual-slot publish/rollback manager
internal/doctor              kernel/BTF/capability/object checks
internal/api                 HTTP control plane
```

## Outbounds

`outbound` accepts `socks5://[user:pass@]host:port` and SIP022
`ss://BASE64URL(method:password)@host:port` with `2022-blake3-aes-128-gcm`,
`2022-blake3-aes-256-gcm` or `2022-blake3-chacha20-poly1305`. Legacy AEAD is
rejected. Groups support `fixed`, `select`, `random`; `min*` currently picks the
first member.

## Verification status

Unit tests, the CLI/API paths and `TestEmbeddedObjectSpec` (ELF/BTF parsing of
the real object) run in the development environment. Verifier load, TC
attachment and real forwarding require `CAP_BPF`/`CAP_NET_ADMIN`; `rock run`
currently stops at the first map create with `EPERM`, before `BPF_PROG_LOAD`.
See [docs/P1-VERIFY.md](docs/P1-VERIFY.md),
[docs/P2-VERIFY.md](docs/P2-VERIFY.md) and
[docs/P3-VERIFY.md](docs/P3-VERIFY.md) and
[docs/P4-VERIFY.md](docs/P4-VERIFY.md) for the exact commands and expected
results. The object itself does not use CO-RE, so it does not need kernel BTF;
`rock doctor` still fails on missing BTF by decision D3.

## License

GPL-3.0-only (decision D1).
