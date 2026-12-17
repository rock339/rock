# Changelog

All notable changes to rock are documented here. The project uses
`MAJOR.MINOR.PATCH` with a `-N` Debian revision.

## [Unreleased]

### Added

- Outbounds: reload now applies outbound and group changes in place. Each
  configuration generation is an immutable `proxy.Runtime` published with
  `atomic.Pointer`; flow resolution, group selection and health checks read
  the current generation without locking. Probe health and the `select`
  member follow the generation when a group keeps the same members, and a
  retired generation keeps its dialers open until its flows end (or the 30s
  grace expires) instead of being cut.
- Datapath: identical LPM and domain sets are interned at compile time and
  addressed by a fact id (`pkg/ebpfabi.FactID`, `MatchSet.Value[0:4]`).
  `struct route_ctx` caches LPM hits and misses per fact plus the domain
  bitmap, so `evaluate()` performs at most one trie lookup and one bitmap
  lookup per fact and packet. `rock compile` prints the fact counts.
- Benchmark `BenchmarkEvaluateSharedLPM`: 200 rules sharing one LPM set drop
  from ~9.2us to ~1.8us per evaluation in the userspace mirror of the loop.
- DNS: `dns.upstream.<name>.via` sends DoT/DoH (`tcp://`, `tls://`, `https://`)
  through a configured outbound or group, and `dns.bootstrap` is the direct,
  IP-literal resolver used for proxied upstream host names. `rock validate`
  rejects `via` on UDP upstreams, undefined outbounds, a bootstrap that is not
  direct, and any upstream or bootstrap server that points at `dns.listen`
  (self-query loop). `rock dns query` and `rock run --api-only` build the
  outbound router needed by `via`.
- Example config `examples/dns-via.conf`.

### Fixed

- `policy.EvaluateNamed` resolved outbound id 0 to `direct` or `must_direct`
  depending on map iteration order, which made `rock trace` and
  `POST /api/v1/routing/trace` flaky.

## [0.1.0] - 2026-12-15

### Added

- eBPF datapath: tc ingress/egress programs, `rockns` + veth isolation,
  tproxy redirect/reply, connection state and dual-slot policy publishing.
- Routing: destination/source IP sets, port ranges, L4 protocol, IP version,
  fallback and `direct`/`block` outbounds with userspace `rock trace`.
- DNS: transparent interception, request/response routing, optimistic cache
  and TTL rewrite, realip domain bitmap (`answer -> bitmap -> dst IP lookup`),
  UDP truncation retry over TCP, DoT/DoH/Do53 upstreams and `dns.listen`
  (UDP+TCP) for dnsmasq/systemd-resolved upstream mode.
- Outbounds: direct, SOCKS5 and Shadowsocks 2022 (`2022-blake3-*`), health
  checks, and `fixed`/`select`/`random`/`min`/`min_avg10`/`min_moving_avg`
  group policies with tolerance.
- Control plane: SQLite store (accounts, sessions, audit, settings, API
  tokens), argon2id passwords, first-run administrator setup, login lockout,
  one-time recovery codes, session revocation, config sources with `If-Match`,
  OpenAPI 3.0 document, SSE events/logs/DNS, and cursor pagination.
- Web console: Vue 3 single-page UI embedded in the binary, `--ds-*` design
  tokens, 44px hit targets, tabular numerals, no third-party UI library.
- Packaging: Debian `.deb` (systemd unit, sysctl, `/etc/rock/config.conf`),
  OpenWrt 24.10 package recipe (`rock` + separate `rock-ui`, procd init),
  cross-build and release targets, `noui` builds.
- Documentation: design, per-stage verification notes, OpenAPI, release notes
  and AI development boundaries.

### Known limitations

- fakeip is not part of v1 (realip is the default).
- `geosite:`/`geoip:` beyond `geoip:private`, `pname()`, `mac()` and `dscp()`
  are not implemented.
- Connection table and flow sampling endpoints return
  `capability_not_supported` until the datapath exposes them.
- OpenWrt mips/mipsel targets are not buildable because the pure-Go SQLite
  driver has no mips backend; aarch64 and x86_64 are supported.
- OpenWrt official kernels usually ship without BTF; `rock doctor` will refuse
  to start until the kernel is rebuilt with `CONFIG_DEBUG_INFO_BTF=y`.
- Performance numbers (pps/latency/RSS) have not been published for 0.1.0.

[0.1.0]: https://github.com/rockproxy/rock/releases/tag/v0.1.0
