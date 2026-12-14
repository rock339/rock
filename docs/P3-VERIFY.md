# P3 verification

P3 adds DNS interception, cache/optimistic cache, request/response routing and
the realip bitmap path (`DNS answer -> domain bitmap -> lookup by destination
IP`). fakeip remains out of v1.

## Executed (real output)

| Step | Command | Result |
|---|---|---|
| Build/vet | `go build ./...`, `go vet ./...` | PASS |
| Unit tests | `go test ./...` | PASS, 13 packages, 77 tests |
| Object | `zig cc -target bpfel-linux ...` | 100,280 bytes, sha256 `56256bd3...` |
| Object spec | `go test ./internal/datapath -run TestEmbeddedObjectSpec` | PASS: 9 maps + 4 programs; `rock_domain_bitmap` key/value 20/128 |
| P3 config | `./bin/rock validate -c examples/p3.conf` | `ok: 1 rules, 2 match sets`; DNS upstreams `alidns(udp), googledns(tls)`; revision `ab22326a...` |
| Domain lowering | `go test ./internal/compiler` | `domain(suffix/keyword)` -> one `MatchDomainSet`, `DomainSet.RuleIndex=0`, patterns lowercased |
| Domain matcher | `go test ./internal/domain` | suffix label alignment, keyword, full, regex bitmap tests PASS |
| DNS handler | `go test ./internal/dns` | query -> A answer; second query served from cache after the upstream was shut down; TTL 30/60; stale within optimistic window; projected bitmap bit 0 for `www.example.com` |
| DNS routing | `go test ./internal/dns -run TestRouting` | qname suffix, qtype https -> reject, fallback |
| Relay DNS | `go test ./internal/proxy -run TestRelayDNSIntercept` | UDP dst:53 and TCP dst:53 bypass the proxy resolver and go to the DNS handler |
| IPv6 TCP relay | `go test ./internal/proxy -run TestRelayTCP6` | TCP6 listener forwards to the echo target |
| netns cleanup | `go test ./internal/netns` | pre-clean (`ip netns del`, `ip link del`) runs before create; fail-fast preserved |
| run (this host) | `./bin/rock run -c examples/p3.conf` | exit 1: `network namespace: [ip netns add rockns]: mkdir /run/netns failed: Permission denied` |

## Not executed, and why

### 1. Verifier, tc/tproxy, real DNS interception

`ip netns add` is denied in this container (no `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`),
so `rock run` stops at namespace creation before any map or program load. The
P2/P1 verifier blocker (`BPF_MAP_CREATE: EPERM`, no `CAP_BPF`) remains once the
namespace step is passed.

On a privileged host:

```
sudo ./bin/rock doctor -c examples/p3.conf     # all PASS
sudo ./bin/rock run -c examples/p3.conf
# client:
dig @<gateway> www.example.com
sudo bpftool map dump name rock_domain_bitmap
```

Expected: DNS answers pass through rock, `rock_domain_bitmap` contains an entry
for the answer IP with bit 0 set, and a subsequent TCP connection to that IP is
matched by `domain(suffix: example.com)` and sent to the proxy group.

### 2. DoT / DoH upstreams

Only the UDP upstream is covered by tests (local in-process server). `tls://`
and `https://` construct a client and are compile-checked but were not tested
against real servers; there is no outbound network in the test suite.

### 3. `dns.listen`

Not implemented. P3 relies exclusively on interception (dport 53 redirected to
tproxy and handed to the DNS handler). `dns.listen` in the config is currently
ignored; document/handle it in P5.

### 4. geosite and pname

`qname(geosite:...)` and `pname(...)` are still rejected. GEOSITE data arrives
with the geodata work; `pname` needs the cgroup process tracking from P2's
deferred items. The P3 example therefore has no `pname` loop guard: rock's own
upstream queries carry `SO_MARK` and are skipped by the WAN egress hook.

### 5. Performance

No pps/latency/RSS numbers. Nothing in P3 was benchmarked.

## P3 limitations

- fakeip is not implemented (decision D2).
- DNS cache is not persisted; a restart starts cold.
- Reload re-projects the DNS cache bitmaps and rebuilds the matcher, but DNS
  upstream/routing changes are restart-required.
- IPv6 UDP interception depends on the dual-stack tproxy socket; the path is
  compile-checked, not exercised.
- Truncated upstream responses are retried over TCP only for `tcp+udp`; plain
  `udp` returns the truncated answer.
- No EDNS Client Subnet, no DNS-over-QUIC.
