# P4 verification

P4 adds outbound health checks and real `min*` group policies, retries
truncated plain-UDP DNS answers over TCP, and covers DoT/DoH with real TLS
servers in-process.

## Executed (real output)

| Step | Command | Result |
|---|---|---|
| Build/vet | `go build ./...`, `go vet ./...` | PASS |
| Unit tests | `go test ./...` | PASS, 13 packages, 90 tests |
| Group policies | `go test ./internal/outbound -run TestMin` etc. | `min`, `min_avg10`, `min_moving_avg`, tolerance hysteresis, dead-member exclusion, all-dead, unknown-before-probe, fixed/select/random PASS |
| Health checker | `go test ./internal/outbound -run TestProbe` | TCP HEAD via dialer PASS; closed port fails; UDP DNS probe PASS; periodic `Run` reports PASS |
| UDP TC=1 -> TCP | `go test ./internal/dns -run TestUDPTruncatedRetriesTCP` | UDP server replies TC=1, client retries over TCP and gets the full A answer |
| DoT | `go test ./internal/dns -run TestDoT` | real TLS handshake to an in-process DoT server, A answer received |
| DoH | `go test ./internal/dns -run TestDoH` | real HTTPS POST to an in-process DoH server, A answer received |
| P3 config | `./bin/rock validate -c examples/p3.conf` | PASS with `alidns`, `googledns`, `doh` upstreams |

## Real-upstream CLI attempts (executed, blocked by sandbox egress)

```
$ ./bin/rock dns query -c examples/p3.conf --name example.com --upstream alidns --timeout 6s
query example.com via alidns: read udp 10.51.15.113:48615->223.5.5.5:53: i/o timeout

$ ./bin/rock dns query -c examples/p3.conf --name example.com --upstream googledns --timeout 6s
query example.com via googledns: dial tcp 8.8.4.4:853: i/o timeout

$ ./bin/rock dns query -c examples/p3.conf --name example.com --upstream doh --timeout 15s
query example.com via doh: Post "https://dns.google:443/dns-query": EOF
```

The container blocks UDP/53, TCP/853 and CONNECT to that DoH endpoint, so these
are **not** successful upstream results. On a host with egress the same three
commands are the executable interop check; the in-process DoT/DoH tests above
already exercise the full TLS and wire-format paths.

## Group policy semantics (implemented)

| Policy | Selection |
|---|---|
| `fixed` | member 0, no health check |
| `select` | runtime index, no health check |
| `random` | uniform among alive members |
| `min` | lowest last probe latency |
| `min_avg10` | lowest average of the last (up to) 10 probes |
| `min_moving_avg` | lowest EMA, `0.7*old + 0.3*new` |

- A member is marked dead after 3 consecutive probe failures; one success
  revives it.
- `check_tolerance` (default 50 ms) keeps the previous member unless the new
  best is better by more than the tolerance.
- Before the first probe a member is alive-but-unknown; `min*` uses it only if
  no member has a latency yet.
- All members dead -> `ErrNoMember` (the connection fails instead of silently
  using a dead node).

Config: `global.tcp_check_url`, `tcp_check_http_method`, `udp_check_dns`,
`check_interval`, `check_tolerance`. Defaults: HEAD to
`http://cp.cloudflare.com`, 30s interval, 50ms tolerance, no UDP probe.

## Not executed, and why

1. **Health probes through real proxy nodes**: requires a reachable SOCKS5 /
   SS2022 server and egress; only direct and in-process fakes were probed.
2. **Verifier/tc/tproxy**: still blocked by missing capabilities; see
   P1/P2/P3-VERIFY.
3. **Performance**: no pps/latency/RSS numbers.
4. **DoT/DoH certificate validation against public CAs**: local tests use a
   self-signed certificate with `WithInsecureTLS`; default verification against
   public DNS servers is unverified in this sandbox.

## P4 limitations

- Probes are TCP-first; `udp_check_dns` is used only when no TCP URL is set in
  the checker invocation (the dataplane passes both, so TCP wins). Per-network
  (TCP4/TCP6/DNS-UDP/data-UDP) health dimensions are still collapsed into one.
- No latency-weighted load balancing; policies pick one member per connection.
- Health state is per-process and not persisted across restarts.
- Probe traffic through the proxy uses rock's own `SO_MARK`, so it bypasses the
  WAN egress hook as intended.
- Reload swaps policy and DNS matching but does not rebuild the checker; changes
  to check targets/interval/tolerance require a restart.
