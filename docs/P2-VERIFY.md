# P2 verification

P2 adds the proxy dataplane: rockns + veth, tproxy listeners, eBPF redirect and
reply path, userspace TCP/UDP relay, and the direct/SOCKS5/SS2022 outbounds.

## Executed (real output)

| Step | Command | Result |
|---|---|---|
| Build | `go build ./...` | PASS |
| Vet | `go vet ./...` | PASS |
| Unit tests | `go test ./...` | PASS, 11 packages, 68 tests |
| Object build | `zig cc -target bpfel-linux ...` | 92,256 bytes, sha256 `22909015...` |
| Object spec | `go test ./internal/datapath -run TestEmbeddedObjectSpec` | PASS: 6 maps + 4 tc programs, `rock_redirect_track` 32/32, `rock_listen_sock` value 4 |
| P2 config | `./bin/rock validate -c examples/p2.conf` | `ok: 3 rules, 5 match sets, 9 LPM prefixes, 1 LPM tries`; outbounds `direct=0 block=1 proxy=2 socks=3` |
| Outbound tests | `go test ./internal/outbound -v` | SOCKS5 CONNECT, username/password, UDP ASSOCIATE, SS2022 TCP round-trip, SS2022 UDP adapter all PASS |
| Relay tests | `go test ./internal/proxy -v` | TCP relay echo PASS; UDP flow relay (fake tproxy source) PASS; router group/block/fallback PASS |
| netns plan | `go test ./internal/netns -v` | command order, fail-fast, IPv6 best-effort PASS |
| run (this host) | `./bin/rock run -c examples/p2.conf` | exit 1: `mkdir /run/netns failed: Permission denied` |

## Not executed, and why

### 1. Namespace, tproxy and tc attachment

```
sudo ./bin/rock run -c examples/p2.conf
```

Needs `CAP_NET_ADMIN` + `CAP_SYS_ADMIN` + `CAP_BPF`. This container denies
`unshare`, `ip netns add`, veth creation and bpffs mounts. Expected on a
prepared host:

```
datapath: ready, generation 1, N match sets, ready (tproxy :12345)
```

Then, with the topology from `docs/P1-VERIFY.md`:

```
ip netns exec cli curl -sS http://<srv-ip>/
# dport 80/443 is routed to the proxy group; the server sees the SOCKS5
# server's source address, not the client's.
ip netns exec cli nc -z -w1 <srv-ip> 23   # blocked
```

Inspect the kernel state:

```
sudo bpftool map dump name rock_redirect_track
sudo bpftool map dump name rock_listen_sock
ip netns exec rockns ip rule show
ip netns exec rockns ss -lntup
```

### 2. Verifier

Still not reached. With the object embedded, `rock run` fails earlier at
`BPF_MAP_CREATE` (`EPERM`) because the container has no `CAP_BPF`; see
`docs/P1-VERIFY.md`. The P2 object adds four programs and two maps, all parsed
offline, but **no verifier result is claimed**.

### 3. SS2022 UDP end-to-end

The SS2022 UDP adapter (headroom, `WritePacket`, `ReadPacket`) is unit-tested
against a fake `NetPacketConn`, and SS2022 TCP is tested against a real
`sagernet/sing-shadowsocks` server in-process. A full UDP server loop was not
built because sing's server packet API requires a per-client `PacketConn`
adapter; that is test scaffolding, not product code.

### 4. IPv6 relay

TCP6 is published to the sockmap and the TCP4 relay listener serves IPv4.
A second TCP relay for TCP6 and IPv6 UDP reply sockets are not implemented in
P2; IPv6 flows that need the proxy are dropped by the missing listener
assignment. The eBPF redirect itself carries IPv6.

### 5. Performance

No pps/latency/RSS numbers. Nothing in P2 was benchmarked.

## P2 limitations

- One TCP relay listener (IPv4); IPv6 TCP proxying is P3.
- UDP reply sockets bind the original destination with `IP_TRANSPARENT`; this
  is implemented but only exercised through the fake source in tests.
- `min`/`min_moving_avg` group policies fall back to the first member; health
  checks arrive in P4.
- No DNS interception yet, so `domain()` rules are still rejected and
  `dial_mode: domain` has no effect.
- `block` members are rejected inside groups; use a routing rule instead.
- Reload swaps the datapath policy and the router artifact; it does not rebuild
  listeners or interfaces (restart-required).
- Startup does not clean a stale `rockns`/`rock0`; after a crash run
  `ip netns del rockns` and `ip link del rock0` manually.
- UDP reply sockets are created inside `rockns` via injected
  `Setup.ListenTransparent`; this path is compile-checked only.
