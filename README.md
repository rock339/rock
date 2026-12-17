# rock

Transparent traffic splitter for Linux gateways and routers, built on tc/eBPF.
rock redirects traffic, decides by destination IP / domain bitmap / port, and
relays it through direct, SOCKS5 or Shadowsocks 2022 outbounds. DNS is split by
request and response rules; realip is the v1 default (fakeip is out of scope).

The repository contains P0-P6:

- P0/P1: config parser, rule compiler, userspace evaluator, `rock doctor`,
  tc ingress/egress eBPF datapath, connection state, LPM match sets.
- P2: `rockns` + veth, tproxy listeners, TCP/UDP relay and outbound groups.
- P3: DNS interception, cache, request/response routing, realip domain bitmap,
  IPv6 TCP relay, stale namespace cleanup.
- P4: outbound health checks, `min*` policies, UDP TC=1 -> TCP retry,
  DoT/DoH interop tests.
- P5: SQLite accounts/sessions/audit/settings/tokens, full v1 REST API,
  SSE and the embedded Vue 3 console, plus `dns.listen` (UDP+TCP).
- P6: Debian and OpenWrt 24.10 packaging, systemd/procd, release docs.

Not implemented: fakeip, `geosite:`/`geoip:` beyond `geoip:private`, `pname()`,
`mac()`, `dscp()`, IPv6 extension headers, TCP offload, connection table/flow
sampling in the API, LuCI.

## Requirements

| Platform | Kernel | BTF | Package |
|---|---|---|---|
| Debian 13 (amd64/arm64) | 6.12 | present in official kernels | `.deb` |
| OpenWrt 24.10 aarch64/x86_64 | 6.6 | **must be enabled** (`CONFIG_DEBUG_INFO_BTF=y`) | `.ipk` |
| OpenWrt 24.10 mips/mipsel | - | - | not buildable (SQLite driver) |
| OpenWrt 25.12 (apk) | - | - | not covered by 0.1.0 |

The datapath also needs `CONFIG_BPF_SYSCALL`, `CONFIG_NET_CLS_BPF`,
`CONFIG_NET_SCH_INGRESS` and `CONFIG_NET_SCHED`. `rock doctor` is a hard gate
for BTF by decision D3. Kernel >= 5.17 is required (`bpf_loop`).

## Install on Debian 13

```sh
sudo apt install ./rock_0.1.0-1_amd64.deb
sudo rock doctor -c /etc/rock/config.conf
sudoedit /etc/rock/config.conf      # set lan_interface / wan_interface
sudo systemctl restart rock
systemctl status rock
```

The package ships one binary (`/usr/bin/rock`), the systemd unit, the conffiles
`/etc/rock/config.conf` and `/etc/sysctl.d/90-rock.conf`, and documentation.
Accounts and settings are stored in `/var/lib/rock/rock.db` (0700).

The API/console listen on `127.0.0.1:9527` by default. From another machine:

```sh
ssh -L 9527:127.0.0.1:9527 root@gateway
# open http://127.0.0.1:9527/ui/
```

The first visit creates the administrator and prints a one-time recovery code.
Store it; it is the only offline password-reset path. To expose the API on the
LAN, set `api.listen` and `api.secret`, put it behind a TLS reverse proxy, and
add the corresponding firewall input rule.

## Install on OpenWrt 24.10

Use an aarch64 or x86_64 target with a BTF-enabled kernel. Build the packages
with an SDK (see below), then:

```sh
opkg install rock_0.1.0-r1_aarch64_generic.ipk
opkg install rock-ui_0.1.0-r1_aarch64_generic.ipk   # optional console
rock doctor -c /etc/rock/config.conf
/etc/init.d/rock enable
/etc/init.d/rock start
logread -e rock
```

`rock` is built with `-tags noui`; `rock-ui` installs `/usr/share/rock/ui` and
the init script starts `rock --ui-dir /usr/share/rock/ui`. Without `rock-ui`,
the API works and `/ui/` returns `capability_not_supported`.

State lives in `/etc/rock/state` (flash, survives reboot/sysupgrade). The
default config uses `br-lan` and `wan`; adjust it if your WAN is `pppoe-wan`
or similar and restart the service.

### dnsmasq and fw4

Recommended upstream mode keeps dnsmasq authoritative for DHCP/local names:

```sh
uci set rock-conf=rock          # optional; edit /etc/rock/config.conf directly
# in /etc/rock/config.conf: dns { listen: 127.0.0.1:5353 ... }
uci add_list dhcp.@dnsmasq[0].server='127.0.0.1#5353'
uci commit dhcp
/etc/init.d/dnsmasq restart
/etc/init.d/rock restart
```

fw4 notes (must be verified on the device):

- Disable software and hardware flow offloading; both bypass tc:
  `uci set firewall.@defaults[0].flow_offloading='0'`,
  `uci set firewall.@defaults[0].flow_offloading_hw='0'`.
- rock does not add host nftables/tproxy rules; the tproxy sockets live in
  `rockns`. Keep the default established/related forwarding.
- If LAN clients use rock as DNS or you expose the console, add an input rule
  for that port; loopback/SSH-tunnel access needs no rule.
- Keep a `must_direct` path for the local resolver's own upstream queries to
  avoid a dnsmasq -> rock -> dnsmasq loop.

## Minimal working config

```conf
version: 1

global {
  tproxy_port: 12345
  lan_interface: br-lan
  wan_interface: wan
  log_level: info
  dial_mode: domain
}

outbound {
  proxy: 'socks5://192.0.2.10:1080'
}

dns {
  # Optional: the direct resolver used for proxied upstream host names.
  bootstrap: 'udp://223.5.5.5'
  upstream {
    cloudflare: 'tls://1.1.1.1:853'
    # DoT/DoH can be dialed through an outbound (via: <outbound or group>).
    secure {
      url: 'tls://dns.google:853'
      via: proxy
    }
  }
  routing {
    request {
      fallback: cloudflare
    }
  }
}

routing {
  domain(suffix: example.com) -> proxy
  dip(geoip:private) -> direct
  fallback: direct
}

api {
  listen: 127.0.0.1:9527
  ui: true
  config_write: false
}
```

Validate before restarting:

```sh
sudo rock validate -c /etc/rock/config.conf
sudo rock compile  -c /etc/rock/config.conf --json | head
sudo rock trace    -c /etc/rock/config.conf --sip 192.168.1.10 --dip 1.1.1.1 --dport 443
sudo systemctl reload rock        # SIGHUP: apply policy, keep listeners
```

`reload` rejects `api.listen`, `api.secret`, `api.ui`, `api.config_write`,
`global.tproxy_port`, the interface/`so_mark`/`conn_state_size` globals,
`dns.listen` and `dns.cache` changes; those need a restart. Outbound, group,
routing and `dns.upstream` (including `via`) changes are applied in place: the
new generation replaces the old one atomically and in-flight flows finish on
the generation they started on. `rock validate` catches bad rules, DNS upstream
URLs and missing references before the service is touched.

## Common failures

| Symptom | Cause / fix |
|---|---|
| `doctor` fails `btf` | No `/sys/kernel/btf/vmlinux`. Rebuild the kernel with `CONFIG_DEBUG_INFO_BTF=y` (OpenWrt official images usually lack it). |
| `ip netns add` or `create map: operation not permitted` | Missing `CAP_BPF`/`CAP_NET_ADMIN`/`CAP_SYS_ADMIN`; run as root or with the unit's ambient capabilities. |
| `lan_interface "br-lan": no such device` | Wrong interface names; check `ip -br link` and update the config. |
| Service starts but nothing is proxied | No `lan_interface`/`wan_interface`, or traffic does not pass the gateway; check `rock doctor` and `rock trace`. |
| DNS loop / high CPU | Resolver's own upstream queries are being intercepted; keep a `must_direct` rule for the resolver, or use `dns.listen` upstream mode. |
| `dns.listen` answers SERVFAIL | Explicit listeners have no original destination; set `dns.routing.request` fallback to a named upstream instead of `asis`. |
| UI returns 501 | Built with `-tags noui`/`--no-ui`, or OpenWrt `rock-ui` is not installed. |
| `401 authentication_required` + `setup_required` | Open `/ui/` from loopback/private network to create the first administrator; setup is refused after that. |
| API port 9527 busy | Change `api.listen` (requires restart) or stop the conflicting service. |
| OpenWrt forwarding is inconsistent | `flow_offloading` is still on; disable it in fw4. |
| 16 MB flash too small | Install only `rock` (no `rock-ui`), lower `conn_state_size`, and avoid geo datasets. |
| `GOARCH=mipsle` build fails in modernc.org/libc | mips is not supported by the pure-Go SQLite store; use aarch64/x86_64. |

## Build and test

Requirements: Go >= 1.23 (OpenWrt 24.10's feed ships 1.23.x), Node >= 20 for
frontend tests, and (optional) clang + libbpf headers only when rebuilding
`rock.c`.

```sh
make build       # bin/rock, bin/rockd, version injected from VERSION
make test        # Go tests (17 packages, 133 tests)
make webtest     # web/test/lib.test.js (node --test)
make noui        # bin/rock-noui without console assets
make cross       # dist/rock-linux-{amd64,arm64}-<version>
make deb         # dist/rock_<version>-1_<arch>.deb via scripts/build-deb.sh
make openwrt-check
make ipk         # needs OPENWRT_SDK=/path/to/sdk-24.10.x
make release     # test + build + deb + SHA256SUMS
```

Without `make`, the scripts work directly:

```sh
./scripts/build-deb.sh
./scripts/check-openwrt.sh
OPENWRT_SDK=/path/to/sdk ./scripts/build-ipk.sh
```

The committed `internal/datapath/bpf/rock_bpfel.o` is embedded with `go:embed`,
so a build needs no clang. Rebuild it after changing `rock.c`:

```sh
sudo apt install clang libbpf-dev
make ebpf
make test        # includes TestEmbeddedObjectSpec
```

`debian/rules` is a valid debhelper source tree (`dpkg-buildpackage -b -us -uc`);
the script falls back to a `dpkg-deb` staging build when debhelper/make are
absent. OpenWrt packaging expects the SDK's `golang` feed:

```sh
cd openwrt-sdk-24.10.x
./scripts/feeds update -a && ./scripts/feeds install golang
make package/rock/compile package/rock-ui/compile ROCK_SRC=/path/to/rock V=s
```

Browser E2E (optional, requires Chrome and `npm install` in `web/`):

```sh
./bin/rock run -c examples/p5.conf --api-only --state-dir /tmp/rock-e2e &
cd web && npm install
E2E_BASE=http://127.0.0.1:19527 CHROME_PATH=/usr/bin/google-chrome npm run e2e
```

## API and console

- `GET /api` discovery; `POST /api/v1/auth/setup|login`; HttpOnly session
  cookie plus `rock_csrf` and `X-CSRF-Token` for cookie writes.
- v1 subset: accounts/sessions, audit pagination, settings (login thresholds,
  DNS upstreams, groups), config sources with `If-Match`, rules/trace, DNS
  cache/query/log, tokens, SSE events/logs/DNS.
- OpenAPI: [docs/openapi.yaml](docs/openapi.yaml), served at
  `/api/openapi.yaml`.
- Console: Vue 3 + hand-written CSS, only `--ds-*` tokens, 44px targets,
  tabular numerals, no third-party UI library. Embedded in the Debian binary;
  served from `/usr/share/rock/ui` on OpenWrt.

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
internal/api                 HTTP control plane, SSE, UI handler, OpenAPI
internal/store               SQLite accounts/sessions/audit/settings/tokens
internal/auth                argon2id password hashing and token helpers
web                          Vue 3 console (go:embed, `-tags noui`)
debian/                      Debian packaging, unit, conffiles, postinst
openwrt/rock/                OpenWrt 24.10 recipe, procd init, default config
scripts/                     build-deb, build-ipk, OpenWrt static checks
docs/                        design, verification notes, release notes
```

## Outbounds and rules

`outbound` accepts `socks5://[user:pass@]host:port` and SIP022
`ss://BASE64URL(method:password)@host:port` with `2022-blake3-aes-128-gcm`,
`2022-blake3-aes-256-gcm` or `2022-blake3-chacha20-poly1305`. Legacy AEAD is
rejected. Groups support `fixed`, `select`, `random`, `min`, `min_avg10` and
`min_moving_avg`; health checks use TCP/HTTP or UDP DNS probes.

Rules are evaluated top to bottom. `direct` and `block` are built-in;
`domain()`, `dip()`, `sip()`, ports, `l4proto()` and `ipversion()` are
supported in the datapath.

## Verification and limitations

- [P1](docs/P1-VERIFY.md), [P2](docs/P2-VERIFY.md), [P3](docs/P3-VERIFY.md),
  [P4](docs/P4-VERIFY.md), [P5](docs/P5-VERIFY.md), [P6](docs/P6-VERIFY.md).
- Kernel verifier/TC attachment/real forwarding and public DoT/DoH were not
  executed in the build sandbox (no capabilities/BTF/egress). Commands for a
  privileged host are in the notes; no privileged result is claimed.
- OpenWrt SDK/on-device install was not executed; only static checks.
- No performance numbers (pps/latency/RSS) are published for 0.1.0.
- The `noui` binary is 13-14 MB, above the design's 12 MB target because of the
  pure-Go SQLite dependency.
- [AI development notes](docs/AI-DEVELOPMENT.md) record what the agent
  generated and where the verification boundary is.
- Release notes: [0.1.0](docs/release-notes/0.1.0.md); changes:
  [CHANGELOG.md](CHANGELOG.md).

## License

GPL-3.0-only (decision D1).
