# P6 packaging verification

P6 delivers Debian and OpenWrt 24.10 packaging, build targets, versioning and
release documentation.

## Executed (real output)

| Step | Command | Result |
|---|---|---|
| Debian package | `./scripts/build-deb.sh` | PASS, `dist/rock_0.1.0-1_amd64.deb` |
| Package metadata | `dpkg-deb --field ...` | package/version/arch/size correct |
| Package contents | `dpkg-deb --contents ...` | binary, unit, conffiles, docs |
| Conffiles | `dpkg-deb --ctrl-tarfile ... \| tar -xO ./conffiles` | 2 files |
| Maintainer scripts | `sh -n postinst postrm` | PASS |
| Extracted binary | `dpkg-deb -x` + `rock version` | `rock 0.1.0` |
| Extracted config | `rock validate -c .../etc/rock/config.conf` | PASS |
| systemd unit | `systemd-analyze verify debian/rock.service` | syntax OK (only "binary not installed" warning) |
| Shell scripts | `sh -n` on all scripts/init | PASS |
| OpenWrt static | `./scripts/check-openwrt.sh` | 13/13 PASS |
| Cross builds | `GOARCH=amd64/arm64`, `-tags noui` | 14 MB / 13 MB |
| Go tests | `go test ./...` | 17 packages, 133 tests PASS |
| Go 1.23 build | `GOTOOLCHAIN=go1.23.12 go build ./...` | PASS (OpenWrt 24.10 feed compatibility) |
| Go 1.23 tests | `GOTOOLCHAIN=go1.23.12 go test ./...` | 17 packages PASS |

Debian build output:

```
$ ./scripts/build-deb.sh
==> building rock 0.1.0 (amd64)
==> package: /workspace/rock/dist/rock_0.1.0-1_amd64.deb
Package: rock
Version: 0.1.0-1
Architecture: amd64
Installed-Size: 13788
==> conffiles
/etc/rock/config.conf
/etc/sysctl.d/90-rock.conf
==> contents
./etc/rock/config.conf
./etc/sysctl.d/90-rock.conf
./lib/systemd/system/rock.service
./usr/bin/rock
./usr/share/doc/rock/P5-VERIFY.md
./usr/share/doc/rock/README.md
./usr/share/doc/rock/openapi.yaml
==> maintainer scripts syntax
    postinst: OK
    postrm: OK
```

The package is 4.4 MB compressed and 13.5 MiB installed (single `rock` binary,
no `rockd` copy, so the design budget of <= 18 MB with UI is met). Extracted
package check:

```
$ dpkg-deb -x dist/rock_0.1.0-1_amd64.deb /tmp/rock-deb
$ /tmp/rock-deb/usr/bin/rock version
rock 0.1.0
$ /tmp/rock-deb/usr/bin/rock validate -c /tmp/rock-deb/etc/rock/config.conf
ok: 1 rules, 2 match sets, 9 LPM prefixes, 1 LPM tries
outbounds: block=1, direct=0, must_direct=0
dns upstreams: cloudflare(tls)
revision: f1f74e0f9c065ab4
```

OpenWrt static checks:

```
PASS  init script syntax
PASS  init uses procd
PASS  init reload sends HUP
PASS  init passes explicit state dir
PASS  init passes ui dir
PASS  base package is noui
PASS  ui is a separate package
PASS  ui installs to /usr/share/rock/ui
PASS  config is a conffile
PASS  uses tc-bpf dependency
PASS  uses kmod-sched-core
PASS  version matches VERSION
PASS  default config validates
```

## Package design

### Debian

- `/usr/bin/rock` only; `rockd` remains available from `make build` but is not
  shipped to keep the package small.
- `/etc/rock/config.conf` and `/etc/sysctl.d/90-rock.conf` are dpkg conffiles.
- `debian/postinst` creates `/var/lib/rock` 0700, fixes config permissions,
  applies sysctl and (on systemd hosts) enables/starts `rock.service`.
- `debian/rock.service` runs as root with
  `CAP_BPF CAP_NET_ADMIN CAP_SYS_ADMIN CAP_NET_RAW`, `ProtectSystem=strict`,
  `StateDirectory=rock` 0700 and `RuntimeDirectory=rock`.
- The console is embedded in the binary; no separate UI files are installed.
- `debian/rules` + `debian/control` + `debian/install` are a valid debhelper
  source tree. The script uses a `dpkg-deb` staging fallback because this
  sandbox has no debhelper/make.

### OpenWrt 24.10

- Package format: `.ipk`/opkg (24.10); 25.12 switched to `.apk` and is out of
  scope.
- `rock` is built with `-tags noui`; `rock-ui` installs the console under
  `/usr/share/rock/ui` and the init script passes `--ui-dir`. Without
  `rock-ui`, the API works and `/ui/` reports `capability_not_supported`.
- State lives in `/etc/rock/state` (persistent across reboot/sysupgrade), not
  `/var` (tmpfs on OpenWrt).
- procd init: `START=19`, `STOP=89`, `respawn 3600 5 5`, config file trigger
  and `HUP` reload.
- Dependencies: `tc-bpf`, `kmod-sched-core`, `kmod-veth`, `ca-bundle`.
- The module targets Go 1.23 and the full build/test suite was re-run with
  `GOTOOLCHAIN=go1.23.12`, matching the 24.10 `lang/golang` feed
  (`GO_VERSION_MAJOR_MINOR:=1.23`).
- Supported architectures: aarch64/arm64 and x86_64. mips/mipsel fail because
  `modernc.org/sqlite` has no mips libc backend; this is documented in the
  Makefile, README and release notes.
- `kmod-sched-core` must provide `cls_bpf`/`sch_ingress`; if a target kernel
  splits them differently, verify with `tc filter add ... bpf` or rebuild the
  kernel. OpenWrt official kernels usually lack BTF, so `rock doctor` fails
  until the kernel is rebuilt with `CONFIG_DEBUG_INFO_BTF=y`.

### fw4 coexistence (documented, not executed on a device)

- Disable `flow_offloading` and `flow_offloading_hw` in `/etc/config/firewall`;
  software/hardware offload bypasses parts of the stack and tc.
- rock does not install host nftables/tproxy rules. The tproxy sockets live in
  `rockns`; only the tc hook on the LAN/WAN interfaces is host-visible.
- fw4 must allow forwarded established/related traffic (default) and, if the
  console/DNS is exposed, an input rule for the chosen port. Loopback access
  (SSH tunnel) needs no rule.
- Recommended dnsmasq upstream mode: rock listens on `127.0.0.1:5353`,
  `dhcp.@dnsmasq[0].server='127.0.0.1#5353'`, and rock's `must_direct` path
  prevents a resolver loop.

### Flash/RAM budget (measured where possible)

| Item | Measured |
|---|---|
| `rock` amd64, UI embedded, `-s -w` | 14 MB |
| `rock` arm64, `noui`, `-s -w` | 13 MB |
| UI assets (`web/assets`, includes Vue) | 240 KiB |
| Debian package compressed / installed | 4.4 MB / 13.5 MiB |
| eBPF object (committed) | 100,280 B |

The design target for `noui` was <= 12 MB; the measured 13-14 MB is 1-2 MB
over, mainly due to `modernc.org/sqlite`. This is reported rather than hidden.
The design's map memory budgets (~3-15 MB depending on profile) were not
measured because maps cannot be created in this sandbox; no RSS/pps numbers are
claimed.

## Not executed, and why

1. **`dpkg-buildpackage` / debhelper**: `make`, `dh` and `dpkg-buildpackage`
   are absent in this sandbox. The deb was staged and validated with
   `dpkg-deb`. On a Debian 13 machine:

   ```sh
   sudo apt install debhelper golang-go make
   dpkg-buildpackage -b -us -uc
   ```

2. **Install/upgrade/remove on Debian**: no clean VM here. The package was
   extracted and its binary/config were exercised, but systemd start, postinst
   service enable and purge were not run.

3. **OpenWrt SDK and on-device install**: no 24.10 SDK. The recipe, init and
   default config passed static checks only; no `.ipk` was produced and procd,
   fw4, dnsmasq and flash writes were not exercised. On an SDK machine:

   ```sh
   OPENWRT_SDK=/path/to/openwrt-sdk-24.10.x ./scripts/build-ipk.sh
   # or:
   make package/rock/compile package/rock-ui/compile ROCK_SRC=/path/to/rock V=s
   ```

4. **mips/mipsel**: `GOARCH=mipsle` fails at `modernc.org/libc` ("build
   constraints exclude all Go files"), confirmed in this sandbox. Do not
   publish mips packages for 0.1.0.

5. **Kernel verifier/tc/forwarding and performance**: unchanged from P1-P5;
   no capabilities/BTF in the sandbox, so no privileged results are claimed.
