#!/bin/sh
# Build a Debian package without debhelper. The debian/ directory is also a
# valid debhelper source tree (debian/rules, control, install); this script is
# the deterministic fallback used when dh/dpkg-buildpackage are unavailable.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
version=$(cat "$root/VERSION")
arch=${DEB_ARCH:-$(dpkg --print-architecture)}
pkgver="${version}-1"
stage="$root/build/deb/rock_${pkgver}_${arch}"
dist="$root/dist"
deb="$dist/rock_${pkgver}_${arch}.deb"

echo "==> building rock ${version} (${arch})"
if command -v make >/dev/null 2>&1; then
	make -C "$root" build VERSION="$version"
else
	# This sandbox may have no make; build exactly what the Makefile would.
	mkdir -p "$root/bin"
	ldflags="-s -w -X github.com/rockproxy/rock/internal/cli.Version=${version}"
	(cd "$root" && CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" -o bin/rock ./cmd/rock)
	(cd "$root" && CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" -o bin/rockd ./cmd/rockd)
fi

rm -rf "$stage"
mkdir -p "$stage/DEBIAN" \
	"$stage/usr/bin" \
	"$stage/lib/systemd/system" \
	"$stage/etc/rock" \
	"$stage/etc/sysctl.d" \
	"$stage/usr/share/doc/rock"

install -m 0755 "$root/bin/rock" "$stage/usr/bin/rock"
install -m 0644 "$root/debian/rock.service" "$stage/lib/systemd/system/rock.service"
install -m 0640 "$root/debian/config.conf" "$stage/etc/rock/config.conf"
install -m 0644 "$root/debian/90-rock.conf" "$stage/etc/sysctl.d/90-rock.conf"
install -m 0644 "$root/README.md" "$stage/usr/share/doc/rock/README.md"
install -m 0644 "$root/docs/openapi.yaml" "$stage/usr/share/doc/rock/openapi.yaml"
install -m 0644 "$root/docs/P5-VERIFY.md" "$stage/usr/share/doc/rock/P5-VERIFY.md"
if [ -f "$root/docs/P6-VERIFY.md" ]; then
	install -m 0644 "$root/docs/P6-VERIFY.md" "$stage/usr/share/doc/rock/P6-VERIFY.md"
fi
install -m 0644 "$root/CHANGELOG.md" "$stage/usr/share/doc/rock/CHANGELOG.md"
install -m 0644 "$root/docs/AI-DEVELOPMENT.md" "$stage/usr/share/doc/rock/AI-DEVELOPMENT.md"
install -m 0644 "$root/docs/release-notes/0.1.0.md" "$stage/usr/share/doc/rock/release-notes-0.1.0.md"

install -m 0755 "$root/debian/postinst" "$stage/DEBIAN/postinst"
install -m 0755 "$root/debian/postrm" "$stage/DEBIAN/postrm"

cat > "$stage/DEBIAN/control" <<EOF
Package: rock
Version: ${pkgver}
Architecture: ${arch}
Maintainer: rock maintainers <rock-maintainers@example.invalid>
Installed-Size: $(du -sk "$stage" | cut -f1)
Depends: ca-certificates, iproute2
Recommends: nftables
Section: net
Priority: optional
Homepage: https://github.com/rockproxy/rock
Description: eBPF transparent traffic splitter with DNS-based routing
 rock redirects traffic with tc/eBPF, splits it by destination IP, domain
 bitmap and port rules, and relays it through direct, SOCKS5 or Shadowsocks
 2022 outbounds. DNS interception, caching, request/response routing and
 realip domain projection are included.
 .
 The package ships a single binary with an embedded web console, a systemd
 unit, an example configuration at /etc/rock/config.conf and the documented
 sysctl settings needed by a gateway.
EOF

cat > "$stage/DEBIAN/conffiles" <<EOF
/etc/rock/config.conf
/etc/sysctl.d/90-rock.conf
EOF

(
	cd "$stage"
	find . -type f ! -path './DEBIAN/*' | sort | sed 's|^\./||' | while read -r f; do
		printf '%s  %s\n' "$(md5sum "$f" | cut -d' ' -f1)" "$f"
	done > DEBIAN/md5sums
)

mkdir -p "$dist"
rm -f "$deb"
dpkg-deb --build --root-owner-group "$stage" "$deb" >/dev/null

echo "==> package: $deb"
dpkg-deb --field "$deb" Package Version Architecture Installed-Size
echo "==> conffiles"
dpkg-deb --ctrl-tarfile "$deb" | tar -xO ./conffiles
echo "==> contents"
dpkg-deb --contents "$deb" | awk '{print $6}' | sed '/^$/d'
echo "==> maintainer scripts syntax"
tmp=$(mktemp -d)
dpkg-deb --control "$deb" "$tmp/control"
for s in postinst postrm; do
	if [ -f "$tmp/control/$s" ]; then
		sh -n "$tmp/control/$s"
		echo "    $s: OK"
	fi
done
rm -rf "$tmp"
