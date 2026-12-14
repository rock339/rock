#!/bin/sh
# Build OpenWrt 24.10 .ipk packages from a local SDK tree.
#
#   OPENWRT_SDK=/path/to/openwrt-sdk-24.10.x ./scripts/build-ipk.sh
#
# Without an SDK this runs the static checks instead and exits non-zero,
# because claiming a package without compiling it would be misleading.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
sdk=${OPENWRT_SDK:-}

if [ -z "$sdk" ] || [ ! -f "$sdk/rules.mk" ]; then
	echo "OPENWRT_SDK is not set to a 24.10 SDK tree."
	echo "Expected layout: \$OPENWRT_SDK/rules.mk and \$OPENWRT_SDK/feeds/packages/lang/golang"
	echo
	echo "Running static checks only:"
	exec "$root/scripts/check-openwrt.sh"
fi

if [ ! -d "$sdk/feeds/packages/lang/golang" ]; then
	echo "golang feed is missing in $sdk"
	echo "Run: (cd $sdk && ./scripts/feeds update -a && ./scripts/feeds install golang)"
	exit 1
fi

pkgdir="$sdk/package/rock"
echo "==> installing package recipe into $pkgdir"
rm -rf "$pkgdir"
mkdir -p "$pkgdir"
cp -a "$root/openwrt/rock/." "$pkgdir/"

echo "==> compiling rock and rock-ui"
make -C "$sdk" package/rock/compile package/rock-ui/compile \
	ROCK_SRC="$root" V="${V:-s}"

mkdir -p "$root/dist"
found=0
for f in $(find "$sdk/bin/packages" -type f -name 'rock*.ipk' 2>/dev/null); do
	base=$(basename "$f")
	cp -f "$f" "$root/dist/$base"
	echo "==> $root/dist/$base"
	found=$((found + 1))
done
if [ "$found" -eq 0 ]; then
	echo "no .ipk produced; inspect the SDK build log"
	exit 1
fi
