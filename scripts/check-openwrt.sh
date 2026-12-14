#!/bin/sh
# Static checks for the OpenWrt package when no 24.10 SDK is available.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
pkg="$root/openwrt/rock"
fail=0

check() {
	if eval "$2"; then
		echo "PASS  $1"
	else
		echo "FAIL  $1"
		fail=1
	fi
}

check "init script syntax" "sh -n '$pkg/files/rock.init'"
check "init uses procd" "grep -q 'USE_PROCD=1' '$pkg/files/rock.init'"
check "init reload sends HUP" "grep -q 'procd_send_signal rock HUP' '$pkg/files/rock.init'"
check "init passes explicit state dir" "grep -q -- '--state-dir /etc/rock/state' '$pkg/files/rock.init'"
check "init passes ui dir" "grep -q -- '--ui-dir /usr/share/rock/ui' '$pkg/files/rock.init'"
check "base package is noui" "grep -q 'GO_PKG_TAGS:=noui' '$pkg/Makefile'"
check "ui is a separate package" "grep -q 'define Package/rock-ui$' '$pkg/Makefile'"
check "ui installs to /usr/share/rock/ui" "grep -q '/usr/share/rock/ui' '$pkg/Makefile'"
check "config is a conffile" "grep -q '/etc/rock/config.conf' '$pkg/Makefile'"
check "uses tc-bpf dependency" "grep -q '+tc-bpf' '$pkg/Makefile'"
check "uses kmod-sched-core" "grep -q '+kmod-sched-core' '$pkg/Makefile'"
check "version matches VERSION" "[ \"\$(sed -n 's/^PKG_VERSION:=//p' '$pkg/Makefile')\" = \"\$(cat '$root/VERSION')\" ]"

if [ -x "$root/bin/rock" ]; then
	check "default config validates" "'$root/bin/rock' validate -c '$pkg/files/config.conf' >/dev/null"
else
	echo "SKIP  default config validates (bin/rock not built)"
fi

if [ "$fail" -ne 0 ]; then
	echo
	echo "OpenWrt static checks failed. No .ipk was built (no SDK in this environment)."
	exit 1
fi
echo
echo "OpenWrt static checks PASS. An SDK is required for a real .ipk build:"
echo "  OPENWRT_SDK=/path/to/sdk ./scripts/build-ipk.sh"
