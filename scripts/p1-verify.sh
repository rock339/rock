#!/bin/sh
# P1 privileged verification. Run as root on a host with BTF and an object.
set -eu

fail() { echo "BLOCKED: $*" >&2; exit 2; }

[ "$(id -u)" = "0" ] || fail "run as root (needs CAP_BPF/CAP_NET_ADMIN)"
[ -f /sys/kernel/btf/vmlinux ] || fail "no /sys/kernel/btf/vmlinux (decision D3: BTF is required)"
[ -f internal/datapath/bpf/rock_bpfel.o ] || fail "no object; run 'make ebpf' first"

echo "== doctor =="
./bin/rock doctor -c examples/p1.conf

echo "== verifier + attach =="
go test -tags integration ./test/integration -run TestLoadProgramAndAttach -v

echo "== packet path (manual) =="
cat <<'EOF'
Create the topology documented in docs/P1-VERIFY.md, then:

  sudo ./bin/rock run -c examples/p1.conf
  ip netns exec cli curl -sS http://<srv-ip>/
  ip netns exec cli nc -z -w1 <srv-ip> 23   # must time out (block rule)

Expected: direct traffic keeps the client source address (no SNAT), port 23 is
dropped, and GET /api/v1/runtime reports counters once that endpoint lands.
EOF
