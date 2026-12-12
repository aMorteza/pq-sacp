#!/usr/bin/env bash
# Emulate a constrained link on the loopback interface for the TCP benchmark.
#
#   sudo bash scripts/netem.sh lte-m      # 200 ms RTT, 1 Mbit/s
#   sudo bash scripts/netem.sh nb-iot     # 600 ms RTT, 60 kbit/s
#   sudo bash scripts/netem.sh wan        # 60 ms RTT, 50 Mbit/s
#   sudo bash scripts/netem.sh custom <one-way delay> <rate> [loss]   e.g. custom 100ms 1mbit 1%
#   sudo bash scripts/netem.sh status
#   sudo bash scripts/netem.sh clear      # ALWAYS run this afterwards
#
# netem on lo delays both directions, so the one-way delay is half the RTT.
# The loopback MTU is lowered to 1500 so TCP segments and slow start behave as
# on a real network (lo defaults to 65536, which hides slow-start effects).
# Linux only; needs root (sudo) and the iproute2 `tc` and `ip` tools.

set -euo pipefail
DEV=lo

apply() {
  local delay=$1 rate=$2 loss=${3:-0%}
  tc qdisc del dev "$DEV" root 2>/dev/null || true
  ip link set dev "$DEV" mtu 1500
  tc qdisc add dev "$DEV" root netem delay "$delay" rate "$rate" loss "$loss"
  echo "lo: one-way delay $delay (RTT x2), rate $rate, loss $loss, MTU 1500"
  echo "Check with: ping -c 3 127.0.0.1   (RTT should be about twice $delay)"
}

case "${1:-}" in
  lte-m)  apply 100ms 1mbit ;;
  nb-iot) apply 300ms 60kbit ;;
  wan)    apply 30ms 50mbit ;;
  custom) apply "${2:?one-way delay, e.g. 100ms}" "${3:?rate, e.g. 1mbit}" "${4:-0%}" ;;
  status) tc qdisc show dev "$DEV"; ip link show dev "$DEV" | head -1 ;;
  clear)
    tc qdisc del dev "$DEV" root 2>/dev/null || true
    ip link set dev "$DEV" mtu 65536
    echo "lo restored (no qdisc, MTU 65536)" ;;
  *) sed -n '2,13p' "$0"; exit 1 ;;
esac
