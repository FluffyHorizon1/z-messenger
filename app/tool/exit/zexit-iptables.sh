#!/usr/bin/env bash
# The zexit firewall for hosts managed with iptables (legacy or iptables-nft)
# instead of native nft. Same policy as zexit.nft: wg-z peers reach only
# TCP RELAY_PORT on WGZ_ADDR; no forwarding, no host, no existing VPN subnet;
# nothing from outside wg-z reaches the wg-z subnet. Own chains, jumped to
# from position 1, so the existing rules are untouched and "down" restores
# them exactly. No LOG targets.
#   zexit-iptables.sh up|down|status
set -euo pipefail
set -a
# shellcheck source=/dev/null
. "${ZEXIT_ENV:-/etc/zexit/zexit.env}"
set +a
ipt="${IPTABLES:-iptables}"
ip6t="${IP6TABLES:-ip6tables}"

down() {
  for t in "$ipt" "$ip6t"; do
    for pair in INPUT:ZEXIT-IN FORWARD:ZEXIT-FWD OUTPUT:ZEXIT-OUT; do
      base="${pair%%:*}" chain="${pair##*:}"
      while "$t" -D "$base" -j "$chain" 2>/dev/null; do :; done
      "$t" -F "$chain" 2>/dev/null || true
      "$t" -X "$chain" 2>/dev/null || true
    done
  done
}

up() {
  down
  "$ipt" -N ZEXIT-IN
  "$ipt" -A ZEXIT-IN -i "$WGZ_IF" -d "$WGZ_ADDR" -p tcp --dport "$RELAY_PORT" -j RETURN
  "$ipt" -A ZEXIT-IN -i "$WGZ_IF" -j DROP
  "$ipt" -A ZEXIT-IN ! -i "$WGZ_IF" -d "$WGZ_SUBNET" -j DROP
  "$ipt" -N ZEXIT-FWD
  "$ipt" -A ZEXIT-FWD -i "$WGZ_IF" -d "$EXISTING_VPN_SUBNET" -j DROP
  "$ipt" -A ZEXIT-FWD -i "$WGZ_IF" -j DROP
  "$ipt" -A ZEXIT-FWD -o "$WGZ_IF" -j DROP
  "$ipt" -N ZEXIT-OUT
  "$ipt" -A ZEXIT-OUT -o "$WGZ_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  "$ipt" -A ZEXIT-OUT -o "$WGZ_IF" -j DROP
  # Loopback stays allowed to reach wg-z addresses (admin checks).
  "$ipt" -I ZEXIT-IN 3 -i lo -j RETURN
  "$ipt" -I INPUT 1 -j ZEXIT-IN
  "$ipt" -I FORWARD 1 -j ZEXIT-FWD
  "$ipt" -I OUTPUT 1 -j ZEXIT-OUT
  # IPv6: wg-z carries none.
  for c in ZEXIT-IN:INPUT ZEXIT-FWD:FORWARD; do
    "$ip6t" -N "${c%%:*}"
    "$ip6t" -A "${c%%:*}" -i "$WGZ_IF" -j DROP
    "$ip6t" -I "${c##*:}" 1 -j "${c%%:*}"
  done
  "$ip6t" -N ZEXIT-OUT
  "$ip6t" -A ZEXIT-OUT -o "$WGZ_IF" -j DROP
  "$ip6t" -I OUTPUT 1 -j ZEXIT-OUT
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) "$ipt" -S ZEXIT-IN; "$ipt" -S ZEXIT-FWD; "$ipt" -S ZEXIT-OUT ;;
  *) echo "usage: $0 up|down|status" >&2; exit 2 ;;
esac
