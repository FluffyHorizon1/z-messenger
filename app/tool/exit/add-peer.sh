#!/usr/bin/env bash
# Adds one device's WG public key to wg-z with a free /32, persists it, and
# prints the client JSON for Z's developer settings.
# Stores only "pubkey ip added_epoch": no account, no Z identity, no contact.
#   add-peer.sh [--dry-run] <device-public-key>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=zexit-lib.sh
. "$here/zexit-lib.sh"

dry=0
if [ "${1:-}" = "--dry-run" ]; then dry=1; shift; fi
pub="${1:-}"
if ! zexit_valid_key "$pub"; then
  echo "usage: $0 [--dry-run] <WireGuard public key (base64, 32 bytes)>" >&2
  exit 2
fi
zexit_load_env
zexit_lock

ip="$(awk -v k="$pub" '$1==k {print $2; exit}' "$ZEXIT_DB")"
if [ -z "$ip" ]; then
  declare -A used=()
  while read -r _ u _; do [ -n "${u:-}" ] && used[$u]=1; done < "$ZEXIT_DB"
  # Also whatever the live interface already routes (peers added by hand).
  while read -r _ ips; do
    for a in $ips; do used[${a%/*}]=1; done
  done < <(wg show "$WGZ_IF" allowed-ips 2>/dev/null || true)
  used[$WGZ_ADDR]=1
  net="$(ip2int "${WGZ_SUBNET%/*}")"
  size=$(( 1 << (32 - ${WGZ_SUBNET#*/}) ))
  for (( i = 1; i < size - 1; i++ )); do
    cand="$(int2ip $(( net + i )))"
    if [ -z "${used[$cand]:-}" ]; then ip="$cand"; break; fi
  done
  [ -n "$ip" ] || { echo "subnet $WGZ_SUBNET is full" >&2; exit 1; }
  new=1
else
  new=0
fi

if [ "$dry" -eq 1 ]; then
  echo "dry run: would $([ "$new" -eq 1 ] && echo add || echo keep) peer with $ip/32"
else
  if [ "$new" -eq 1 ]; then
    printf '%s %s %s\n' "$pub" "$ip" "$(date +%s)" >> "$ZEXIT_DB"
    zexit_write_peers_conf
  fi
  wg set "$WGZ_IF" peer "$pub" allowed-ips "$ip/32"
fi

srvpub="$(wg show "$WGZ_IF" public-key 2>/dev/null || echo '<EXIT_PUBLIC_KEY>')"
cat <<JSON
{"endpoint": "${EXIT_PUBLIC_HOST:-<EXIT_PUBLIC_HOST>}:${WGZ_PORT:-51821}", "serverPublicKey": "$srvpub",
 "clientAddresses": ["$ip/32"], "dns": [], "allowedIps": ["$WGZ_ADDR/32"],
 "persistentKeepalive": 25, "relayVia": "$WGZ_ADDR:${RELAY_PORT:-443}"}
JSON
