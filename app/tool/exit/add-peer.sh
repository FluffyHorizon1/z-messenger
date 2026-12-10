#!/usr/bin/env bash
# Provisioning stub: adds one device's WG public key to wg-z with the next
# free /32 and prints the client JSON to paste into Z's developer settings.
# Stores only pubkey -> tunnel address (no account, no Z identity, no
# contact detail). Usage: add-peer.sh <device-public-key>
set -euo pipefail
set -a; . "${ZEXIT_ENV:-/etc/zexit/zexit.env}"; set +a
pub="${1:?device WG public key}"
[[ "$pub" =~ ^[A-Za-z0-9+/]{43}=$ ]] || { echo "not a WG public key" >&2; exit 2; }
db=/etc/zexit/peers   # "<pubkey> <ip>" lines, 0600
touch "$db"; chmod 600 "$db"
if ip=$(awk -v k="$pub" '$1==k{print $2}' "$db") && [ -n "$ip" ]; then :; else
  base="${WGZ_ADDR%.*}"; prefix="${WGZ_ADDR%.*.*}"
  used="$(awk '{print $2}' "$db")"
  ip=""
  for third in 0 1 2 3; do for last in $(seq 2 254); do
    cand="$prefix.$(( ${base##*.} + third )).$last"
    grep -qx "$cand" <<<"$used" || { ip="$cand"; break 2; }
  done; done
  [ -n "$ip" ] || { echo "subnet full" >&2; exit 1; }
  echo "$pub $ip" >> "$db"
fi
wg set "$WGZ_IF" peer "$pub" allowed-ips "$ip/32"
srvpub="$(wg show "$WGZ_IF" public-key)"
host="${EXIT_PUBLIC_HOST:?set EXIT_PUBLIC_HOST (the exit's public name or IP)}"
if [ "$MODE" = forwarder ]; then
  via=", \"relayVia\": \"$WGZ_ADDR:$RELAY_PORT\""; dns="[]"
else via=""; dns="[\"$DNS_V4\"]"; fi
cat <<JSON
{"endpoint": "$host:$WGZ_PORT", "serverPublicKey": "$srvpub",
 "clientAddresses": ["$ip/32"], "dns": $dns, "allowedIps": ["0.0.0.0/0"],
 "persistentKeepalive": 25$via}
JSON
