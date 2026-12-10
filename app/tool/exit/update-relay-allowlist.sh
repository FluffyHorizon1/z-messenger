#!/usr/bin/env bash
# Mode B only: keeps nft set inet zexit relay_v4 equal to the relay's current
# A records (via the configured resolver), plus the previous run's addresses
# for one grace period so DNS rotation does not cut live sockets.
# Run from a systemd timer every 5 minutes. Logs nothing about peers.
#
# Do NOT use this while the relay is behind a shared CDN (Cloudflare): its
# A records are anycast addresses shared with unrelated sites, so allowing
# them lets peers reach those sites too. Use mode A (forwarder) instead.
set -euo pipefail
set -a; . "${ZEXIT_ENV:-/etc/zexit/zexit.env}"; set +a
state=/run/zexit-relay.prev
now="$(dig +short +time=3 +tries=2 A "$RELAY_HOST" @"$DNS_V4" | grep -E '^[0-9.]+$' | sort -u || true)"
if [ -z "$now" ]; then exit 0; fi   # keep the old set on a failed lookup
prev="$(cat "$state" 2>/dev/null || true)"
all="$(printf '%s\n%s\n' "$now" "$prev" | grep -E '^[0-9.]+$' | sort -u | paste -sd, -)"
nft -f - <<NFT
flush set inet zexit relay_v4
add element inet zexit relay_v4 { $all }
NFT
printf '%s\n' "$now" > "$state"
