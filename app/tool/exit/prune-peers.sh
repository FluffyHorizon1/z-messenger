#!/usr/bin/env bash
# Removes wg-z peers with no handshake for 30 days (daily timer). Keeps no
# history of who was removed.
set -euo pipefail
set -a; . "${ZEXIT_ENV:-/etc/zexit/zexit.env}"; set +a
cut=$(( $(date +%s) - 30*86400 ))
wg show "$WGZ_IF" latest-handshakes | while read -r pub ts; do
  if [ "$ts" -lt "$cut" ]; then
    wg set "$WGZ_IF" peer "$pub" remove
    sed -i "\|^$pub |d" /etc/zexit/peers
  fi
done
