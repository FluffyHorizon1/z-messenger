#!/usr/bin/env bash
# Removes wg-z peers whose latest handshake is older than N days (default
# 30), or that never shook hands and were added more than N days ago.
# Keeps no record of what was removed.
#   prune-peers.sh [--dry-run] [--max-age-days N]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=zexit-lib.sh
. "$here/zexit-lib.sh"

dry=0 days=30
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry=1 ;;
    --max-age-days) days="${2:?}"; shift ;;
    *) echo "usage: $0 [--dry-run] [--max-age-days N]" >&2; exit 2 ;;
  esac
  shift
done
[[ "$days" =~ ^[0-9]+$ ]] || { echo "--max-age-days must be a number" >&2; exit 2; }
zexit_load_env
zexit_lock

now="$(date +%s)"
cut=$(( now - days * 86400 ))
declare -A hs=()
while read -r p t; do [ -n "${p:-}" ] && hs[$p]="$t"; done \
  < <(wg show "$WGZ_IF" latest-handshakes 2>/dev/null || true)

keep="$(mktemp)"
trap 'rm -f "$keep"' EXIT
removed=0
while read -r pub ip added; do
  [ -n "${pub:-}" ] || continue
  last="${hs[$pub]:-0}"
  if { [ "$last" -gt 0 ] && [ "$last" -lt "$cut" ]; } ||
     { [ "$last" -eq 0 ] && [ "${added:-0}" -lt "$cut" ]; }; then
    removed=$(( removed + 1 ))
    [ "$dry" -eq 1 ] || wg set "$WGZ_IF" peer "$pub" remove
  else
    printf '%s %s %s\n' "$pub" "$ip" "$added" >> "$keep"
  fi
done < "$ZEXIT_DB"

if [ "$dry" -eq 1 ]; then
  echo "dry run: would remove $removed peer(s)"
else
  cat "$keep" > "$ZEXIT_DB"
  zexit_write_peers_conf
  echo "removed $removed peer(s)"
fi
