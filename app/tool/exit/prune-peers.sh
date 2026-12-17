#!/usr/bin/env bash
# Frees addresses in wg-z:
#   - a peer that never completed a handshake is removed once it is older than
#     --max-unused-hours (default 4, or ZEXIT_UNUSED_HOURS), so registrations
#     that are never used do not hold an address;
#   - a peer whose last handshake is older than --max-age-days (default 9, or
#     ZEXIT_IDLE_DAYS; the app registers again every 7 days) is removed.
# The last handshake time is kept in the peer list (a fourth column) so a
# restart of the interface or host does not make every peer look unused.
# Keeps no record of what was removed. Meant to run every ten minutes.
#   prune-peers.sh [--dry-run] [--max-age-days N] [--max-unused-hours H]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=zexit-lib.sh
. "$here/zexit-lib.sh"

dry=0 days="" hours=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) dry=1 ;;
    --max-age-days) days="${2:?}"; shift ;;
    --max-unused-hours) hours="${2:?}"; shift ;;
    *) echo "usage: $0 [--dry-run] [--max-age-days N] [--max-unused-hours H]" >&2; exit 2 ;;
  esac
  shift
done
zexit_load_env
days="${days:-${ZEXIT_IDLE_DAYS:-9}}"
[[ "$days" =~ ^[0-9]+$ ]] || { echo "--max-age-days must be a number" >&2; exit 2; }
hours="${hours:-${ZEXIT_UNUSED_HOURS:-4}}"
[[ "$hours" =~ ^[0-9]+$ ]] || { echo "--max-unused-hours must be a number" >&2; exit 2; }
zexit_lock

now="$(date +%s)"
cut=$(( now - days * 86400 ))
cut_unused=$(( now - hours * 3600 ))
declare -A hs=()
while read -r p t; do [ -n "${p:-}" ] && hs[$p]="$t"; done \
  < <(wg show "$WGZ_IF" latest-handshakes 2>/dev/null || true)

keep="$(mktemp)"
trap 'rm -f "$keep"' EXIT
removed=0 kept=0
while read -r pub ip added seen; do
  [ -n "${pub:-}" ] || continue
  last="${hs[$pub]:-0}"
  seen="${seen:-0}"
  [[ "$seen" =~ ^[0-9]+$ ]] || seen=0
  [ "$seen" -gt "$last" ] && last="$seen"
  if { [ "$last" -gt 0 ] && [ "$last" -lt "$cut" ]; } ||
     { [ "$last" -eq 0 ] && [ "${added:-0}" -lt "$cut_unused" ]; }; then
    removed=$(( removed + 1 ))
    [ "$dry" -eq 1 ] || wg set "$WGZ_IF" peer "$pub" remove
  else
    kept=$(( kept + 1 ))
    if [ "$last" -gt 0 ]; then
      printf '%s %s %s %s\n' "$pub" "$ip" "$added" "$last" >> "$keep"
    else
      printf '%s %s %s\n' "$pub" "$ip" "$added" >> "$keep"
    fi
  fi
done < "$ZEXIT_DB"

if [ "$dry" -eq 1 ]; then
  echo "dry run: would remove $removed peer(s)"
else
  cat "$keep" > "$ZEXIT_DB"
  zexit_write_peers_conf
  echo "removed $removed peer(s)"
fi
echo "pool: $kept of $(zexit_pool_capacity) addresses in use"
zexit_pool_warn "$kept"
