# Shared helpers for add-peer.sh and prune-peers.sh (sourced, not run).
# shellcheck shell=bash

zexit_load_env() {
  local env_file="${ZEXIT_ENV:-/etc/zexit/zexit.env}"
  if grep -Eq '^[A-Z_]+="?<' "$env_file"; then
    echo "$env_file still has <PLACEHOLDER> values; fill them in first" >&2
    exit 1
  fi
  set -a
  # shellcheck source=/dev/null
  . "$env_file"
  set +a
  : "${WGZ_IF:?}" "${WGZ_ADDR:?}" "${WGZ_SUBNET:?}" "${WGZ_PEERS_CONF:?}" "${ZEXIT_STATE_DIR:?}"
  ZEXIT_DB="$ZEXIT_STATE_DIR/peers.db"
  ZEXIT_LOCK="$ZEXIT_STATE_DIR/peers.lock"
}

# One writer at a time: add and prune share this lock.
zexit_lock() {
  install -d -m 0700 "$ZEXIT_STATE_DIR"
  exec 9>"$ZEXIT_LOCK"
  flock -w 30 9 || { echo "another add/prune is running" >&2; exit 1; }
  [ -e "$ZEXIT_DB" ] || { : > "$ZEXIT_DB"; chmod 600 "$ZEXIT_DB"; }
}

# How many peers the subnet can hold: every address but the network, the
# broadcast and the exit's own address (a /20 holds 4093).
zexit_pool_capacity() { echo $(( (1 << (32 - ${WGZ_SUBNET#*/})) - 3 )); }

# Prints a warning on stderr (the journal, when run by systemd) once $1 peers
# are in use and that is at least ZEXIT_POOL_WARN_PCT percent (default 80) of
# the pool. Carries counts only.
zexit_pool_warn() {
  local cap pct
  cap="$(zexit_pool_capacity)"
  pct="${ZEXIT_POOL_WARN_PCT:-80}"
  if [ $(( $1 * 100 )) -ge $(( cap * pct )) ]; then
    echo "zexit: WARNING address pool nearly full: $1 of $cap in use (threshold ${pct}%)" >&2
  fi
}

# A WireGuard public key: base64 of exactly 32 bytes.
zexit_valid_key() {
  [[ "$1" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]] || return 1
  [ "$(printf '%s' "$1" | base64 -d 2>/dev/null | wc -c)" -eq 32 ]
}

ip2int() { local IFS=.; read -r a b c d <<<"$1"; echo $(( (a<<24)|(b<<16)|(c<<8)|d )); }
int2ip() { echo "$(( ($1>>24)&255 )).$(( ($1>>16)&255 )).$(( ($1>>8)&255 )).$(( $1&255 ))"; }

# Rewrites the wg addconf file from the db (PublicKey + AllowedIPs only).
zexit_write_peers_conf() {
  local tmp pub ip rest
  tmp="$(mktemp "${WGZ_PEERS_CONF}.XXXXXX")"
  chmod 600 "$tmp"
  while read -r pub ip rest; do
    [ -n "$pub" ] || continue
    printf '[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n\n' "$pub" "$ip"
  done < "$ZEXIT_DB" > "$tmp"
  mv -f "$tmp" "$WGZ_PEERS_CONF"
}
