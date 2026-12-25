#!/usr/bin/env bash
# Renders the wg-z, firewall and HAProxy configs from zexit.env.
# Idempotent; writes nothing secret and prints nothing secret.
#   render.sh                     -> /etc/wireguard, /etc/zexit
#   ZEXIT_OUT=/tmp/x render.sh    -> under /tmp/x (dry run / review)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
env_file="${ZEXIT_ENV:-/etc/zexit/zexit.env}"
out="${ZEXIT_OUT:-}"
set -a
# shellcheck source=/dev/null
. "$env_file"
set +a
if grep -Eq '^[A-Z_]+="?<' "$env_file"; then
  echo "fill in the <PLACEHOLDERS> in $env_file first" >&2
  exit 2
fi
RELAY_BACKEND="${RELAY_BACKEND:-$RELAY_HOST:$RELAY_PORT}"
if [ -n "${EGRESS_IP:-}" ]; then HAPROXY_SOURCE="source $EGRESS_IP"; else HAPROXY_SOURCE="# source: default address"; fi
export RELAY_BACKEND HAPROXY_SOURCE
umask 077
install -d -m 0700 "$out/etc/zexit" "$out/etc/wireguard"
# shellcheck disable=SC2016 # literal names for envsubst
vars='${WGZ_IF} ${WGZ_PORT} ${WGZ_ADDR} ${WGZ_PREFIX} ${WGZ_SUBNET} ${WGZ_MTU} ${WGZ_KEY} ${WGZ_PEERS_CONF} ${EXISTING_VPN_PORT} ${EXISTING_VPN_SUBNET} ${RELAY_HOST} ${RELAY_PORT} ${UPSTREAM_DNS} ${RELAY_BACKEND} ${HAPROXY_SOURCE}'
envsubst "$vars" < "$here/wg-z.conf.template"            > "$out/etc/wireguard/wg-z.conf"
envsubst "$vars" < "$here/zexit.nft.template"             > "$out/etc/zexit/zexit.nft"
envsubst "$vars" < "$here/forwarder-haproxy.cfg.template" > "$out/etc/zexit/haproxy-zexit.cfg"
peers="$out${WGZ_PEERS_CONF}"
[ -e "$peers" ] || : > "$peers"
echo "rendered under ${out:-/}"
# Read-only reminder: another table's policy-drop input chain can still drop
# wg-z -> relay traffic. Skipped for dry runs (ZEXIT_OUT) and where nft is
# missing; never fails the render and never changes any ruleset.
if [ -z "$out" ] && [ -x "$here/preflight-host-firewall.sh" ]; then
  "$here/preflight-host-firewall.sh" || echo "render: see the preflight warning above (host firewall)" >&2
fi
