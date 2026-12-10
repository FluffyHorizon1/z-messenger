#!/usr/bin/env bash
# Renders wg-z.conf and zexit.nft from /etc/zexit/zexit.env. Run as root on
# the exit; prints nothing secret. Review the output before loading it:
#   nft -c -f /etc/zexit/zexit.nft   (check only)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
set -a; . "${ZEXIT_ENV:-/etc/zexit/zexit.env}"; set +a
OTHER_SET="$(echo "$OTHER_SUBNETS" | tr ' ' ',')"
if [ -n "${EGRESS_IP:-}" ]; then SNAT="snat ip to $EGRESS_IP"; else SNAT="masquerade"; fi
export OTHER_SET SNAT
install -d -m 0700 /etc/zexit
envsubst '${WGZ_ADDR} ${WGZ_PORT} ${WGZ_KEY}' < "$here/wg-z.conf.template" > /etc/wireguard/wg-z.conf
envsubst '${WGZ_IF} ${WGZ_ADDR} ${EGRESS_IF} ${RELAY_PORT} ${DNS_V4} ${OTHER_SET} ${SNAT}' \
  < "$here/zexit.nft.template" > /etc/zexit/zexit.nft
if [ "$MODE" = forwarder ]; then
  envsubst '${WGZ_ADDR} ${RELAY_HOST} ${RELAY_PORT} ${DNS_V4}' \
    < "$here/forwarder-haproxy.cfg.template" > /etc/zexit/haproxy-zexit.cfg
fi
chmod 600 /etc/wireguard/wg-z.conf /etc/zexit/*
nft -c -f /etc/zexit/zexit.nft && echo "rendered; nft syntax OK"
