#!/usr/bin/env bash
# Renders the provisioning TLS front end's HAProxy config from zexit.env (for
# the exit's public address) and provision.env. Idempotent; prints nothing secret.
#   render-haproxy.sh                     -> /etc/zexit/haproxy-zprov.cfg
#   ZEXIT_OUT=/tmp/x render-haproxy.sh    -> under /tmp/x (dry run / review)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
zenv="${ZEXIT_ENV:-/etc/zexit/zexit.env}"
penv="${ZPROV_ENV:-/etc/zexit/provision.env}"
out="${ZEXIT_OUT:-}"
for f in "$zenv" "$penv"; do
  if grep -Eq '^[A-Z_]+="?<' "$f"; then
    echo "fill in the <PLACEHOLDERS> in $f first" >&2
    exit 2
  fi
done
set -a
# shellcheck source=/dev/null
. "$zenv"
# shellcheck source=/dev/null
. "$penv"
set +a
: "${EXIT_PUBLIC_HOST:?}" "${ZPROV_PUBLIC_PORT:?}" "${ZPROV_TLS_PEM:?}" "${ZPROV_LISTEN_HOST:?}" "${ZPROV_LISTEN_PORT:?}"
umask 077
install -d -m 0700 "$out/etc/zexit"
# shellcheck disable=SC2016 # literal names for envsubst
vars='${EXIT_PUBLIC_HOST} ${ZPROV_PUBLIC_PORT} ${ZPROV_TLS_PEM} ${ZPROV_LISTEN_HOST} ${ZPROV_LISTEN_PORT}'
envsubst "$vars" < "$here/haproxy-zprov.cfg.template" > "$out/etc/zexit/haproxy-zprov.cfg"
echo "rendered under ${out:-/}"
