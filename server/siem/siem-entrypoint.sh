#!/bin/sh
# SCS SIEM container entrypoint.
#
# Sits in front of the service command. When the SIEM environment is
# complete and valid it asks siem-agent-start to run the agent as scs-siem,
# then always execs the original command. The relay or witness stays the
# process it was going to be. Agent failures are logged and ignored.
#
# Required when the agent is enabled (SIEM_ENABLED=1, or any SIEM_* material
# variable set). If any of these is unset or invalid, one line is logged and
# the agent is skipped. There is no built-in endpoint.
#   SIEM_HOST            hostname, IPv4, or IPv6
#   SIEM_PORT            integer 1-65535
#   SIEM_DEVICE_ID       integer device id
#   SIEM_CLIENT_CERT_B64 client certificate (base64 PEM, or raw PEM)
#   SIEM_CLIENT_KEY_B64  client private key  (base64 PEM, or raw PEM)
#   SIEM_CA_CERT_B64     SIEM CA certificate (base64 PEM, or raw PEM)
# Optional:
#   SIEM_SERVICE_NAME    log label; ignored unless it is a short token
# SIEM_ENABLED=0 always disables the agent, even if material is present.
#
# This script never writes client.conf and never starts SeaHorseClient
# itself. The setuid scs-siem helper does that, so the service user does
# not own the key. With nothing configured (local dev, CI, tests) the
# script is only an exec.

SIEM_BIN=/opt/scs-siem/SeaHorseClient

siem_log() { echo "[scs-siem] $*" >&2; }

# Hostname, IPv4, or IPv6 textual form. The allowed characters are letters,
# digits, dot, colon, and hyphen: no space, quote, newline, dollar, or
# backtick, so the value cannot change the config file's shape.
siem_host_ok() {
  h=${1:-}
  [ -n "$h" ] || return 1
  [ "${#h}" -le 253 ] || return 1
  case "$h" in
    *[!A-Za-z0-9.:-]*) return 1 ;;
  esac
  case "$h" in
    *[A-Za-z0-9]*) return 0 ;;
    *) return 1 ;;
  esac
}

siem_canon_uint() {
  siem_canon=$1
  while [ "${#siem_canon}" -gt 1 ] && [ "${siem_canon#0}" != "$siem_canon" ]; do
    siem_canon=${siem_canon#0}
  done
}

siem_port_ok() {
  p=${1:-}
  case "$p" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "${#p}" -le 5 ] || return 1
  siem_canon_uint "$p"
  [ "$siem_canon" -ge 1 ] && [ "$siem_canon" -le 65535 ]
}

siem_device_ok() {
  d=${1:-}
  case "$d" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "${#d}" -le 18 ]
}

siem_material_present() {
  [ -n "${SIEM_CLIENT_CERT_B64:-}" ] && [ -n "${SIEM_CLIENT_KEY_B64:-}" ] \
    && [ -n "${SIEM_CA_CERT_B64:-}" ] && [ -n "${SIEM_DEVICE_ID:-}" ] \
    && [ -n "${SIEM_HOST:-}" ] && [ -n "${SIEM_PORT:-}" ]
}

siem_endpoint_ok() {
  siem_host_ok "${SIEM_HOST:-}" || return 1
  siem_port_ok "${SIEM_PORT:-}" || return 1
  siem_device_ok "${SIEM_DEVICE_ID:-}" || return 1
  return 0
}

siem_start() {
  if ! siem_material_present; then
    siem_log "SIEM_HOST, SIEM_PORT, SIEM_DEVICE_ID, or cert material is unset; skipping agent"
    return 0
  fi
  if ! siem_endpoint_ok; then
    siem_log "SIEM_HOST, SIEM_PORT, or SIEM_DEVICE_ID is invalid; skipping agent"
    return 0
  fi
  if [ ! -x "$SIEM_BIN" ]; then
    siem_log "agent binary missing; skipping"
    return 0
  fi
  if [ ! -u /usr/local/bin/siem-agent-start ]; then
    siem_log "cannot drop privileges to scs-siem; skipping agent"
    return 0
  fi
  # The helper forks the agent and returns as the service user.
  /usr/local/bin/siem-agent-start || siem_log "could not start the agent as scs-siem; skipping"
  return 0
}

if [ "${SIEM_ENABLED:-}" != "0" ]; then
  if [ "${SIEM_ENABLED:-}" = "1" ] \
    || [ -n "${SIEM_CLIENT_CERT_B64:-}" ] \
    || [ -n "${SIEM_CLIENT_KEY_B64:-}" ] \
    || [ -n "${SIEM_CA_CERT_B64:-}" ] \
    || [ -n "${SIEM_DEVICE_ID:-}" ] \
    || [ -n "${SIEM_HOST:-}" ] \
    || [ -n "${SIEM_PORT:-}" ]; then
    siem_start || true
  fi
fi

unset SIEM_CLIENT_KEY_B64 SIEM_CLIENT_CERT_B64 SIEM_CA_CERT_B64
export SCS_SIEM_WRAPPED=1
exec "$@"
