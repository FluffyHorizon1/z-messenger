#!/bin/sh
# SCS SIEM container entrypoint wrapper (SeaHorseClient v5.1.1).
#
# Sits in front of the service's normal start command. When the SIEM env
# vars are present it decodes this service's mTLS material into
# /tmp/scs-siem, writes the agent config, and starts the agent in a quiet
# background restart loop. It then always exec's the original command, so
# PID 1, signal handling and health checks are exactly as before.
#
# Enable with SIEM_ENABLED=1, or simply by providing all of:
#   SIEM_CLIENT_CERT_B64  this service's client certificate (base64 PEM, or raw PEM)
#   SIEM_CLIENT_KEY_B64   this service's client private key (base64 PEM, or raw PEM)
#   SIEM_CA_CERT_B64      the SIEM CA certificate          (base64 PEM, or raw PEM)
#   SIEM_DEVICE_ID        the device id bound to the certificate (e.g. 7108)
# Optional:
#   SIEM_HOST (default 132.243.162.92)  SIEM_PORT (default 65432)
#   SIEM_SERVICE_NAME     label only, used in the wrapper's own messages
# SIEM_ENABLED=0 always disables the agent, even if certs are present.
#
# With none of those set (local dev, CI, tests) nothing is started and the
# wrapper is a plain "exec". Any agent failure is logged and ignored: the
# agent must never stop the Node.js service from starting.
#
# Never commit certificates or keys; they are supplied only as env vars.

SIEM_DIR=/tmp/scs-siem
SIEM_BIN=/opt/scs-siem/SeaHorseClient

siem_log() { echo "[scs-siem] $*" >&2; }

# Write $2 (base64 PEM or raw PEM) to file $1. Never prints the value.
siem_write_pem() {
  case "$2" in
    *"-----BEGIN"*) printf '%s\n' "$2" > "$1" ;;
    *) printf '%s' "$2" | base64 -d > "$1" 2>/dev/null ;;
  esac
  [ -s "$1" ] && grep -q -- '-----BEGIN' "$1"
}

siem_setup() {
  umask 077
  mkdir -p "$SIEM_DIR/certs" "$SIEM_DIR/state" || return 1
  chmod 700 "$SIEM_DIR" "$SIEM_DIR/certs" || return 1
  siem_write_pem "$SIEM_DIR/certs/ca.crt" "$SIEM_CA_CERT_B64" || return 1
  siem_write_pem "$SIEM_DIR/certs/client.crt" "$SIEM_CLIENT_CERT_B64" || return 1
  siem_write_pem "$SIEM_DIR/certs/client.key" "$SIEM_CLIENT_KEY_B64" || return 1
  chmod 644 "$SIEM_DIR/certs/ca.crt" "$SIEM_DIR/certs/client.crt" || return 1
  chmod 600 "$SIEM_DIR/certs/client.key" || return 1
  case "$SIEM_DEVICE_ID" in
    ''|*[!0-9]*) siem_log "SIEM_DEVICE_ID missing or not numeric"; return 1 ;;
  esac
  cat > "$SIEM_DIR/client.conf" <<EOF || return 1
# Written at container start by siem-entrypoint.sh
server_ip = ${SIEM_HOST:-132.243.162.92}
port      = ${SIEM_PORT:-65432}
device_id = $SIEM_DEVICE_ID
ca_path     = $SIEM_DIR/certs/ca.crt
client_crt  = $SIEM_DIR/certs/client.crt
client_key  = $SIEM_DIR/certs/client.key
log_file      = $SIEM_DIR/client.log
log_max_bytes = 1048576
log_max_files = 2
backoff_base_ms = 1000
backoff_max_ms  = 60000
hmac_enabled         = true
heartbeat_interval_s = 15
heartbeat_timeout_s  = 45
fim_enabled = true
process_monitor_enabled = true
connection_monitor_enabled = true
session_tracker_enabled = true
software_inventory_enabled = true
auth_log_enabled = true
auth_log_state_dir = $SIEM_DIR/state
EOF
  chmod 600 "$SIEM_DIR/client.conf" || return 1
  # Drop the secrets from the environment the service inherits.
  unset SIEM_CLIENT_KEY_B64 SIEM_CLIENT_CERT_B64 SIEM_CA_CERT_B64
  return 0
}

# Restart loop: reruns the agent if it ever exits. Runs as a background
# subshell; its own failures never reach the service.
siem_loop() {
  cd "$SIEM_DIR" || exit 0
  while :; do
    "$SIEM_BIN" --config "$SIEM_DIR/client.conf" >/dev/null 2>>"$SIEM_DIR/agent.err"
    sleep 10
  done
}

siem_start() {
  [ -x "$SIEM_BIN" ] || { siem_log "agent binary missing; skipping"; return 0; }
  if [ -z "${SIEM_CLIENT_CERT_B64:-}" ] || [ -z "${SIEM_CLIENT_KEY_B64:-}" ] \
     || [ -z "${SIEM_CA_CERT_B64:-}" ] || [ -z "${SIEM_DEVICE_ID:-}" ]; then
    siem_log "SIEM enabled but cert/key/CA/device id env vars incomplete; skipping agent"
    return 0
  fi
  if siem_setup; then
    siem_loop &
    siem_log "agent started for device $SIEM_DEVICE_ID${SIEM_SERVICE_NAME:+ ($SIEM_SERVICE_NAME)} -> ${SIEM_HOST:-132.243.162.92}:${SIEM_PORT:-65432}"
  else
    siem_log "could not prepare agent config (bad base64/PEM or /tmp not writable); skipping agent"
  fi
  return 0
}

if [ "${SIEM_ENABLED:-}" != "0" ]; then
  if [ "${SIEM_ENABLED:-}" = "1" ] || [ -n "${SIEM_CLIENT_CERT_B64:-}" ] \
     || [ -n "${SIEM_CLIENT_KEY_B64:-}" ] || [ -n "${SIEM_CA_CERT_B64:-}" ]; then
    siem_start || true
  fi
fi
unset SIEM_CLIENT_KEY_B64 SIEM_CLIENT_CERT_B64 SIEM_CA_CERT_B64

export SCS_SIEM_WRAPPED=1

# Optional SCS Nexus heartbeat (see nexus-heartbeat.js). Starts only when
# NEXUS_INGEST_TOKEN is set, as its own background node process, so it can
# never stop or hold up the service. Output goes to stderr with a prefix.
if [ -n "${NEXUS_INGEST_TOKEN:-}" ] && [ -f /app/nexus-heartbeat.js ] && command -v node >/dev/null 2>&1; then
  node /app/nexus-heartbeat.js </dev/null >/dev/null &
fi

exec "$@"
