#!/bin/sh
# Root entrypoint for the relay (service user "node") and the KT image
# (service user "z-kt").
#
# Render's Docker command replaces the image CMD and is passed here as
# "$@", so `node tools/mirror.js` still reaches this script. The process
# starts as root, may start SeaHorseClient as scs-siem, then replaces
# itself with the service command via su-exec.
#
# $1 is the service account, baked into ENTRYPOINT. The rest is the command.

set -eu

SIEM_BIN=/opt/scs-siem/SeaHorseClient
SIEM_DIR=/run/scs-siem
SIEM_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Deploy compatibility for the live Render services: they were configured for
# the 18 Dec agent image, which defaulted SIEM_HOST/SIEM_PORT to the SCS SIEM
# endpoint. This image's agent has no built-in endpoint, so without these the
# agent would be skipped on z-handles. An explicit SIEM_HOST/SIEM_PORT wins.
: "${SIEM_HOST:=132.243.162.92}"
: "${SIEM_PORT:=65432}"
export SIEM_HOST SIEM_PORT

# Deploy compatibility for the live Render services: they were configured for
# the 18 Dec agent image, which defaulted SIEM_HOST/SIEM_PORT to the SCS SIEM
# endpoint. This image's agent has no built-in endpoint, so without these the
# agent would be skipped on z-handles. An explicit SIEM_HOST/SIEM_PORT wins.
: "${SIEM_HOST:=132.243.162.92}"
: "${SIEM_PORT:=65432}"
export SIEM_HOST SIEM_PORT

siem_log() { echo "[scs-siem] $*" >&2; }

SIEM_SERVICE_USER=${1:-}
if [ -z "$SIEM_SERVICE_USER" ]; then
  siem_log "entrypoint needs the service user"
  exit 1
fi
shift
if [ "$#" -eq 0 ]; then
  siem_log "entrypoint needs a command"
  exit 1
fi

# Hostname, IPv4, or IPv6. Letters, digits, dot, colon, hyphen only.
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
  siem_host=$SIEM_HOST
  siem_canon_uint "$SIEM_PORT"
  siem_port=$siem_canon
  siem_canon_uint "$SIEM_DEVICE_ID"
  siem_device=$siem_canon
  return 0
}

# /run/scs-siem is created at image build, mode 0700, owner scs-siem.
# A symlink, or a directory owned by anyone else, is refused. A missing
# directory (a fresh /run mount) is created the same way.
siem_dir_ok() {
  if [ -L "$SIEM_DIR" ]; then
    siem_log "refusing symlink $SIEM_DIR"
    return 1
  fi
  if [ -d "$SIEM_DIR" ]; then
    owner=$(stat -c '%u' "$SIEM_DIR") || return 1
    want=$(id -u scs-siem) || return 1
    if [ "$owner" != "$want" ]; then
      siem_log "refusing $SIEM_DIR not owned by scs-siem"
      return 1
    fi
    chmod 700 "$SIEM_DIR" || return 1
    return 0
  fi
  if [ -e "$SIEM_DIR" ]; then
    siem_log "refusing non-directory $SIEM_DIR"
    return 1
  fi
  mkdir -m 700 "$SIEM_DIR" || return 1
  chown scs-siem:scs-siem "$SIEM_DIR" || return 1
  chmod 700 "$SIEM_DIR" || return 1
}

siem_unset_b64() {
  # Names only. The pattern cannot match a value, and the case below
  # rejects anything that is not a SIEM_*_B64 variable name.
  # shellcheck disable=SC2086
  names=$(env | sed -n 's/^\(SIEM_[A-Za-z0-9_]\{1,\}_B64\)=.*/\1/p' || true)
  for name in $names; do
    case "$name" in
      SIEM_*_B64) unset "$name" ;;
    esac
  done
  unset SIEM_CLIENT_KEY_B64 SIEM_CLIENT_CERT_B64 SIEM_CA_CERT_B64
}

# Hand the log/witness disk and a mounted seed to z-kt. Root only.
kt_prepare() {
  [ "$SIEM_SERVICE_USER" = "z-kt" ] || return 0
  [ "$(id -u)" = 0 ] || return 0
  for d in "${KT_DATA:-/data}" "${KT_MIRROR_DIR:-}"; do
    if [ -n "$d" ]; then
      mkdir -p "$d"
      chown z-kt "$d"
    fi
  done
  if [ -n "${KT_SEED_FILE:-}" ] && [ -r "$KT_SEED_FILE" ]; then
    cp "$KT_SEED_FILE" /tmp/z-kt.seed
    chown z-kt /tmp/z-kt.seed
    chmod 400 /tmp/z-kt.seed
    KT_SEED_FILE=/tmp/z-kt.seed
    export KT_SEED_FILE
  fi
}

siem_start_agent() {
  if [ "${SIEM_ENABLED:-}" = "0" ]; then
    return 0
  fi
  if [ "${SIEM_ENABLED:-}" != "1" ] \
    && [ -z "${SIEM_CLIENT_CERT_B64:-}" ] \
    && [ -z "${SIEM_CLIENT_KEY_B64:-}" ] \
    && [ -z "${SIEM_CA_CERT_B64:-}" ] \
    && [ -z "${SIEM_DEVICE_ID:-}" ] \
    && [ -z "${SIEM_HOST:-}" ] \
    && [ -z "${SIEM_PORT:-}" ]; then
    return 0
  fi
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
  [ "$(id -u)" = 0 ] || {
    siem_log "not root; skipping agent"
    return 0
  }
  command -v su-exec >/dev/null 2>&1 || {
    siem_log "su-exec missing; skipping agent"
    return 0
  }
  if ! siem_dir_ok; then
    return 0
  fi
  # The writer is short-lived and must not inherit the service's other
  # secrets. env -i passes only PATH, the key material, and the validated
  # endpoint. The long-running agent is started the same way, without the
  # key material.
  if ! env -i \
    "PATH=$SIEM_PATH" \
    "SIEM_HOST=$siem_host" \
    "SIEM_PORT=$siem_port" \
    "SIEM_DEVICE_ID=$siem_device" \
    "SIEM_CLIENT_CERT_B64=${SIEM_CLIENT_CERT_B64}" \
    "SIEM_CLIENT_KEY_B64=${SIEM_CLIENT_KEY_B64}" \
    "SIEM_CA_CERT_B64=${SIEM_CA_CERT_B64}" \
    su-exec scs-siem /usr/local/bin/siem-agent-run setup; then
    siem_log "could not prepare agent config; skipping agent"
    return 0
  fi
  siem_label=
  case "${SIEM_SERVICE_NAME:-}" in
    ''|*[!A-Za-z0-9._-]*) ;;
    *) siem_label=$SIEM_SERVICE_NAME ;;
  esac
  if [ -n "$siem_label" ]; then
    setsid env -i \
      "PATH=$SIEM_PATH" \
      "SIEM_HOST=$siem_host" \
      "SIEM_PORT=$siem_port" \
      "SIEM_DEVICE_ID=$siem_device" \
      "SIEM_SERVICE_NAME=$siem_label" \
      su-exec scs-siem /usr/local/bin/siem-agent-run loop &
  else
    setsid env -i \
      "PATH=$SIEM_PATH" \
      "SIEM_HOST=$siem_host" \
      "SIEM_PORT=$siem_port" \
      "SIEM_DEVICE_ID=$siem_device" \
      su-exec scs-siem /usr/local/bin/siem-agent-run loop &
  fi
  siem_log "agent started as scs-siem for device ${siem_device}${siem_label:+ ($siem_label)} -> ${siem_host}:${siem_port}"
  return 0
}

if [ "${SCS_SIEM_WRAPPED:-}" != "1" ]; then
  kt_prepare || true
  siem_start_agent || true
fi
siem_unset_b64 || true
export SCS_SIEM_WRAPPED=1

# Optional SCS Nexus heartbeat (see nexus-heartbeat.js). Starts only when
# NEXUS_INGEST_TOKEN is set, as its own background node process, so it can
# never stop or hold up the service. Output goes to stderr with a prefix.
if [ -n "${NEXUS_INGEST_TOKEN:-}" ] && [ -f /app/nexus-heartbeat.js ] && command -v node >/dev/null 2>&1; then
  # Run it as the service user, not root, when the entrypoint is root.
  if [ "$(id -u)" = 0 ] && command -v su-exec >/dev/null 2>&1; then
    su-exec "$SIEM_SERVICE_USER" node /app/nexus-heartbeat.js </dev/null >/dev/null &
  else
    node /app/nexus-heartbeat.js </dev/null >/dev/null &
  fi
fi


if [ "$(id -u)" = 0 ]; then
  exec su-exec "$SIEM_SERVICE_USER" "$@"
fi
exec "$@"
