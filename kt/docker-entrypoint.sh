#!/bin/sh
# The image user is z-kt. Started as root (docker run --user root), this
# script still does two chores and then drops to z-kt:
#
#   * a mounted volume or a cloud host's persistent disk arrives owned by
#     root, so the data directory (KT_DATA for the log, KT_MIRROR_DIR for a
#     witness) is handed to z-kt — the directory only; what is in it is
#     already z-kt's;
#   * a seed file mounted read-only from the host is root's, mode 600, so a
#     private copy readable by z-kt is made inside the container and
#     KT_SEED_FILE is pointed at it. The copy lives in the container's own
#     filesystem and goes with it.
#
# Started as z-kt, which is the image default and what Render's Docker
# command uses, the seed-file copy and a custom data path are skipped.
# z-kt-prepare still chowns the fixed mount /data. The witness command
# does not run this script; kt/tools/mirror.js calls that same helper.
set -e
if [ "$(id -u)" = "0" ]; then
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
    export KT_SEED_FILE=/tmp/z-kt.seed
  fi
  exec su-exec z-kt "$@"
fi
if [ -u /usr/local/bin/z-kt-prepare ]; then
  /usr/local/bin/z-kt-prepare || true
fi
exec "$@"
