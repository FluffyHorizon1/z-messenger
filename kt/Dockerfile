# The Z transparency log — and, with the command swapped, its witness.
# State lives in KT_DATA (mount a volume or a persistent disk); the signing
# seed comes from KT_SEED or KT_SEED_FILE (mount it read-only). The image
# user is z-kt, so Render's Docker command `node tools/mirror.js` is not
# root. Started as root, docker-entrypoint.sh still hands the data directory
# and a mounted seed to z-kt and then drops. Started as z-kt, z-kt-prepare
# chowns only the fixed mount /data.
#
#   docker run ... z-kt                        # the log (server.js)
#   docker run ... z-kt node tools/mirror.js   # a witness, configured by KT_* env
#
# The SCS SIEM client is not in the build context. Pass both of
# SEAHORSE_CLIENT_URL and SEAHORSE_CLIENT_SHA256 to fetch it while building.
# With either left empty the image is built without the agent and the
# entrypoint skips it.
FROM node:22-alpine
RUN apk add --no-cache su-exec
WORKDIR /app
COPY package.json server.js docker-entrypoint.sh ./
COPY lib ./lib
COPY tools ./tools
COPY siem/siem-entrypoint.sh /usr/local/bin/siem-entrypoint.sh
COPY siem/siem-agent-run /usr/local/bin/siem-agent-run
COPY siem/siem-agent-start.c /tmp/siem-agent-start.c
COPY siem/z-kt-prepare.c /tmp/z-kt-prepare.c
RUN set -eu; \
    siem_shell=/sbin/nologin; \
    if [ ! -x "$siem_shell" ]; then siem_shell=/bin/false; fi; \
    adduser -D -H z-kt; \
    addgroup -S scs-siem; \
    adduser -S -D -H -G scs-siem -h /tmp/scs-siem -s "$siem_shell" scs-siem; \
    mkdir -p /data /opt/scs-siem; \
    chown z-kt /data; \
    chmod 755 docker-entrypoint.sh /usr/local/bin/siem-entrypoint.sh /usr/local/bin/siem-agent-run; \
    chown root:root /usr/local/bin/siem-entrypoint.sh /usr/local/bin/siem-agent-run; \
    apk add --no-cache --virtual .siem-build gcc musl-dev; \
    gcc -O2 -s -Wall -Werror -o /usr/local/bin/siem-agent-start /tmp/siem-agent-start.c; \
    gcc -O2 -s -Wall -Werror -o /usr/local/bin/z-kt-prepare /tmp/z-kt-prepare.c; \
    rm -f /tmp/siem-agent-start.c /tmp/z-kt-prepare.c; \
    chown scs-siem:scs-siem /usr/local/bin/siem-agent-start; \
    chmod 6755 /usr/local/bin/siem-agent-start; \
    chown root:root /usr/local/bin/z-kt-prepare; \
    chmod 4755 /usr/local/bin/z-kt-prepare; \
    apk del .siem-build; \
    [ -u /usr/local/bin/siem-agent-start ]; \
    [ -g /usr/local/bin/siem-agent-start ]; \
    [ -u /usr/local/bin/z-kt-prepare ]; \
    [ "$(stat -c '%u' /usr/local/bin/siem-agent-start)" = "$(id -u scs-siem)" ]; \
    [ "$(stat -c '%g' /usr/local/bin/siem-agent-start)" = "$(id -g scs-siem)" ]; \
    [ "$(stat -c '%u' /usr/local/bin/z-kt-prepare)" = "0" ]; \
    out=$(su-exec z-kt /usr/local/bin/siem-agent-run 2>&1 || true); \
    printf '%s\n' "$out" | grep -q 'refusing to run the agent as z-kt'; \
    out=$(su-exec scs-siem /usr/local/bin/siem-agent-run 2>&1 || true); \
    printf '%s\n' "$out" | grep -q 'unset; skipping agent'; \
    chown root:root /data; \
    su-exec z-kt /usr/local/bin/z-kt-prepare; \
    [ "$(stat -c '%u' /data)" = "$(id -u z-kt)" ]
ARG SEAHORSE_CLIENT_URL=
ARG SEAHORSE_CLIENT_SHA256=
RUN set -eu; \
    if [ -z "${SEAHORSE_CLIENT_URL}" ] || [ -z "${SEAHORSE_CLIENT_SHA256}" ]; then \
      echo "SEAHORSE_CLIENT_URL or SEAHORSE_CLIENT_SHA256 is empty; not installing SeaHorseClient"; \
    else \
      case "${SEAHORSE_CLIENT_SHA256}" in \
        *[!0-9A-Fa-f]*) echo "SEAHORSE_CLIENT_SHA256 must be 64 hex characters"; exit 1 ;; \
      esac; \
      [ "${#SEAHORSE_CLIENT_SHA256}" -eq 64 ]; \
      wget -O /opt/scs-siem/SeaHorseClient "${SEAHORSE_CLIENT_URL}"; \
      printf '%s  %s\n' "${SEAHORSE_CLIENT_SHA256}" /opt/scs-siem/SeaHorseClient > /tmp/seahorse.sha256; \
      sha256sum -c /tmp/seahorse.sha256; \
      rm -f /tmp/seahorse.sha256; \
      chown root:root /opt/scs-siem/SeaHorseClient; \
      chmod 755 /opt/scs-siem/SeaHorseClient; \
    fi
ENV KT_DATA=/data KT_HOST=0.0.0.0 KT_PORT=8085
EXPOSE 8085
USER z-kt
ENTRYPOINT ["/usr/local/bin/siem-entrypoint.sh", "/app/docker-entrypoint.sh"]
CMD ["node", "server.js"]
