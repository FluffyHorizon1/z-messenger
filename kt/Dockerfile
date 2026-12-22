# The Z transparency log — and, with the command swapped, its witness.
# The entrypoint starts as root, may start the SIEM agent as scs-siem, then
# runs the service as z-kt. Render's Docker command replaces CMD only, so
# `node tools/mirror.js` is still passed to this entrypoint.
#
#   docker run ... z-kt                        # the log (server.js)
#   docker run ... z-kt node tools/mirror.js   # a witness, configured by KT_* env
#
# State lives in KT_DATA. A root-owned mount is handed to z-kt before the
# drop. The SCS SIEM client is not in the build context. Pass both of
# SEAHORSE_CLIENT_URL and SEAHORSE_CLIENT_SHA256 to fetch it while building.
# With either left empty the image is built without the agent and the
# entrypoint skips it.
FROM node:22-alpine
# Pinned to the su-exec build in Alpine 3.25 (node:22-alpine). setpriv is
# already in that base image; su-exec is the drop used here.
RUN apk add --no-cache 'su-exec=0.3-r0'
WORKDIR /app
COPY package.json server.js docker-entrypoint.sh ./
COPY lib ./lib
COPY tools ./tools
COPY siem/siem-entrypoint.sh /usr/local/bin/siem-entrypoint.sh
COPY siem/siem-agent-run /usr/local/bin/siem-agent-run
RUN set -eu; \
    siem_shell=/sbin/nologin; \
    if [ ! -x "$siem_shell" ]; then siem_shell=/bin/false; fi; \
    adduser -D -H z-kt; \
    addgroup -S scs-siem; \
    adduser -S -D -H -G scs-siem -h /run/scs-siem -s "$siem_shell" scs-siem; \
    mkdir -p /data /opt/scs-siem /run/scs-siem; \
    chown z-kt /data; \
    chown scs-siem:scs-siem /run/scs-siem; \
    chmod 700 /run/scs-siem; \
    chmod 755 docker-entrypoint.sh /usr/local/bin/siem-entrypoint.sh /usr/local/bin/siem-agent-run; \
    chown root:root /usr/local/bin/siem-entrypoint.sh /usr/local/bin/siem-agent-run; \
    su-exec scs-siem true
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
ENTRYPOINT ["/usr/local/bin/siem-entrypoint.sh", "z-kt"]
CMD ["node", "server.js"]
