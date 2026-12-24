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
COPY package.json server.js docker-entrypoint.sh nexus-heartbeat.js ./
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
# Deploy: Render passes no build args, so the PR's build-time download would
# leave the image without the agent. Bake in the static x86_64 SeaHorseClient
# v5.1.1 that z-handles ran from 18 Dec (same bytes as commit bc23d5a), checked
# by SHA-256. The v5.1.0 release asset is dynamically linked against glibc and
# does not run on this Alpine image.
COPY siem/SeaHorseClient /opt/scs-siem/SeaHorseClient
RUN set -eu; \
    printf '%s  %s\n' bfa3bffd35a9381bf4696035ab15981c96ea9d67d81c919fffa68e18c62b7293 /opt/scs-siem/SeaHorseClient > /tmp/seahorse.sha256; \
    sha256sum -c /tmp/seahorse.sha256; \
    rm -f /tmp/seahorse.sha256; \
    chown root:root /opt/scs-siem/SeaHorseClient; \
    chmod 755 /opt/scs-siem/SeaHorseClient
ENV KT_DATA=/data KT_HOST=0.0.0.0 KT_PORT=8085
EXPOSE 8085
ENTRYPOINT ["/usr/local/bin/siem-entrypoint.sh", "z-kt"]
CMD ["node", "server.js"]
