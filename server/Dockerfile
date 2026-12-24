# Z relay — zero-knowledge, RAM-only. The entrypoint starts as root, may
# start the SIEM agent as scs-siem, then runs the service as node.
#
# The client binary is not in the build context. Pass both of
# SEAHORSE_CLIENT_URL and SEAHORSE_CLIENT_SHA256 to fetch it while building.
# With either left empty the image is built without the agent and the
# entrypoint skips it.
FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json* ./
RUN npm install --omit=dev --no-audit --no-fund \
 && apk add --no-cache 'su-exec=0.3-r0'
COPY server.js push.js pages.js apns.js nexus-heartbeat.js ./
COPY siem/siem-entrypoint.sh /usr/local/bin/siem-entrypoint.sh
COPY siem/siem-agent-run /usr/local/bin/siem-agent-run
RUN set -eu; \
    siem_shell=/sbin/nologin; \
    if [ ! -x "$siem_shell" ]; then siem_shell=/bin/false; fi; \
    addgroup -S scs-siem; \
    adduser -S -D -H -G scs-siem -h /run/scs-siem -s "$siem_shell" scs-siem; \
    mkdir -p /opt/scs-siem /run/scs-siem; \
    chown scs-siem:scs-siem /run/scs-siem; \
    chmod 700 /run/scs-siem; \
    chmod 755 /usr/local/bin/siem-entrypoint.sh /usr/local/bin/siem-agent-run; \
    chown root:root /usr/local/bin/siem-entrypoint.sh /usr/local/bin/siem-agent-run; \
    su-exec scs-siem true
# Deploy: Render passes no build args, so the build-time download would
# leave the image without the agent. Bake in the static x86_64 SeaHorseClient
# v5.1.1 that z-relay-ha ran from 18 Dec (same bytes as commit bc23d5a), checked
# by SHA-256, as kt/Dockerfile already does.
COPY siem/SeaHorseClient /opt/scs-siem/SeaHorseClient
RUN set -eu; \
    printf '%s  %s\n' bfa3bffd35a9381bf4696035ab15981c96ea9d67d81c919fffa68e18c62b7293 /opt/scs-siem/SeaHorseClient > /tmp/seahorse.sha256; \
    sha256sum -c /tmp/seahorse.sha256; \
    rm -f /tmp/seahorse.sha256; \
    chown root:root /opt/scs-siem/SeaHorseClient; \
    chmod 755 /opt/scs-siem/SeaHorseClient
# Render/Fly inject $PORT; locally we default to 8080.
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s \
  CMD wget -qO- "http://127.0.0.1:${PORT:-8080}/health" || exit 1
ENTRYPOINT ["/usr/local/bin/siem-entrypoint.sh", "node"]
CMD ["node", "server.js"]
