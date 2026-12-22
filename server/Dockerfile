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
COPY server.js push.js pages.js apns.js ./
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
# Render/Fly inject $PORT; locally we default to 8080.
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s \
  CMD wget -qO- "http://127.0.0.1:${PORT:-8080}/health" || exit 1
ENTRYPOINT ["/usr/local/bin/siem-entrypoint.sh", "node"]
CMD ["node", "server.js"]
