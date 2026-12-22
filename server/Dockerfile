# Z relay — zero-knowledge, RAM-only. Runs fine with a read-only root fs.
# The process user is `node`. The optional SCS SIEM agent runs as its own
# user, scs-siem, so this process cannot read the client key.
#
# The client binary is not in the build context. Pass both of
# SEAHORSE_CLIENT_URL and SEAHORSE_CLIENT_SHA256 to fetch it while building.
# With either left empty the image is built without the agent and the
# entrypoint skips it.
FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json* ./
RUN npm install --omit=dev --no-audit --no-fund
COPY server.js push.js pages.js apns.js ./
COPY siem/siem-entrypoint.sh /usr/local/bin/siem-entrypoint.sh
COPY siem/siem-agent-run /usr/local/bin/siem-agent-run
COPY siem/siem-agent-start.c /tmp/siem-agent-start.c
RUN set -eu; \
    apk add --no-cache su-exec; \
    siem_shell=/sbin/nologin; \
    if [ ! -x "$siem_shell" ]; then siem_shell=/bin/false; fi; \
    addgroup -S scs-siem; \
    adduser -S -D -H -G scs-siem -h /tmp/scs-siem -s "$siem_shell" scs-siem; \
    mkdir -p /opt/scs-siem; \
    chmod 755 /usr/local/bin/siem-entrypoint.sh /usr/local/bin/siem-agent-run; \
    chown root:root /usr/local/bin/siem-entrypoint.sh /usr/local/bin/siem-agent-run; \
    apk add --no-cache --virtual .siem-build gcc musl-dev; \
    gcc -O2 -s -Wall -Werror -o /usr/local/bin/siem-agent-start /tmp/siem-agent-start.c; \
    rm -f /tmp/siem-agent-start.c; \
    chown scs-siem:scs-siem /usr/local/bin/siem-agent-start; \
    chmod 6755 /usr/local/bin/siem-agent-start; \
    apk del .siem-build; \
    [ -u /usr/local/bin/siem-agent-start ]; \
    [ -g /usr/local/bin/siem-agent-start ]; \
    [ "$(stat -c '%u' /usr/local/bin/siem-agent-start)" = "$(id -u scs-siem)" ]; \
    [ "$(stat -c '%g' /usr/local/bin/siem-agent-start)" = "$(id -g scs-siem)" ]; \
    out=$(su-exec node /usr/local/bin/siem-agent-run 2>&1 || true); \
    printf '%s\n' "$out" | grep -q 'refusing to run the agent as node'; \
    out=$(su-exec scs-siem /usr/local/bin/siem-agent-run 2>&1 || true); \
    printf '%s\n' "$out" | grep -q 'unset; skipping agent'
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
USER node
# Render/Fly inject $PORT; locally we default to 8080.
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s \
  CMD wget -qO- "http://127.0.0.1:${PORT:-8080}/health" || exit 1
ENTRYPOINT ["/usr/local/bin/siem-entrypoint.sh"]
CMD ["node", "server.js"]
