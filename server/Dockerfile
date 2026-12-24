# Z relay — zero-knowledge, RAM-only. Runs fine with a read-only root fs.
FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json* ./
RUN npm install --omit=dev --no-audit --no-fund
COPY server.js push.js pages.js nexus-heartbeat.js ./
# Optional SCS SIEM agent (static SeaHorseClient v5.1.1). It only starts when
# the SIEM_* env vars are set; otherwise siem-entrypoint.sh just execs CMD.
COPY siem/SeaHorseClient /opt/scs-siem/SeaHorseClient
COPY siem/siem-entrypoint.sh /usr/local/bin/siem-entrypoint.sh
RUN chmod 755 /opt/scs-siem/SeaHorseClient /usr/local/bin/siem-entrypoint.sh
USER node
# Render/Fly inject $PORT; locally we default to 8080.
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s \
  CMD wget -qO- "http://127.0.0.1:${PORT:-8080}/health" || exit 1
ENTRYPOINT ["/usr/local/bin/siem-entrypoint.sh"]
CMD ["node", "server.js"]
