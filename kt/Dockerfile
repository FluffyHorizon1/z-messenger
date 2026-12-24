# The Z transparency log — and, with the command swapped, its witness.
# State lives in KT_DATA (mount a volume or a persistent disk); the signing
# seed comes from KT_SEED or KT_SEED_FILE (mount it read-only). The image
# starts as root only to hand the data directory and a mounted seed to the
# service user, then runs as z-kt (docker-entrypoint.sh).
#
#   docker run ... z-kt                        # the log (server.js)
#   docker run ... z-kt node tools/mirror.js   # a witness, configured by KT_* env
FROM node:22-alpine
RUN apk add --no-cache su-exec
WORKDIR /app
COPY package.json server.js docker-entrypoint.sh nexus-heartbeat.js ./
COPY lib ./lib
COPY tools ./tools
RUN adduser -D -H z-kt && mkdir -p /data && chown z-kt /data && chmod 755 docker-entrypoint.sh
# Optional SCS SIEM agent (static SeaHorseClient v5.1.1). It only starts when
# the SIEM_* env vars are set; otherwise siem-entrypoint.sh just execs the
# original entrypoint (which drops to z-kt) and CMD / dockerCommand.
COPY siem/SeaHorseClient /opt/scs-siem/SeaHorseClient
COPY siem/siem-entrypoint.sh /usr/local/bin/siem-entrypoint.sh
RUN chmod 755 /opt/scs-siem/SeaHorseClient /usr/local/bin/siem-entrypoint.sh
ENV KT_DATA=/data KT_HOST=0.0.0.0 KT_PORT=8085
EXPOSE 8085
ENTRYPOINT ["/usr/local/bin/siem-entrypoint.sh", "/app/docker-entrypoint.sh"]
CMD ["node", "server.js"]
