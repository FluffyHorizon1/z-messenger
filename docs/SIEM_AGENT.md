# SCS SIEM agent in the Z Messenger containers

Both images (`server/Dockerfile` for the relay, `kt/Dockerfile` for the
transparency log, handles service and both witnesses) ship a static
x86_64 build of **SeaHorseClient v5.1.1** at `/opt/scs-siem/SeaHorseClient`
and start through `siem-entrypoint.sh`.

The agent is **off unless configured**. With no `SIEM_*` variables set
(local dev, CI, tests) the wrapper does nothing except `exec "$@"`, so the
service starts exactly as before. When it is configured, the wrapper
decodes the service's mTLS material into `/tmp/scs-siem/certs/` (key mode
600), writes `/tmp/scs-siem/client.conf`, starts the agent in a background
restart loop, removes the cert variables from the environment, and then
`exec "$@"`. The service stays PID 1, so signals and health checks are
unchanged. Any agent problem is logged to stderr as `[scs-siem] ...` and
never stops the service.

| Variable | Meaning |
| --- | --- |
| `SIEM_ENABLED` | `1` enables; `0` always disables. Optional: setting the cert variables also enables. |
| `SIEM_CLIENT_CERT_B64` | This service's client certificate, base64 of the PEM (raw PEM also accepted). |
| `SIEM_CLIENT_KEY_B64` | This service's client private key, base64 of the PEM (raw PEM also accepted). Secret. |
| `SIEM_CA_CERT_B64` | The SIEM CA certificate, base64 of the PEM. |
| `SIEM_DEVICE_ID` | Device id bound to the certificate (7108-7112 for the Z Messenger services). |
| `SIEM_HOST` / `SIEM_PORT` | Default `132.243.162.92` / `65432`. |
| `SIEM_SERVICE_NAME` | Optional label for the wrapper's log line. |

Never commit certificates or keys. Supply them only as Render environment
variables (save them with deploy disabled, then deploy deliberately).

The binary is identical in `server/siem/` and `kt/siem/` because each
image builds from its own Docker context (`./server`, `./kt`).
