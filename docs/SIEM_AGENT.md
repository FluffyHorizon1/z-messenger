# SCS SIEM agent in the Z Messenger containers

The relay image (`server/Dockerfile`) and the transparency-log image
(`kt/Dockerfile`, also used by the handles service and both witnesses) can
start [SeaHorseClient](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM)
next to the Node service. The client is fetched when the image is built. It
is not stored in this repository.

The agent is off unless configured. With no `SIEM_*` variables set (local
dev, CI, tests) the entrypoint only drops privileges and `exec`s the
service command. When the agent is configured, the root entrypoint has
`scs-siem` write the mTLS material under `/run/scs-siem` (directory mode
`0700`, `client.key` mode `0600`) and starts SeaHorseClient as that user
with a clean environment. The service command then runs as `z-kt` or
`node`. Any agent problem is logged to stderr as `[scs-siem] ...` and does
not stop the service.

## Build args

| Arg | Meaning |
| --- | --- |
| `SEAHORSE_CLIENT_URL` | HTTPS URL of the SeaHorseClient binary to fetch. |
| `SEAHORSE_CLIENT_SHA256` | Lower- or upper-case hex SHA-256 of that file (64 digits). |

Both default to empty. If either is empty, the image is built without
`/opt/scs-siem/SeaHorseClient` and the entrypoint skips the agent. If both
are set, the build downloads the file and checks it with `sha256sum -c`.
A mismatch fails the build.

The public release that attaches a `SeaHorseClient` asset is
[v5.1.0](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/releases/tag/v5.1.0):

- binary: `https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/releases/download/v5.1.0/SeaHorseClient`
- digest file: `https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/releases/download/v5.1.0/SHA256SUMS`

That `SHA256SUMS` file publishes this digest for `SeaHorseClient`:

```
229c828071bfdcfd0d33bc9ba3043e525893f402072decde74ea56ee93eb674c
```

The v5.1.1 tag does not publish a `SeaHorseClient` asset. Pass another URL
and its digest when you have a different build. The Dockerfiles do not
embed either value.

```
docker build \
  --build-arg SEAHORSE_CLIENT_URL=https://github.com/FluffyHorizon1/SecureSeaHorseSIEM/releases/download/v5.1.0/SeaHorseClient \
  --build-arg SEAHORSE_CLIENT_SHA256=229c828071bfdcfd0d33bc9ba3043e525893f402072decde74ea56ee93eb674c \
  -f kt/Dockerfile kt
```

## Runtime environment

| Variable | Meaning |
| --- | --- |
| `SIEM_ENABLED` | `1` enables. `0` disables even when the other variables are set. Setting any of the variables below also enables. |
| `SIEM_HOST` | Required. Hostname, IPv4, or IPv6. Letters, digits, `.`, `:`, and `-` only, at most 253 characters. |
| `SIEM_PORT` | Required. Integer from 1 to 65535. Leading zeros are accepted and written as a decimal integer. |
| `SIEM_DEVICE_ID` | Required. Decimal integer, at most 18 digits. Leading zeros are written as a decimal integer. |
| `SIEM_CLIENT_CERT_B64` | This service's client certificate, base64 of the PEM (raw PEM also accepted). |
| `SIEM_CLIENT_KEY_B64` | This service's client private key, base64 of the PEM (raw PEM also accepted). Secret. |
| `SIEM_CA_CERT_B64` | The SIEM CA certificate, base64 of the PEM. |
| `SIEM_SERVICE_NAME` | Optional log label. Used only when it is a short token of letters, digits, `.`, `_`, and `-`. |

There is no default host, port, or device id. If the agent is enabled and
any required variable is unset, the entrypoint logs one line and skips the
agent. The same happens when the host, port, or device id fails the checks
above. The relay or witness still starts.

`SIEM_HOST` is checked before it is written into `client.conf`. Spaces,
quotes, newlines, `$`, and backticks are rejected with the rest of the
characters outside the set above.

Never commit certificates or keys. Supply them only as environment
variables on the host (on Render, save them with deploy disabled, then
deploy deliberately).

## Users and Render

| Image | Entrypoint drops to | Agent user |
| --- | --- | --- |
| `server/Dockerfile` | `node` | `scs-siem` |
| `kt/Dockerfile` | `z-kt` | `scs-siem` |

The image has no `USER`, so the entrypoint starts as root. It is
`/usr/local/bin/siem-entrypoint.sh` with the service account as its first
argument. On the KT image, while it is still root, it also hands `KT_DATA`
/ `KT_MIRROR_DIR` to `z-kt` and copies a root-owned `KT_SEED_FILE` the way
`docker-entrypoint.sh` used to. It then `exec`s `su-exec` (Alpine package
`su-exec=0.3-r0`) to become `z-kt` or `node` for the service command.

Render's docs describe `dockerCommand` as the command used instead of the
Dockerfile `CMD` ([Docker on Render](https://render.com/docs/docker),
[Blueprint spec](https://render.com/docs/blueprint-spec)). It is passed to
the image `ENTRYPOINT`. The witness blueprints keep
`dockerCommand: node tools/mirror.js`. That becomes
`siem-entrypoint.sh z-kt node tools/mirror.js`, and the witness process is
`z-kt`.

`/run/scs-siem` is created at image build, mode `0700`, owner `scs-siem`.
The entrypoint refuses a symlink or a directory owned by anyone else. A
missing directory is created with the same owner and mode. The short-lived
cert writer is `env -i` plus `su-exec scs-siem`: only `PATH`,
`SIEM_CLIENT_KEY_B64`, `SIEM_CLIENT_CERT_B64`, `SIEM_CA_CERT_B64`, and the
validated `SIEM_HOST`, `SIEM_PORT`, and `SIEM_DEVICE_ID`. It refuses to
write if its process environment contains anything else. The long-running
agent is started the same way without the key material: `PATH`,
`SIEM_HOST`, `SIEM_PORT`, `SIEM_DEVICE_ID`, and a safe `SIEM_SERVICE_NAME`.
The entrypoint then unsets every `SIEM_*_B64` variable and drops to the
service user, so those values are absent from both long-running processes.

`mirror.js` still deletes `SIEM_CLIENT_KEY_B64`, `SIEM_CLIENT_CERT_B64`,
and `SIEM_CA_CERT_B64` from `process.env` before it would spawn the
entrypoint. That covers a witness started without the image entrypoint.
The entrypoint sets `SCS_SIEM_WRAPPED=1` so the normal path does not start
the agent twice.

## Agent stderr

The restart loop appends the client's stderr to `/run/scs-siem/agent.err`.
When that file grows past 1 MiB, the loop keeps the last 1 MiB as
`agent.err.1` and truncates the live file, including while a run is still
writing. A crash every 10 seconds cannot accumulate past those two files.
One run can still write a burst before the next check; the following check
cuts it back.

## Older revisions

Commits already on this branch still contain the previous client binary and
a hardcoded endpoint. This change does not rewrite that history.
