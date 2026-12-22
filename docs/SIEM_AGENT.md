# SCS SIEM agent in the Z Messenger containers

The relay image (`server/Dockerfile`) and the transparency-log image
(`kt/Dockerfile`, also used by the handles service and both witnesses) can
start [SeaHorseClient](https://github.com/FluffyHorizon1/SecureSeaHorseSIEM)
next to the Node service. The client is fetched when the image is built. It
is not stored in this repository.

The agent is off unless configured. With no `SIEM_*` variables set (local
dev, CI, tests) `siem-entrypoint.sh` only `exec`s the service command. When
the agent is configured, a helper running as its own user writes the mTLS
material under `/tmp/scs-siem` (directory mode `0700`, `client.key` mode
`0600`), starts SeaHorseClient there, and the service command runs as the
service user. The service stays the process it was going to be, so signals
and health checks are unchanged. Any agent problem is logged to stderr as
`[scs-siem] ...` and does not stop the service.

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

## Users

| Image | Service user | Agent user |
| --- | --- | --- |
| `server/Dockerfile` | `node` (`USER node`) | `scs-siem` |
| `kt/Dockerfile` | `z-kt` (`USER z-kt`) | `scs-siem` |

Render's Docker command on the witnesses is `node tools/mirror.js`. That
replaces the image entrypoint and runs as the image user, so the witness
is `z-kt` and not root. `kt/tools/mirror.js` starts `siem-entrypoint.sh`
itself unless `SCS_SIEM_WRAPPED=1` is already set. The entrypoint exports
that variable before `exec`, so a witness that does go through the
entrypoint does not start the agent twice.

The entrypoint does not write the key. `/usr/local/bin/siem-agent-start` is
setuid and setgid `scs-siem` (it is not setuid root). It ignores its
arguments, drops to `scs-siem`, and execs only `/usr/local/bin/siem-agent-run`. That runner
creates `/tmp/scs-siem` mode `0700`, writes `client.key` mode `0600`, and
re-execs itself so the long-running process environment does not keep the
key material. The service user is not root and cannot open that directory.
A directory at that path owned by someone else is refused.

`su-exec` remains in the log image for the case where the container is
started as root: `docker-entrypoint.sh` can then chown a data directory and
drop to `z-kt`. It cannot change user when the process is already `z-kt` or
`node`, which is why the agent has its own setuid helper instead of a
second `su-exec` from the service process.

`/usr/local/bin/z-kt-prepare` is setuid root and chowns only the compiled-in
path `/data`. The witness calls it from `mirror.js` because Render does not
run the entrypoint. Arguments and the environment are ignored. A root-owned
`KT_SEED_FILE`, and a data directory other than `/data`, are still handled
only when the container is started as root. The Render blueprints pass the
signing seed in the environment and mount the disk at `/data`.

On the witness path, `mirror.js` puts `SIEM_CLIENT_KEY_B64`,
`SIEM_CLIENT_CERT_B64`, and `SIEM_CA_CERT_B64` only in the entrypoint's
explicit environment and deletes them from `process.env` before that spawn.
When any of them was set, the witness then re-execs itself. Linux keeps the
original environment in `/proc/<pid>/environ` until the process image is
replaced; the re-exec is what clears that copy. No other code under `kt/`
or `server/` reads those three variables.

## Agent stderr

The restart loop appends the client's stderr to `/tmp/scs-siem/agent.err`.
When that file grows past 1 MiB, the loop keeps the last 1 MiB as
`agent.err.1` and truncates the live file, including while a run is still
writing. A crash every 10 seconds cannot accumulate past those two files.
One run can still write a burst before the next check; the following check
cuts it back.

## Older revisions

Commits already on this branch still contain the previous client binary and
a hardcoded endpoint. This change does not rewrite that history.
