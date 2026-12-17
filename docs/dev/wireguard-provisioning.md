# Per-device WireGuard provisioning (exit side)

Status: **service and tests written, not deployed.** Nothing in this repo
contacts or probes a host. Install steps are in
[`docs/runbooks/wireguard-exit.md`](../runbooks/wireguard-exit.md); the exit
itself is described in [`wireguard-exit.md`](wireguard-exit.md).

A device that wants to use the in-app tunnel registers its own WireGuard
**public** key with the exit and gets back the tunnel configuration. The
device's private key never leaves the device. No Z identity, handle, device
id, push token, phone number or payment record is part of the request.

Code: `app/tool/exit/provision/` (Node standard library only, Node >= 20).
Tests: `npm test` in that folder, and `app/tool/exit/test/peers_test.sh` for
the root-side helper.

## Why proof of work

There is nothing to authenticate a device with that would not also identify
it. Instead each registration has to spend a little CPU on *that* key
(hashcash), which makes bulk registration costly, and is rate limited in
memory. Tokens are never stored. A used challenge's random id is kept in RAM
until it expires, so a token cannot be replayed.

## API

Base URL: `https://<provisioning host>:<port>` (a name with a certificate
from a public CA; the app is built with it as `ZWG_PROVISION_URL`). All
bodies are JSON. Every response carries `cache-control: no-store`.

### `GET /v1/wg/challenge`

```json
{
  "challenge": "v1.20.1800000300.<id>.<mac>",
  "difficulty": 20,
  "expiresInSeconds": 300,
  "algorithm": "sha256-leading-zero-bits"
}
```

`challenge` is opaque to the device (it is `v1`, difficulty, expiry, a random
id and a MAC, dot separated). It is valid once, for 300 s by default.

### Solving it

Find a decimal `counter` (digits only, at most 16) such that the SHA-256 of the
ASCII string

```
<challenge>:<device public key, base64>:<counter>
```

has at least `difficulty` leading zero bits. The default of 20 is about a
million hashes, around a second on a recent phone. The service never asks for
more than **22** (the most the app will work for) and refuses a configuration
above it. The token is
`<challenge>:<counter>`. Reference vector (difficulty 12, from the test suite):

| | |
|---|---|
| challenge | `v1.12.1800000300.AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBB` |
| public key | `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=` |
| counter | `1406` |
| digest | `000ae7baf8155af7278d64e603458defe172e6abbb00a9cceaf41ac92c613b53` |

(The vector uses a made-up challenge, so it only checks the hashing, not the MAC.)

### `POST /v1/wg/register`

Request, `content-type: application/json`, at most 1024 bytes, exactly these
two members:

```json
{ "pubkey": "<base64 of 32 bytes>", "token": "<challenge>:<counter>" }
```

Success, **200**, exactly these five members and no others (the app's reply
parser rejects unknown members):

```json
{
  "address": "10.77.0.2/32",
  "serverPublicKey": "<base64 of 32 bytes>",
  "endpoint": "<exit host>:51821",
  "allowedIPs": "10.77.0.1/32",
  "keepalive": 25
}
```

`allowedIPs` is one /32 string, the exit's own tunnel address; the app derives
the relay hop from it. `keepalive` is between 10 and 120 seconds (25 by
default); anything else the exit side produces becomes 25.

Registering the same key again returns the same address (idempotent), but not
more often than once per 30 s per key. The service re-validates everything the
root-side helper returns before it reaches a device.

The app should accept an answer only if `endpoint` and `serverPublicKey` equal
the values it was built with (`ZWG_ENDPOINT`, `ZWG_SERVER_PUBKEY`), so that a
wrong or hijacked provisioning host cannot point a device somewhere else.

Errors (JSON `{"error": "<code>"}`; a retry-after header, in seconds, where it
helps):

| status | `error` | meaning |
|---|---|---|
| 400 | `bad_request` | not JSON, extra or missing members, wrong type |
| 400 | `bad_key` | not base64 of exactly 32 bytes |
| 403 | `token_invalid` | forged, expired, already used, wrong key, or too little work |
| 404 | `not_found` | any other path |
| 405 | `method_not_allowed` | wrong method on `/v1/wg/register` |
| 413 | `too_large` | body over 1024 bytes |
| 415 | `bad_request` | content type is not `application/json` |
| 429 | `key_cooldown` | the same key, again within 30 s |
| 429 | `rate_limited` | per-source, per-network or global limit; wait `retry-after` |
| 503 | `busy` | too many registrations in flight |
| 503 | `unavailable` | the exit could not add the peer, or has no free address right now; retry later (`retry-after`, 300 s when the pool is full) |
| 500 | `internal` | unexpected |

A request that is rate limited or still in cooldown does **not** use up its
token. After a 503 the same token is spent, so ask for a new challenge. The
app must back off, never loop tightly.

### `GET /healthz`

`{"ok":true}`.

## What is stored and logged

- **Stored on disk:** only the peer list the exit already had: public key,
  tunnel address, time added and, once the peer has connected, the time of its
  last handshake (`/var/lib/zexit/peers.db`, mode 600). No account,
  identity or contact data.
- **In RAM only:** used challenge ids until expiry, per-key cooldowns (keyed
  hash), rate-limit buckets keyed by a keyed hash of the source (an IPv4
  address or an IPv6 /64) or of the wider network (an IPv4 /24 or an IPv6
  /48) under a secret generated at start-up. All of it is
  gone after a restart.
- **Logged:** aggregate counters and error codes. No address, key, token or
  challenge. Test: `privacy: logs and counters carry no IP, key, token or
  challenge`.
- The TLS front end has no `log` line and no stats socket.
- The exit can see a device's network address (it carries the tunnel). This
  does not change the limits described under "Metadata" in
  `wireguard-exit.md`.

## Privilege split

- `zexit-provision.service`: Node, user `zprov`, listens on loopback only,
  no capabilities, no write access, no shell-outs.
- `zexit-register.socket` + `zexit-register@.service`: the only door to the
  root side. A socket-activated one-shot per connection runs
  `provision/zexit-register-helper`, which accepts one line (a key of at most
  64 characters), validates it, passes it to `add-peer.sh` as an argument (no
  eval) and returns its JSON or `{"error": "..."}`. Capability bounding set
  `CAP_NET_ADMIN` only, `ReadWritePaths` limited to `/var/lib/zexit` and
  `/etc/wireguard`.
- `haproxy-zprov.service`: TLS (>= 1.2) on the exit's public address, plain HTTP
  to loopback, replaces any client `X-Forwarded-For`, only passes `/v1/wg/*`
  and `/healthz`.

## Limits (defaults, all in `provision.env.example`)

| setting | default |
|---|---|
| difficulty | 20 bits (8 to 22 allowed) |
| challenge lifetime | 300 s |
| registrations, global | burst 30, then 12 per minute |
| requests per source | burst 30, then 60 per minute |
| registrations per source (IPv4 address or IPv6 /64) | burst 5, then 30 per hour |
| registrations per network (IPv4 /24 or IPv6 /48) | burst 10, then 60 per hour |
| same key again | 30 s |
| in flight / connections | 8 / 256 |
| body | 1024 bytes |

### Values shared with the app

These are fixed in code (`server.js`) and must stay inside what the app
accepts. The app gives up on a challenge above its maximum difficulty and on a
reply with a keepalive outside its range, so the service cannot go past them.

| value | service | app |
|---|---|---|
| difficulty | 8 to 22, default 20 | works for at most 22 |
| keepalive | 10 to 120, default 25 | accepts 10 to 120 |
| challenge length | about 60 characters | at most 128 |

## Address pool

The tunnel subnet is `10.77.0.0/20`: 4093 peers (every address except the
network, the broadcast and the exit's own `10.77.0.1`). Sizing: the global
limit alone allows about 17,000 registrations a day, so the pool is protected
by freeing addresses, not by size alone:

- A registration that never completes a handshake is freed after 6 hours
  (`ZEXIT_UNUSED_HOURS`), so unused registrations do not accumulate. An
  address held by a device that connects is kept until it has been idle for 30
  days.
- `prune-peers.sh` runs hourly (`zexit-prune.timer`) and keeps each peer's last
  handshake time in the peer list, so a restart of the interface does not make
  active peers look unused.
- Per-network limits (above) keep one network from claiming a large share of
  the allowance.
- The exit warns in the journal (counts only) when 80% of the pool
  (`ZEXIT_POOL_WARN_PCT`) is in use, from `add-peer.sh` and from each prune
  run. When no address is free, the helper answers `pool_full`, the service
  counts it in `pool_full` (see its `zprov_stats` line) and logs the code
  `pool_full`, and devices get 503 `unavailable` and stay on the direct
  connection until an address frees up. Alert on either.
- A device whose idle registration was freed registers again on its next
  refresh and gets a fresh address.
