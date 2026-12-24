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

The app uses the exit address it was built with (`ZWG_ENDPOINT`) in place of
the `endpoint` in the answer, and accepts an answer only if `serverPublicKey`
equals the key it was built with (`ZWG_SERVER_PUBKEY`), so that a wrong or
hijacked provisioning host cannot point a device at another exit.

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
| difficulty | 20 bits to start with (8 to 22 allowed); rises with pool fill, never above 22 |
| challenge lifetime | 300 s |
| registrations, global | burst 30, then 12 per minute |
| requests per source | burst 30, then 60 per minute |
| registrations per source (IPv4 address or IPv6 /64) | burst 5, then 30 per hour |
| registrations per network (IPv4 /24 or IPv6 /48) | burst 10, then 60 per hour |
| global allowance kept for other networks | 50%: a network past its first 2 registrations in the window may only draw the global bucket down to half |
| same key again | 30 s |
| in flight / connections | 8 / 256 |
| body | 1024 bytes |

### Values shared with the app

These are fixed in code (`server.js`) and must stay inside what the app
accepts. The app gives up on a challenge above its maximum difficulty and on a
reply with a keepalive outside its range, so the service cannot go past them.

| value | service | app |
|---|---|---|
| difficulty | 8 to 22, default 20, rising with pool fill but never above 22 | works for at most 22 |
| keepalive | 10 to 120, default 25 | accepts 10 to 120 |
| challenge length | about 60 characters | at most 128 |

## Address pool

The tunnel subnet is `10.77.0.0/16` (10.77.0.0 to 10.77.255.255): **65533
peers** (every address except the network, the broadcast and the exit's own
`10.77.0.1`). The app only checks that its address is a single `/32`, so the
size of the subnet is an exit-side choice.

### Sizing

Registrations that never connect are the ones that pile up, so the rate of
registrations times the time they are held must stay well below the pool:

| | |
|---|---|
| global registration rate | 12 per minute, after a burst of 30 |
| window before an unused registration is freed | 4 hours (240 min) |
| worst lag until the next prune | 11 minutes (every 10 minutes, plus up to 1 minute of delay) |
| registrations that can be unused at once | 12 x (240 + 11) + 30 = 3,042 |
| share of the pool | 3,042 / 65,533, about 4.6% |

The 80% warning therefore only fires when real devices or connected peers
take the pool, not from unused registrations alone. Devices that do connect
hold their address until idle for 9 days. If the number of active devices ever
approaches the pool, enlarge it (`WGZ_SUBNET`, `WGZ_PREFIX`).

### What keeps it from filling

- **Unused registrations are freed sooner.** A registration that never
  completes a handshake is freed after 4 hours (`ZEXIT_UNUSED_HOURS`). A peer
  that connected is freed once it has been idle for 9 days (`ZEXIT_IDLE_DAYS`),
  longer than the 7 days after which the app registers again.
- **Prune runs every ten minutes** (`zexit-prune.timer`) and keeps each peer's
  last handshake time in the peer list, so a restart of the interface does not
  make active peers look unused.
- **A full pool reuses the least recently used address** instead of refusing a
  new device. Order: peers that never connected (oldest registration first),
  then the peer whose last handshake is oldest. Never chosen: a peer that
  handshook within the last 10 minutes (`ZEXIT_PROTECT_SECONDS`; a connected
  device handshakes about every two minutes) and a registration made within
  the last 15 minutes (`ZEXIT_NEW_GRACE_SECONDS`), which has not had time to
  connect yet. If every peer is protected the helper answers `pool_full`.
- **Proof of work rises as the pool fills.** The service asks the helper how
  full the pool is (counts only, every 30 s and after registrations). Up to 50%
  it asks for the base difficulty; then it steps up at 50%, 70% and 85% full to
  22 (base 20: 20, 21, 22, 22), never above what the app accepts. A challenge
  asked for before a step is not honoured at the old price.
- **Per-network limits** (an IPv4 /24 or an IPv6 /48, above) apply before the
  global limit, and a network past its first two registrations may only draw
  the global allowance down to a reserve of half, so a few busy networks cannot
  leave other devices with nothing.
- **Warnings.** The exit warns in the journal (counts only) when 80% of the
  pool (`ZEXIT_POOL_WARN_PCT`) is in use, from `add-peer.sh` and from each
  prune run. The service's `zprov_stats` line carries the pool fill (percent)
  and the current difficulty, and counts `pool_full` and `limited_reserve`.
  When no address can be freed, devices get 503 `unavailable` and stay on the
  direct connection until one is. Alert on these.
- A device whose registration was freed registers again on its next refresh or
  after repeated tunnel failures and gets a fresh address.
