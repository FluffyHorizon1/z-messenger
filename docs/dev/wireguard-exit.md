# Z exit: design and runbook

Status: **templates validated offline, not deployed.** Nothing in this repo
contacts, logs into or probes an exit. The endpoint, the exit's public key
and every host-specific value are placeholders here; real values are filled
in on the host (`/etc/zexit/zexit.env`) and in device configuration, never
committed. Templates are in `app/tool/exit/`.

Z adds a **separate** WireGuard interface, firewall table and HAProxy unit
next to any existing VPN on the host and changes nothing in that VPN's
configuration. Rollback removes only Z's pieces.

## What the exit must do

The exit only carries Z's relay connections. It is not a VPN and not an open
proxy:

- the app's engine refuses every destination except the relay host:port
  (app side, `app/native/wgnet`);
- the exit firewall lets a wg-z peer reach exactly one socket, the forwarder
  on `10.77.0.1:443`, and the forwarder only passes TLS whose SNI is the
  relay hostname (exit side, below).

Each side is enough without the other.

## Interface and addressing

| | Z (`wg-z`) | existing VPN |
|---|---|---|
| UDP port | `51821` | `51820` |
| subnet | `10.77.0.0/16` (65533 peers) | `10.8.0.0/24` |
| host address | `10.77.0.1` | `10.8.0.1` |
| key | `/etc/wireguard/wg-z.key`, new | unchanged |

**No overlap:** `10.77.0.0/16` is 10.77.0.0–10.77.255.255 and `10.8.0.0/24`
is 10.8.0.0–10.8.0.255 (and 10.66.66.0/24 is outside it too); the ports differ. Peers get a /32 each and
`AllowedIPs = 10.77.0.1/32` on the device (no full tunnel, no DNS).

Files: `zexit.env.example` (settings, placeholders refused until filled in),
`wg-z.conf.template`, `render.sh` (renders everything into `/etc`).

## Why a forwarder (mode A)

`www.zmessengers.com` is behind Cloudflare, whose anycast IPs are shared with
unrelated sites and rotate. Allowing "the relay's IPs" would allow much of
the web. So nothing is forwarded or NATed for wg-z at all: peers can reach
only HAProxy on `10.77.0.1:443`, which reads the TLS ClientHello's SNI
without decrypting, forwards only `www.zmessengers.com`, and opens the relay
connection from the host itself. TLS still runs end to end between the app
and the relay with the normal certificate check; the app sets
`"relayVia": "10.77.0.1:443"`.

Limit: a client could send SNI `www.zmessengers.com` and then a different
Host header to reach another site on the same Cloudflare zone. Only SCS's own
zone is reachable that way; keep relay-only hostnames off that zone or add a
WAF rule for traffic from the exit's egress IP.

(A dedicated relay origin IP would allow plain forwarding instead, but the
relay's origin is on shared IPs; that option and its allowlist script were
dropped.)

## Firewall

`zexit.nft.template`: its own table `inet zexit`, every chain at priority
`filter - 10`, so it runs before ufw, firewalld, iptables-nft and
iptables-legacy chains. A drop here is final.

- **input:** from `wg-z`, only TCP to `10.77.0.1:443` is accepted; everything
  else from wg-z to the host is dropped (SSH, the existing VPN's port and
  **`10.8.0.1:53`** included: mode A needs no DNS in the tunnel). Packets
  for `10.77.0.0/16` arriving on any other interface are dropped too.
- **forward:** `wg-z` → `10.8.0.0/24` explicitly dropped, then everything
  in or out of wg-z dropped (no peer-to-peer, no internet, no NAT).
- **output:** the host only answers established connections on wg-z.
- No `log` statements, no counters.

The template begins with `table inet zexit` / `delete table inet zexit`, so
loading it again replaces the table atomically.

**Other tables still get a say.** An `accept` in a base chain is not final:
the packet goes on to the next base chain on the same hook. If the host
already has an input chain with `policy drop` in another table (for example
a host firewall table), that chain drops `wg-z` -> `10.77.0.1:443` unless it
accepts it too, even though `inet zexit` accepted it. On 24 Dec 2026 this
silently broke every device connection: tunnels came up, nothing came back.
`preflight-host-firewall.sh` (read only, needs `python3`) lists such chains
and, for each one that does not accept the relay traffic, prints the rule to
add there, e.g.

```
nft insert rule inet <table> input iifname "wg-z" ip daddr 10.77.0.1 tcp dport 443 accept comment "zwg"
```

Add that rule to the host's own table and to its persistent nftables file
(check with `nft -c -f`), then re-run the preflight until it says `ok`.
Exit status: 0 nothing to add (or no nft), 1 rule missing or chain not
understood (e.g. jumps), 2 bad input. `render.sh` runs it after a real
render (not with `ZEXIT_OUT`) and never fails because of it. It changes no
ruleset and does not touch the existing VPN's rules.

**MTU.** `WGZ_MTU` defaults to 1280 (`zexit.env.example`). At 1420,
full-size packets from phones that reach wg-z through another WireGuard
tunnel (or PPPoE/mobile links) no longer fit in the outer tunnel and are
lost; this was the second cause of the 24 Dec 2026 outage.

`zexit-iptables.sh up|down|status` is the same policy as `ZEXIT-IN`,
`ZEXIT-FWD`, `ZEXIT-OUT` chains inserted at position 1 (IPv4) plus an IPv6
drop for wg-z, for hosts where the existing VPN is managed with
iptables-legacy. Use one or the other, never both. With iptables-nft
(`iptables -V` says `nf_tables`) the native table is preferred: it coexists
with the `ip filter` tables iptables-nft creates.

## Forwarder (`forwarder-haproxy.cfg.template`, `haproxy-zexit.service`)

- TCP mode, bound only to `10.77.0.1:443`; `tcp-request inspect-delay 5s`;
  accepts only a TLS ClientHello with `req.ssl_sni -i www.zmessengers.com`
  and rejects everything else, including no SNI and non-TLS.
- The relay is resolved at runtime via a `resolvers` section pointing at
  `<HOST_UPSTREAM_RESOLVER_IP>`, never the VPN's DNS; no static relay IP.
- `maxconn 20000`; connect 5 s, idle 15 min (WebSockets ping well inside
  that), fin 30 s.
- No `log` lines at all, so no client IPs are recorded. If logging is ever
  needed for debugging, use `log` with `option dontlog-normal` (only failed
  sessions) and remove it afterwards.
- Runs as its own unit `haproxy-zexit.service` with its own config in
  `/etc/zexit/`, so a distro `haproxy.service` (if any) is untouched.
- Optional `EGRESS_IP` adds `source <ip>` so relay connections leave from a
  dedicated address.

## No traffic logging

- No nft `log` rules and no per-peer counters.
- HAProxy has no `log` directive, and its stats socket stays off.
- HAProxy's resolver is the host's own upstream; no resolver runs for wg-z.
- `wg` keeps only the last handshake time and the byte counters per peer, in
  memory.
- Don't enable conntrack accounting or event logging for wg-z.
- Keep journald free of debug output for these units.
- The peer list stores only `public key → tunnel address`. It holds no
  account, no Z identity and no contact detail.

## Peer provisioning

- `add-peer.sh [--dry-run] <device WG public key>`: validates the key (base64
  of 32 bytes), takes a lock, reuses the existing address for a known key or
  assigns the first free /32 (skipping addresses already in the db, on the
  live interface, and `10.77.0.1`), records `key address added_epoch` in
  `/var/lib/zexit/peers.db` (mode 600), rewrites the persistent peer file
  `/etc/wireguard/wg-z.peers.conf`, applies it with `wg set`, and prints the
  client JSON (`relayVia`, no DNS).
- `prune-peers.sh [--dry-run] [--max-age-days N] [--max-unused-hours H]`
  (every ten minutes): removes peers that never completed a handshake once
  they are older than H hours (default 4), and peers whose last handshake is
  older than N days (default 9). The last handshake time is kept in the peer list so a
  restart does not make peers look unused. It reports how much of the address
  pool is in use and warns near full.
- Both share the lock; neither stores any identity data.
- Tests: `app/tool/exit/test/peers_test.sh` (fake `wg`, no root).
- Devices register their own key through the provisioning service in
  `app/tool/exit/provision/`: a proof-of-work challenge, no Z identity or
  payment record, per-source and global rate limits in RAM, and a root-side
  helper reached over a unix socket. API and privilege split:
  [`wireguard-provisioning.md`](wireguard-provisioning.md).
- `zexit-prune.timer` runs `prune-peers.sh` every ten minutes. When the pool
  has no free address, `add-peer.sh` gives the new device the address of the
  least recently used peer instead of refusing it; see
  [`wireguard-provisioning.md`](wireguard-provisioning.md#address-pool).

## Install runbook

The complete, current runbook (including the provisioning service, the timer,
the "existing VPN untouched" checks and the build secret names) is
[`docs/runbooks/wireguard-exit.md`](../runbooks/wireguard-exit.md). The
shorter list below is kept for the exit alone.

Every step is safe to repeat. Run as root on the exit. Nothing here edits the
existing VPN's interface, keys, config or firewall rules.

0. **Preflight** (read only):
   ```sh
   uname -r                               # >= 5.6, or: modinfo wireguard
   iptables -V 2>/dev/null                # "(nf_tables)" or "(legacy)"
   nft list ruleset >/dev/null && echo nft-ok
   ss -lun | grep -E ':(51820|51821)\b'   # 51821 must be free
   ip -4 addr | grep -F '10.77.'          # must print nothing
   ip -4 route | grep -F '10.77.'         # must print nothing
   ```
   Firewall choice: if `nft` works (native nftables or iptables-nft), use
   the nft table. If the existing rules are iptables-legacy, use
   `zexit-iptables.sh` instead.
1. **Packages:** `apt-get install -y wireguard-tools haproxy nftables
   gettext-base` (only what's missing). If the distro enables
   `haproxy.service` and nothing else uses it: `systemctl disable --now
   haproxy`.
2. **Files:** copy `app/tool/exit/` to `/opt/zexit`; `install -d -m 700
   /etc/zexit`; `cp -n /opt/zexit/zexit.env.example /etc/zexit/zexit.env`;
   fill in the `<...>` values; `chmod 600 /etc/zexit/zexit.env`.
3. **Key** (only if absent): `[ -e /etc/wireguard/wg-z.key ] || (umask 077;
   wg genkey > /etc/wireguard/wg-z.key)`.
4. **Render:** `/opt/zexit/render.sh` (refuses unfilled placeholders, creates
   an empty peer file if missing).
   On a real render it then runs `preflight-host-firewall.sh` (read only)
   and prints a warning plus the rule to add if another table's policy-drop
   input chain would drop `wg-z` -> `10.77.0.1:443`.
5. **Firewall, before the interface comes up:**
   - nft: `nft -c -f /etc/zexit/zexit.nft && cp /opt/zexit/zexit-nft.service
     /etc/systemd/system/ && systemctl daemon-reload && systemctl enable
     --now zexit-nft`
   - iptables-legacy: `/opt/zexit/zexit-iptables.sh up` (persist with the
     host's existing mechanism, e.g. a oneshot unit calling `up`/`down`).
   - nft hosts: `/opt/zexit/preflight-host-firewall.sh`. If it warns, add
     the printed rule to the named host chain and persist it there (see
     Firewall above), then re-run it until it says `ok`. Upgrades: if an
     existing `/etc/zexit/zexit.env` still says `WGZ_MTU=1420`, set
     `WGZ_MTU=1280` and render again before restarting `wg-quick@wg-z`.
6. **Interface:** `systemctl enable --now wg-quick@wg-z`; check `wg show
   wg-z` lists port 51821.
7. **Forwarder:** `haproxy -c -f /etc/zexit/haproxy-zexit.cfg && cp
   /opt/zexit/haproxy-zexit.service /etc/systemd/system/ && systemctl
   daemon-reload && systemctl enable --now haproxy-zexit`.
8. **Verify:**
   - `ss -ltn | grep 10.77.0.1:443` (listener only on the wg-z address);
   - `nft list table inet zexit` or `zexit-iptables.sh status`;
   - the existing VPN still works (connect one existing client);
   - add a test device with `add-peer.sh`, run the app with the printed
     JSON, and confirm the relay connects through the exit; a browser on the
     same device is unaffected (no full tunnel).
9. **Prune timer:** `cp /opt/zexit/zexit-prune.{service,timer}
   /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now
   zexit-prune.timer`.

### Rollback

Removes only Z's pieces; the existing VPN on 51820 / `10.8.0.0/24` is not
touched.

```sh
systemctl disable --now haproxy-zexit wg-quick@wg-z zexit-nft 2>/dev/null || true
nft delete table inet zexit 2>/dev/null || true      # nft hosts
/opt/zexit/zexit-iptables.sh down 2>/dev/null || true  # iptables hosts
rm -f /etc/systemd/system/haproxy-zexit.service /etc/systemd/system/zexit-nft.service
systemctl daemon-reload
rm -rf /etc/zexit /var/lib/zexit /opt/zexit
rm -f /etc/wireguard/wg-z.conf /etc/wireguard/wg-z.peers.conf
# keep or shred /etc/wireguard/wg-z.key as preferred
```

### Validated offline (no host involved)

- `haproxy -c` on the rendered config (HAProxy 3.0).
- `nft -c` on the rendered table, plus loading it twice and deleting it in a
  throwaway network namespace.
- SNI test against a local TLS stub: `www.zmessengers.com` (any case) is
  forwarded; another SNI, no SNI and plain HTTP are rejected.
- `shellcheck` on all scripts; `test/peers_test.sh` and
  `test/render_preflight_test.sh` pass.
- Not yet tested: packet-level behaviour of the firewall with a real wg-z
  interface, and anything on the actual host.


## Metadata: weaker separation with one operator

The exit hides a user's IP from network observers on the relay side and from
the relay's own logs. It does **not** hide anything from SCS: one company
runs the exit (which sees the device's real IP, timing and volume) and the
relay (which sees the exit's IP and the same timing). That company can
correlate the two sides by timing.

Do not say, in public wording, that Z routes a connection or hides an IP
this way. Before 5.1.0, release builds left the in-app tunnel switched off,
and these notes are not a feature of release 5.0.0. From 5.1.0, Android
release builds that carry the exit's configuration run the tunnel, fall back
to the direct connection (and say so) whenever the tunnel is not available,
and the exit and its provisioning service, run by the same operator as the
relay, see the device's real IP address. Desktop and iOS builds stay on the
direct connection for now. Message content stays end-to-end
encrypted either way. Make no Swiss-hosting or Swiss-law claim, and no
audit claim.
