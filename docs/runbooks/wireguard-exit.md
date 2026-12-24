# Runbook: install the Z WireGuard exit and its provisioning service

For whoever has root on the exit host. Design: [`docs/dev/wireguard-exit.md`](../dev/wireguard-exit.md).
API: [`docs/dev/wireguard-provisioning.md`](../dev/wireguard-provisioning.md).

Everything here is **additive**. Z gets its own interface (`wg-z`), its own
UDP port (51821), its own subnet (`10.77.0.0/16`), its own firewall table or
chains, its own HAProxy units and its own system user. Nothing edits the
existing VPN's interface, keys, config or firewall rules (the existing VPN
stays on UDP 51820 and `10.8.0.0/24`). Each step is safe to repeat. Run as
root.

Never paste a real address, key, certificate, token or the contents of
`zexit.env` / `provision.env` into an issue, a PR, chat or a log. This
runbook uses placeholders in angle brackets and documentation-range addresses.

## Values you will need

| name | what it is | where it comes from |
|---|---|---|
| `<EXIT_PUBLIC_IP_OR_NAME>` | the exit's public IPv4 address (what devices dial on UDP 51821) | the host |
| `<PUBLIC_INTERFACE>` | the host's public network interface | `ip -4 route show default` |
| `<HOST_UPSTREAM_RESOLVER_IP>` | the host's own resolver, **not** the existing VPN's tunnel DNS | `/etc/resolv.conf` |
| `<PROVISION_HOSTNAME>` | a DNS name for the provisioning TLS front end | a DNS record pointing at the exit's public address, **DNS only (not proxied)**, because the exit terminates TLS itself |
| certificate for it | chain + private key from a public CA, in one file | any ACME client; renewal is on you (see step 9) |
| `<EXISTING_VPN_INTERFACE>` | the existing VPN's interface name, for the "untouched" checks | the host |

## 0. Snapshot the existing VPN (read only)

Do this before anything else; step 11 compares against it. None of these
commands prints a private key.

```sh
install -d -m 700 /root/zexit-before
uname -r                                       # >= 5.6, or: modinfo wireguard
iptables -V 2>/dev/null                        # "(nf_tables)" or "(legacy)"
nft list ruleset >/dev/null && echo nft-ok
node --version                                 # v20 or newer
ss -lun | grep -E ':(51820|51821)\b'           # 51821 must NOT be listed
ss -ltn | grep -E ':8443\b'                    # must print nothing
ip -4 addr  | grep -F '10.77.'                 # must print nothing
ip -4 route | grep -F '10.77.'                 # must print nothing
{
  wg show <EXISTING_VPN_INTERFACE> listen-port
  wg show <EXISTING_VPN_INTERFACE> peers | sort
  ip -4 addr show dev <EXISTING_VPN_INTERFACE>
  ip -4 route
  ss -lun
  sha256sum /etc/wireguard/<EXISTING_VPN_INTERFACE>.conf
  iptables-save 2>/dev/null
  nft list ruleset 2>/dev/null
} > /root/zexit-before/existing-vpn.txt
```

Choose the firewall variant now: if `nft` works (native nftables **or**
iptables-nft), use the **nft** variant. Use the **iptables-legacy** variant
only if the existing rules are iptables-legacy. Use one, never both.

## 1. Packages

```sh
apt-get install -y wireguard-tools haproxy nftables gettext-base   # only what is missing
# Node.js 20 or newer is also needed; if the distro's is older, install one from your usual source.
systemctl disable --now haproxy 2>/dev/null || true   # only if nothing else on the host uses the distro unit
```

(The `nftables` package is not needed on an iptables-legacy host.)

## 2. Files and settings

```sh
# Safe to repeat: it copies into /opt/zexit (never a nested copy) and does not
# touch /etc/zexit, the peer list or a peer file that already exists.
install -d -m 755 /opt/zexit
cp -a app/tool/exit/. /opt/zexit/      # from a checkout of this repository
install -d -m 700 /etc/zexit /var/lib/zexit      # /var/lib/zexit holds the peer list
cp -n /opt/zexit/zexit.env.example /etc/zexit/zexit.env
cp -n /opt/zexit/provision/provision.env.example /etc/zexit/provision.env
chmod 600 /etc/zexit/zexit.env /etc/zexit/provision.env
```

Edit both files and replace every `<PLACEHOLDER>`. The scripts refuse to run
while any is left. Leave the defaults for `wg-z`, UDP **51821**,
`10.77.0.0/16`, `10.77.0.1`. `EXISTING_VPN_PORT=51820` and
`EXISTING_VPN_SUBNET` are listed only so Z avoids them; adjust the subnet if
the existing VPN uses another.

## 3. The wg-z key (only if absent)

```sh
[ -e /etc/wireguard/wg-z.key ] || (umask 077; wg genkey > /etc/wireguard/wg-z.key)
```

## 4. Render

```sh
/opt/zexit/render.sh
```

Writes `/etc/wireguard/wg-z.conf`, `/etc/zexit/zexit.nft` and
`/etc/zexit/haproxy-zexit.cfg`, and creates an empty peer file if missing.
To review without touching `/etc`: `ZEXIT_OUT=/tmp/review /opt/zexit/render.sh`.

## 5. Firewall for wg-z (before the interface comes up)

The rule: a `wg-z` peer may open exactly **one** thing, TCP 443 to the
forwarder on `10.77.0.1`. Everything else from `wg-z` (the host, SSH, the
existing VPN's port and `10.8.0.1:53`, the existing VPN's subnet, other peers,
the internet) is dropped, nothing is forwarded or NATed, and nothing from
outside `wg-z` may reach `10.77.0.0/16`. No `log` rules, no counters.

**nft variant** (own table `inet zexit`, priority `filter - 10`):

```sh
nft -c -f /etc/zexit/zexit.nft
cp /opt/zexit/zexit-nft.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now zexit-nft
nft list table inet zexit
```

**iptables-legacy variant** (own chains `ZEXIT-IN`, `ZEXIT-FWD`, `ZEXIT-OUT`,
jumped to from position 1; IPv6 from `wg-z` dropped):

```sh
cp /opt/zexit/zexit-iptables.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now zexit-iptables
/opt/zexit/zexit-iptables.sh status
```

**Opening the public ports.** If the host's own firewall has a default-drop
input policy, it must accept **UDP 51821** (the tunnel) and **TCP 8443** (the
provisioning front end; the port is `ZPROV_PUBLIC_PORT`). The `zexit` rules
neither open nor close these. A provider-level firewall needs the same two
rules. Examples, use the one that matches the host and change nothing else:

```sh
ufw allow 51821/udp && ufw allow 8443/tcp                 # ufw
nft add rule inet <HOST_TABLE> <INPUT_CHAIN> udp dport 51821 accept
nft add rule inet <HOST_TABLE> <INPUT_CHAIN> tcp dport 8443 accept   # your own nft ruleset
iptables  -I INPUT -p udp --dport 51821 -j ACCEPT          # iptables-legacy; add a
iptables  -I INPUT -p tcp --dport 8443  -j ACCEPT          # persistent equivalent
```

The existing VPN's port 51820 is not mentioned anywhere above.

## 6. The wg-z interface

```sh
systemctl enable --now wg-quick@wg-z
wg show wg-z listen-port          # 51821
```

## 7. The forwarder (wg-z peers to the relay, SNI-checked)

```sh
haproxy -c -f /etc/zexit/haproxy-zexit.cfg
cp /opt/zexit/haproxy-zexit.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now haproxy-zexit
ss -ltn | grep '10.77.0.1:443'     # the only listener, bound to the wg-z address
```

## 8. The provisioning service

```sh
install -m 644 /opt/zexit/provision/zexit.sysusers.conf /etc/sysusers.d/zexit.conf
systemd-sysusers                    # creates the no-login user zprov
install -m 600 /path/to/chain-and-key.pem /etc/zexit/provision.pem   # the certificate for <PROVISION_HOSTNAME>
/opt/zexit/provision/render-haproxy.sh
haproxy -c -f /etc/zexit/haproxy-zprov.cfg
cp /opt/zexit/provision/systemd/*.service /opt/zexit/provision/systemd/*.socket /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now zexit-register.socket zexit-provision haproxy-zprov
```

The service listens on `127.0.0.1:8788`; the TLS front end listens on the
exit's public address and port 8443 and is the only thing that reaches it.

Smoke check from the host (prints a challenge with `"difficulty"`; no key
involved):

```sh
curl -sS --resolve <PROVISION_HOSTNAME>:8443:<EXIT_PUBLIC_IP_OR_NAME> https://<PROVISION_HOSTNAME>:8443/v1/wg/challenge
```

## 9. Timers

```sh
cp /opt/zexit/zexit-prune.service /opt/zexit/zexit-prune.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now zexit-prune.timer
/opt/zexit/prune-peers.sh --dry-run       # shows what the timer would remove
```

`zexit-prune.timer` runs every ten minutes. It frees the address of a
registration that never completed a handshake after 4 hours
(`ZEXIT_UNUSED_HOURS`), and of a peer idle for 9 days (`ZEXIT_IDLE_DAYS`; the
app registers again every 7 days), and it reports how full the address pool is. The certificate
renews on your usual schedule; after a renewal copy the new chain and key into
`/etc/zexit/provision.pem` and `systemctl reload haproxy-zprov`.

## 10. Verify the exit and provisioning

- `wg show wg-z` lists port 51821 and a public key; `ss -lun | grep 51821`.
- `nft list table inet zexit` or `zexit-iptables.sh status` shows the rules.
- `journalctl -u zexit-provision -n 20` shows only `zprov_listening` and
  `zprov_stats` lines (counters, no addresses, keys or tokens).
- Register a throwaway key with the dry-run helper, which changes nothing:
  `/opt/zexit/add-peer.sh --dry-run "$(wg genkey | wg pubkey)"` prints
  `dry run: would add peer with 10.77.0.2/32`.
- With a test build of the app, register for real and confirm the relay
  connects through the exit. A browser on the same device is unaffected: the
  tunnel carries only the relay, no full tunnel, no DNS.

## 11. Verify the existing VPN is untouched

```sh
{
  wg show <EXISTING_VPN_INTERFACE> listen-port
  wg show <EXISTING_VPN_INTERFACE> peers | sort
  ip -4 addr show dev <EXISTING_VPN_INTERFACE>
  ip -4 route
  ss -lun
  sha256sum /etc/wireguard/<EXISTING_VPN_INTERFACE>.conf
  iptables-save 2>/dev/null
  nft list ruleset 2>/dev/null
} > /root/zexit-after.txt
diff /root/zexit-before/existing-vpn.txt /root/zexit-after.txt
```

The **only** differences allowed are Z's own lines: the `wg-z` route for
`10.77.0.0/16`, UDP 51821 and the new TCP listeners in `ss`, `zexit` rules
(`table inet zexit` or `ZEXIT-*` chains) and any accept rule for ports 51821
and 8443 you added in step 5. Anything else is a problem: stop and roll back.
Also connect one existing VPN client and load a page through it. The existing
VPN's listener must still be on UDP 51820.

## 12. Build secrets (names only)

Set these as GitHub Actions secrets on the repository (values are never put in
the repo, an issue, a PR or chat):

| secret name | value |
|---|---|
| `ZWG_ENDPOINT` | the exit's `host:51821`, the same as `ZPROV_ENDPOINT` or `EXIT_PUBLIC_HOST:WGZ_PORT` |
| `ZWG_SERVER_PUBKEY` | the output of `wg show wg-z public-key` on the exit (a public key) |
| `ZWG_PROVISION_URL` | `https://<PROVISION_HOSTNAME>:8443` |

Anything compiled into an app can be extracted, so none of these may be a real
secret: they are public configuration kept out of the repository. The app
uses `ZWG_ENDPOINT` as the exit's address (it overrides the `endpoint` in the
provisioning answer) and accepts a provisioning answer only if its
`serverPublicKey` equals `ZWG_SERVER_PUBKEY`. If the exit's key or address ever changes, update these
and ship a new build; installed apps do not follow a change on their own.

## Rollback

Removes only Z's pieces. The existing VPN (51820, `10.8.0.0/24`) is not touched.
**The peer list is kept**: it is copied to a backup first and `/var/lib/zexit`
is left in place, so a later reinstall hands out the same addresses and no
registered device loses its address. Delete it only on purpose (last line).

```sh
# 0. Back up the peer list and the peer file (private, root only).
b=/root/zexit-backup-$(date +%Y%m%d%H%M%S)
install -d -m 700 "$b"
cp -a /var/lib/zexit/. "$b/state/" 2>/dev/null || { install -d -m 700 "$b/state"; true; }
cp -a /etc/wireguard/wg-z.peers.conf "$b/" 2>/dev/null || true

systemctl disable --now zexit-prune.timer haproxy-zprov zexit-provision zexit-register.socket \
  haproxy-zexit wg-quick@wg-z zexit-nft zexit-iptables 2>/dev/null || true
nft delete table inet zexit 2>/dev/null || true         # nft hosts
/opt/zexit/zexit-iptables.sh down 2>/dev/null || true    # iptables hosts
# Remove the accept rules for 51821/udp and 8443/tcp that you added in step 5.
rm -f /etc/systemd/system/{haproxy-zexit,haproxy-zprov,zexit-provision,zexit-register@,zexit-nft,zexit-iptables,zexit-prune}.service \
      /etc/systemd/system/zexit-register.socket /etc/systemd/system/zexit-prune.timer
systemctl daemon-reload
rm -rf /etc/zexit /opt/zexit /run/zexit-provision      # /var/lib/zexit stays
rm -f /etc/wireguard/wg-z.conf /etc/wireguard/wg-z.peers.conf /etc/sysusers.d/zexit.conf
userdel zprov 2>/dev/null || true
# keep or shred /etc/wireguard/wg-z.key as preferred; delete the provisioning DNS record
# Only if the peer list must go too, after checking the backup in $b:
#   rm -rf /var/lib/zexit
```

Then repeat step 11's comparison against the snapshot. Devices that already
registered lose their tunnel: on Android, release builds from 5.1.0 that carry the
exit's configuration turn the tunnel on by default and fall back to the direct
connection, and say so, when the tunnel is not available; desktop and iOS builds
stay on the direct connection for now.

To reinstall later, run the steps again; before step 6 copy the saved peer file
back (`cp -n "$b/wg-z.peers.conf" /etc/wireguard/`; `render.sh` keeps an
existing one). The next registration rewrites it from the peer list anyway.

## Operating notes

- **Watch the address pool.** `prune-peers.sh` prints `pool: N of 65533
  addresses in use` and `add-peer.sh` and the prune run warn
  (`zexit: WARNING address pool nearly full ...`) at 80%
  (`ZEXIT_POOL_WARN_PCT`). Alert on that text, for example
  `journalctl --since -1h -u zexit-prune.service -u 'zexit-register@*' | grep -c 'pool nearly full'`,
  and on the `pool_full` counter in the provisioning service's `zprov_stats`
  line (`journalctl -u zexit-provision`). Near full means registrations are arriving faster than addresses are freed.
  The service already asks for more proof of work as the pool fills (up to 22)
  and, when it is full, the exit gives the least recently used address to the
  new device (never one that connected in the last 10 minutes). Beyond that,
  lower `ZEXIT_UNUSED_HOURS`, tighten the `ZPROV_*_REGISTER_*` limits, or
  enlarge the pool. The pool is `10.77.0.0/16` (65533 peers); a larger one
  needs a new subnet and a matching change to `WGZ_SUBNET` and `WGZ_PREFIX`.
  The sizing maths is in `docs/dev/wireguard-provisioning.md`.
- Raise `ZPROV_DIFFICULTY` (22 at most) in `provision.env` for a higher base
  price under abuse and `systemctl restart zexit-provision`; the value is in
  every challenge, and it rises on its own as the pool fills.
- A restart of the service forgets open challenges and all limits; devices ask
  again.
- `add-peer.sh` and `prune-peers.sh` share one lock, so they are safe to run
  by hand at any time.
