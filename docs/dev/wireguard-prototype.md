# WireGuard exit tunnel — prototype

Status: **prototype, debug builds only.** Off in every release build
(`kReleaseMode` / `dart.vm.product` forces it off). Not for distribution.

## What it does

When enabled, Z on Android brings up a single-hop WireGuard tunnel from the
device to a configurable exit, and Z's relay connections go through that exit.
There is no multi-hop.

- **Z's traffic only.** The config carries
  `IncludedApplications = com.zmessenger.www`, which the official backend
  (`com.wireguard.android:tunnel`, GoBackend) turns into
  `VpnService.Builder.addAllowedApplication`. Other apps on the device are not
  routed. It is not a device-wide VPN.
- **Automatic.** Once the flag is on and a config is present, the tunnel is
  tried at every unlock, in the background. The relay link does not wait for it.
- **Never blocks messaging.** Any failure leaves Z talking to the relay
  directly, as it does today. That includes the flag being off, no config, a
  bad config, an unsupported platform, consent being denied, a bring-up
  timeout (10 s), no handshake (8 s), or a platform error. The reason shows in
  developer settings. While the tunnel is up, a health check runs every 60 s.
  If the last handshake is older than 3 minutes, the tunnel comes down and Z
  goes direct. On each route change, the transport re-dials the relay.
- **Keys independent of identity.** The WG keypair is a fresh random X25519
  key made on the device (`WgKeyManager`). It is never derived from the Z
  identity, never sent to the relay, and never logged. It is stored sealed in
  the vault under `wg_client_private_key_v1`. The exit learns the WG public key
  and the device's IP address. The relay learns neither, so it stays
  account-free and keeps its device-key signature auth.
- **Desktop** (Windows, Linux, macOS): `UnsupportedWgPlatform`. The status
  reads "unsupported" and Z goes direct.

### Flag

| Build | Result |
|---|---|
| release | off, always |
| debug/profile, `--dart-define=Z_WG_PROTOTYPE=true` | on |
| debug/profile, developer settings → "Exit tunnel (prototype)" | on |
| debug/profile otherwise | off |

### Provisioning stub

Developer settings → "Exit tunnel config" shows the device's WG public key and
takes a JSON config (stored sealed):

```json
{
  "endpoint": "192.168.1.10:51820",
  "serverPublicKey": "<exit public key, base64>",
  "clientAddresses": ["10.66.0.2/32"],
  "dns": ["9.9.9.9"],
  "allowedIps": ["0.0.0.0/0", "::/0"],
  "persistentKeepalive": 25
}
```

Unknown fields are rejected, including `privateKey`, so a private key can
never be pasted in. No server is built in: the endpoint is whatever you paste.
With `persistentKeepalive: 0` the tunnel cannot be verified at bring-up, so
it is shown as "up (unverified)".

### Code

- `app/lib/core/wireguard/wg_config.dart`: parse, validate, render wg-quick (pure Dart)
- `app/lib/core/wireguard/wg_flag.dart`: the gate (pure Dart)
- `app/lib/core/wireguard/wg_keys.dart`: device WG keypair (pure Dart)
- `app/lib/core/wireguard/wg_tunnel.dart`: state machine and fallback (pure Dart)
- `app/lib/core/wireguard/wg_exit.dart`: `z/wg` channel, vault store, app wiring
- `app/lib/ui/wg_dev_tile.dart`: developer settings tile
- `app/android/.../WgTunnel.kt`: GoBackend, consent intent, statistics
- `app/tool/wg_dev_peer.dart`: generates a local exit and the matching config
- `app/test/wg_prototype_test.dart`: tests

## Demo on a real Android device

You need a debug build of this branch, a phone, and a Linux machine with
Docker on the same LAN (or any host with `wg-quick`).

1. **Build and install:** `cd app && flutter build apk --debug`, then
   `adb install -r build/app/outputs/flutter-apk/app-debug.apk`.
   Alternatively, use `flutter run --dart-define=Z_WG_PROTOTYPE=true` to have
   the flag on from the start.
2. **Get the device's WG public key.** In Z, go to Settings → Developer mode
   on → "Exit tunnel config", then tap "Copy public key". Cancel the dialog.
3. **Generate the exit** on the Linux machine (its LAN IP here is 192.168.1.10):
   ```sh
   cd app && dart pub get   # or flutter pub get
   dart run tool/wg_dev_peer.dart --out /tmp/zwg \
       --endpoint 192.168.1.10:51820 --client-pub '<key from step 2>'
   ```
   This writes `/tmp/zwg/server/wg_confs/wg0.conf` (the exit, mode 0600) and
   `/tmp/zwg/client.json`.
4. **Run the exit:**
   ```sh
   docker run -d --name zwg-exit --cap-add=NET_ADMIN \
     -e PUID=1000 -e PGID=1000 -p 51820:51820/udp \
     -v /tmp/zwg/server:/config \
     --sysctl net.ipv4.ip_forward=1 \
     --sysctl net.ipv4.conf.all.src_valid_mark=1 \
     lscr.io/linuxserver/wireguard:latest
   docker exec zwg-exit wg show
   ```
   Without `PEERS`, the image brings up whatever is in `/config/wg_confs`.
   You can use `sudo wg-quick up /tmp/zwg/server/wg_confs/wg0.conf` instead,
   with `net.ipv4.ip_forward=1`.
5. **Configure Z.** Paste `client.json` into "Exit tunnel config", save, and
   turn on "Exit tunnel (prototype)". Accept Android's VPN consent dialog
   (shown once). Within a few seconds the status reads
   "Exit tunnel: up (handshake seen)" and the system key icon shows.
6. **Check that only Z is tunnelled:**
   - `docker exec zwg-exit wg show` shows a recent handshake, and the transfer
     counters rise as you send a message.
   - `docker exec zwg-exit tcpdump -ni wg0` (if installed) shows only flows to
     the relay's address on 443 and DNS.
   - Open a browser on the phone at an IP-echo page. It shows your normal IP,
     not the exit's.
   - `adb shell dumpsys connectivity | grep -A3 -i vpn` lists the VPN with
     Z's UID as its only allowed application.
7. **See the fallback:**
   - **Consent denied:** clear it in system VPN settings, toggle the
     prototype, and tap "Cancel". The status reads `Direct to relay
     (consentDenied)` and messaging works.
   - **Exit down at start:** `docker stop zwg-exit`, then toggle the
     prototype off and on. After about 8 s the status reads `Direct to relay
     (noHandshake)` and messages still flow.
   - **Exit dies while up:** stop the container while the status is "up".
     Within about 4 minutes (60 s check, 3 min stale limit) the status reads
     `Direct to relay (stale)` and Z re-dials directly. During that window,
     Z's traffic is held in the dead tunnel (see gaps).
8. **Clean up:** `docker rm -f zwg-exit`, then remove the VPN profile in
   Android settings.

### Desktop handshake check (no root, no Docker)

`tool/wg_dev_peer.dart` without `--client-pub` also writes a throwaway
`client-test.conf`. A small wireguard-go program on gVisor netstack can run
both ends in userspace and fetch a page through the tunnel. That proves the
generated configs interoperate with a stock WireGuard implementation. The
program was used during development and is not in the repo.

## Google Play notes (VpnService)

Sources:
- [Understanding Google Play's VpnService policy](https://support.google.com/googleplay/android-developer/answer/12564964)
- [Permissions and APIs that Access Sensitive Information](https://support.google.com/googleplay/android-developer/answer/9888170)
- [Data safety section](https://support.google.com/googleplay/android-developer/answer/10787469)

- **Core-function rule.** "Only apps that use the VpnService and have VPN as
  their core functionality can create a secure device-level tunnel to a
  remote server." The listed exceptions are parental control and enterprise
  management, app usage tracking, device security, network-related tools
  (for example, remote access), web browsers, and carrier apps. A messenger
  is not on the list.
- **Declaration form.** Every app that ships VpnService must complete the
  Play Console declaration. It asks: (1) is VPN the core function; (2) which
  permitted category applies, with "None of the above" requiring a written
  justification and otherwise leading to rejection; (3) a video of 90 s or
  less showing the VPN in use; (4) what data the VPN collects or shares;
  (5) a video of the prominent disclosure, covering both the consent and
  refusal flows; and (5a) whether traffic of other apps is redirected for
  monetisation. Any change in how the API is used means submitting again.
- **Per-app tunnels.** The policy has no separate per-app rule. The wording
  is about a "device-level tunnel" and about not redirecting other apps'
  traffic. Limiting the tunnel to Z's own UID avoids touching other apps,
  but it does not change the category question: any VpnService in the
  artifact triggers the declaration.
- **Required anyway:** document VpnService use in the Play listing; encrypt
  device-to-endpoint traffic (WireGuard does); provide user help on managing
  and deleting data; and follow the Ad Fraud, Permissions and Malware
  policies.
- **Prominent disclosure.** If personal or sensitive data is accessed or
  collected, the disclosure must be in the app, shown in normal use (not
  buried in settings), separate from other disclosures, and say what data and
  why, with affirmative consent such as tap-to-accept. It cannot live only in
  the privacy policy or the listing. Even where no data is collected, a
  dedicated pre-consent screen is the safe design and is what the declaration
  video must show.
- **Data safety.** End-to-end-encrypted content need not be declared. The
  exit, however, sees the device IP and the relay-bound metadata, and Play
  says approximate location inferred from an IP address must be disclosed.
  If the exit is run by Z (or by a contractor processing on Z's
  instructions, which counts as a service provider rather than sharing), the
  form should say whether IPs or connection logs are kept. If they are
  processed only ephemerally (in memory, nothing retained), the data still
  goes into the form but is not shown on the listing.
- **Likely to qualify?** Probably not as things stand. A messenger
  tunnelling its own traffic to its own exit is outside the permitted
  categories, so the declaration would be "None of the above" plus a
  justification ("network-level privacy for the app's own connections, no
  other apps routed, no monetisation"). The policy says such apps "will be
  rejected"; the only route is the justification text, and acceptance is at
  Google's discretion. Options that avoid VpnService entirely:
  (a) embed userspace WireGuard and dial the relay through it inside the
  process (wireguard-go netstack, or boringtun plus smoltcp) with no
  VpnService, no consent dialog and no declaration;
  (b) proxy-based transports (WebSocket over MASQUE/HTTP CONNECT, or
  Tor/obfs) inside the app; or (c) offer the VpnService build outside Play
  (F-Droid or direct APK) only.
  Option (a) gives the same single-hop exit property and is the
  recommendation if this moves past prototype.

## Gaps and risks

- **iOS:** absent. It would need a NetworkExtension packet-tunnel target, an
  App Group, and Apple's VPN entitlement, or the in-process option (a) above.
- **Desktop:** stubbed (unsupported, direct). Option (a) would also work
  there.
- **One VPN at a time on Android.** If the user already runs a VPN (or
  always-on VPN or a work profile VPN), our `prepare()` revokes theirs, or
  theirs revokes ours later. With always-on or lockdown set for another app,
  bring-up fails and Z goes direct (inside their VPN). This is a real UX
  conflict for privacy-minded users and another argument for option (a).
- **No kill switch by design.** Fallback means traffic can go direct when
  the tunnel fails, so the exit is a privacy improvement, not a guarantee.
  Z's E2E encryption and relay auth do not depend on it.
- **Dead-exit window.** If the exit dies while up, Z's traffic is
  black-holed for up to about 4 minutes before the stale check falls back.
  This could be tightened with a relay-ping probe or a shorter stale limit
  (each costs battery).
- **The exit operator sees metadata:** the device's real IP, timing and
  volume, and that it talks to the Z relay (TLS SNI and IP). The relay then
  sees the exit IP instead of the user's. A single exit run by the same
  company as the relay can correlate both sides, so this hides users from
  network observers and from the relay's logs, not from Z as an operator.
- **Battery and data.** Keepalive 25 s plus WireGuard rekeys add periodic
  wakeups. The VpnService also keeps a foreground-ish system service.
  This has not been measured.
- **Exit capacity, abuse and legal:** the exit only needs to reach the relay.
  Production should allow egress only to relay IPs and ports (plus DNS) so it
  is not an open proxy. Swiss hosting, logging policy and lawful-request
  handling are for the PM and Legal.
- **Provisioning is a stub.** Real use needs exit-side peer registration for
  each device's WG public key without linking it to a Z identity, for
  example anonymous tokens or a shared-key pool, plus key rotation and exit
  discovery.
- **Not done in this prototype:** a lifecycle tie-in (the tunnel is not
  brought down at app lock or wipe, only when the engine is torn down);
  Kotlin unit tests; a widget or channel test for the `z/wg` adapter; and an
  on-device run. The Android half was written against the library's API but
  has not been compiled or run here.
