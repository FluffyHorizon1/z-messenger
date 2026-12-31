# WireGuard exit tunnel: prototype (in-app, userspace)

Status: **prototype, debug builds only.** The prototype path (a pasted
config and the developer switch) is off in every release build
(`kReleaseMode`, read as `dart.vm.product`). From 5.1.0, Android release
builds that carry the exit's configuration (`ZWG_SERVER_PUBKEY` and
`ZWG_PROVISION_URL`) run the managed tunnel instead, on by default, with
each device registering its own key; see `wg_flag.dart`. Exit-side design: [wireguard-exit.md](wireguard-exit.md).

## What it does

When enabled, Z dials its relay through a single-hop WireGuard tunnel to a
configurable exit. The tunnel runs **inside the app process**: userspace
WireGuard (wireguard-go on gVisor netstack) in a small native library,
`app/native/wgnet`, loaded with `dart:ffi`.

- **No VpnService, no consent dialog, nothing system-wide.** Other apps are
  unaffected, and so is the user's own VPN. There is no Play VPN
  declaration.
- **Android, iOS and desktop** (Linux, Windows, macOS) share the same engine.
  On iOS it is linked statically (see "iOS" below).
- **Relay only.** The engine exposes an HTTP CONNECT proxy on
  `127.0.0.1:<random port>` that needs this session's random 32-byte token,
  so other local apps can't use it. It only connects to the relay host and
  port. Other hosts, other ports, IP literals, and loopback or link-local
  targets are refused. Private targets are refused too unless
  `allowPrivateTargets` is set for LAN tests. The exit firewall enforces the
  same limit independently.
- **TLS unchanged.** The relay WebSocket is opened with an `HttpClient` whose
  `findProxy` points at the engine (`RelayClient.httpClientFactory`). TLS
  runs end to end from the app to the relay host inside the CONNECT, and the
  certificate is checked against the real host name as before. Relay auth
  (the device-key signature bound to the relay authority) is untouched.
- **Tunnel first, never blocking for long.** With the flag on and a config
  present, the tunnel is tried at every unlock before the relay is dialled:
  the relay link waits for that first attempt for at most 5 s (40 s when
  the device must first register with the provisioning service), then
  dials directly (Direct) while the attempt carries on. Any of these failures
  leaves Z dialling the relay directly, with the reason in developer
  settings:
  - the engine library is missing (`engineUnavailable`);
  - a start error (`startFailed`) or a start timeout of 10 s (`timeout`);
  - no handshake within 8 s (`noHandshake`);
  - no answer from the relay through the tunnel within 15 s of the handshake
    (`proxyError`). An exit can answer a handshake and carry nothing, so the
    relay is asked first, on a connection made for that alone: it waits for
    the relay's challenge, never signs in, and is closed again;
  - three failed relay dials in a row through the proxy (`proxyError`).
    If the exit still answers at that point, the session (local proxy port
    and token) is restarted once before going direct;
  - a handshake older than 3 minutes, checked every 60 s (`stale`).

  On each route change the transport re-dials the relay.
- **Back to the tunnel by itself.** After any of the failures above, the
  tunnel is tried again in the background: 5 s, then doubling up to
  5 minutes, with jitter. It is also tried at once when the app comes back to
  the front and when the relay link comes back after being lost (a likely
  network change, at most every 30 s; the re-dial then waits up to 5 s for
  the tunnel attempt). Once the relay has answered through it, the relay link
  moves over to it; until then a direct link stays as it is. In a
  managed build a failed registration (no config yet) is retried the same
  way while the app runs, so the device registers again as soon as the
  service is back. If the service answers 403 to a registration (its
  proof-of-work difficulty can rise while one is being solved), the device
  asks for a fresh challenge and tries again, up to twice, before treating
  it as refused. Flag off, a typed-in config missing or bad, or a
  missing library are not retried.
- **Local proxy limits.** A connection to the loopback proxy has 1 s to send
  its whole CONNECT request (4 KB at most). Up to 64 connections may be
  waiting to send one; when all are taken, the oldest is closed once it has
  waited 250 ms, and until then new connections wait in the listen queue
  rather than being dropped. The 32 tunnel slots are taken only after the
  token check.
- **Keys independent of identity.** The WG keypair is a fresh random X25519
  key made on the device. It is never derived from the Z identity, never
  sent to the relay, and never logged. It is stored sealed in the vault
  (`wg_client_private_key_v1`). The native buffer holding the engine config
  is zeroed after use. The exit learns the WG public key and the device's
  IP. The relay learns neither, so it stays account-free.

### Flag

| Build | Result |
|---|---|
| release | off, always |
| debug/profile, `--dart-define=Z_WG_PROTOTYPE=true` | on |
| debug/profile, developer settings → "Exit tunnel (prototype)" | on |
| debug/profile otherwise | off |

### Provisioning stub

Developer settings → "Exit tunnel config" shows the device's WG public key and
takes a JSON config, which is stored sealed:

```json
{
  "endpoint": "exit.example:51821",
  "serverPublicKey": "<exit public key, base64>",
  "clientAddresses": ["10.77.0.2/32"],
  "dns": [],
  "allowedIps": ["0.0.0.0/0"],
  "persistentKeepalive": 25,
  "relayVia": "10.77.0.1:443"
}
```

- `relayVia` points at the exit's hostname-pinned forwarder (mode A in
  wireguard-exit.md). With it, no in-tunnel DNS is needed. Without it, the
  relay host is resolved through `dns`, which must then be non-empty.
- Unknown fields are rejected, including `privateKey`.
- No server is built in.
- Only `wss://` relays are tunnelled. A `ws://` dev relay goes direct.

### Code

| Path | What |
|---|---|
| `app/native/wgnet/engine.go` | engine: WG device, loopback CONNECT proxy, allowlist |
| `app/native/wgnet/capi/main.go` | C API: `wg_start`, `wg_last_handshake`, `wg_stop`, `wg_free` |
| `app/native/wgnet/internal/devexit`, `cmd/devexit` | userspace test exit (DNS, TLS WebSocket echo) |
| `app/native/wgnet/build_host.sh`, `build_android.sh` | builds the library |
| `app/lib/core/wireguard/wg_config.dart` | strict config parsing, engine JSON |
| `app/lib/core/wireguard/wg_flag.dart` | the gate |
| `app/lib/core/wireguard/wg_keys.dart` | device WG keypair |
| `app/lib/core/wireguard/wg_tunnel.dart` | state machine and fallback, engine interface |
| `app/lib/core/wireguard/wg_ffi.dart` | `dart:ffi` engine |
| `app/lib/core/wireguard/wg_exit.dart` | app wiring, relay routing |
| `protocol/lib/src/relay_client.dart` | `RelayClient.httpClientFactory` hook |
| `app/lib/ui/wg_dev_tile.dart` | developer settings tile |
| `app/tool/wg_dev_peer.dart` | generates a test exit config and client JSON |
| `app/tool/wg_e2e.dart` | desktop end-to-end check |
| `app/tool/exit/` | production exit templates (wireguard-exit.md) |

## Building the engine

You need Go 1.24+ and a C toolchain (cgo).

- **Linux/macOS/Windows host:** `app/native/wgnet/build_host.sh <out>`
  writes `libwgnet.so`, `libwgnet.dylib` or `wgnet.dll`.
  - Linux: copy it to `build/linux/x64/<mode>/bundle/lib/`, which is on the
    runner's RPATH.
  - Windows: put it next to `z.exe`.
  - macOS: put it in `Z.app/Contents/Frameworks/` (it must be signed with
    the app).
  - In debug builds only, `Z_WGNET_LIB=/path/to/lib` overrides the path; profile and release builds ignore it.
  - Not yet automated in the CMake or Xcode projects.
- **Android:** set `ANDROID_NDK_HOME` (NDK r27+), then run
  `app/native/wgnet/build_android.sh`. It writes
  `app/android/app/src/main/jniLibs/{arm64-v8a,x86_64,armeabi-v7a}/libwgnet.so`
  (git-ignored), and Gradle packages them. The 64-bit libraries are linked
  for 16 KB pages; check with `tool/check_16k.sh` on the APK.
  - A missing library means `engineUnavailable` and direct connection. The
    app still runs.

## Verifying on a desktop (no root, no Docker)

From `app/`:

```sh
dart run tool/wg_dev_peer.dart --out /tmp/zwg --endpoint 127.0.0.1:51830 --dns 10.66.0.1 --lan
(cd native/wgnet && ./build_host.sh /tmp/zwg/lib && go build -o /tmp/zwg/devexit ./cmd/devexit)
/tmp/zwg/devexit -conf /tmp/zwg/server/wg_confs/wg0.conf -ca /tmp/zwg/relay-ca.pem &
dart run tool/wg_e2e.dart --dir /tmp/zwg --lib /tmp/zwg/lib/libwgnet.so
kill %1
```

`wg_e2e.dart` runs the real controller and the FFI engine. It checks:

- the tunnel comes up with a handshake;
- a TLS WebSocket echo to `relay.test` works through the tunnel, and fails
  without it;
- `other.test`, another port and a wrong token are refused;
- `relayVia` mode works;
- a dead exit falls back to direct;
- an exit that answers but carries nothing never counts as up.

Go unit tests: `cd app/native/wgnet && go test ./...`.

## Demo on a real Android device

1. Build the engine for Android (above), then
   `flutter run --debug --dart-define=Z_WG_PROTOTYPE=true`.
2. In Z, go to Settings → Developer mode → "Exit tunnel config" → "Copy
   public key".
3. On a LAN Linux machine with Docker:
   ```sh
   dart run tool/wg_dev_peer.dart --out /tmp/zwg --endpoint <LAN-IP>:51820 --client-pub '<key>'
   docker run -d --name zwg-exit --cap-add=NET_ADMIN -p 51820:51820/udp \
     -v /tmp/zwg/server:/config --sysctl net.ipv4.ip_forward=1 \
     --sysctl net.ipv4.conf.all.src_valid_mark=1 lscr.io/linuxserver/wireguard:latest
   ```
   With no `PEERS` set, the image brings up `/config/wg_confs/wg0.conf`. The
   generated config uses a public resolver (`--dns`), so the exit needs no
   resolver of its own.
4. Paste `/tmp/zwg/client.json` into Z, save, and turn the prototype on. The
   status should read "Exit tunnel: up (handshake seen)". No system dialog
   or key icon appears; that is expected.
5. Check that only Z's relay traffic uses it:
   - `docker exec zwg-exit wg show`: the handshake is recent and the
     transfer counters rise as you send a message.
   - A browser on the phone shows your normal IP.
   - `adb shell dumpsys connectivity | grep -i vpn` shows no VPN.
   - The relay's connection comes from the exit's IP.
6. See the fallback:
   - `docker stop zwg-exit`, then toggle the prototype: `noHandshake` and
     direct.
   - Stop the exit while the tunnel is up: within a few dials you get
     `proxyError`, or `stale` at the next health check, and Z re-dials
     directly.
   - Start the exit again: within the backoff (or at once, by bringing the
     app back to the front) the tunnel comes back and Z re-dials through it.
7. Clean up with `docker rm -f zwg-exit`.

## Google Play

- **No VpnService means no VpnService declaration.** The policy and the
  declaration form apply to apps that use `VpnService`
  ([policy](https://support.google.com/googleplay/android-developer/answer/12564964),
  [permissions policy](https://support.google.com/googleplay/android-developer/answer/9888170)).
  An app that runs WireGuard in-process, for its own connection to its own
  server, is ordinary app networking.
- **Data safety**
  ([guide](https://support.google.com/googleplay/android-developer/answer/10787469)).
  The exit sees the device IP, and Play counts approximate location inferred
  from an IP as data to declare. If SCS runs the exit, or a contractor
  processes on SCS's instructions (a service provider, not sharing), say so
  in the form. If nothing is retained, the processing is ephemeral: it is
  declared, but not shown on the listing.
- Do not describe this prototype in a store listing. The prototype stays
  switched off in every release build, so release 5.0.0 does not ship it. Do not claim
  that it routes a connection, that it is hosted in Switzerland, or that
  Swiss law applies, and make no audit claims.

## iOS

iOS does not let an app `dlopen` a library it ships, so there is no
`libwgnet.so`/`.dylib` there. Instead:

- `app/native/wgnet/build_ios.sh` (macOS + Xcode + Go) builds the same
  `./capi` package with `-buildmode=c-archive` for `iphoneos` arm64 and the
  simulator (arm64 + x86_64), iOS 15+, and packages the archives as
  `app/ios/Frameworks/wgnet.xcframework`. Like Android's `jniLibs`, it is
  git-ignored: no binary is committed.
- The script also writes `app/ios/Flutter/Wgnet.xcconfig` (git-ignored), which
  `Debug.xcconfig` and `Release.xcconfig` pull in with `#include?`. It
  force-loads the archive into Runner, keeps `wg_start`, `wg_free`,
  `wg_last_handshake` and `wg_stop` as linker roots (`-Wl,-u,…`), links the
  system frameworks the Go runtime needs, and sets `STRIP_STYLE = non-global`
  so an archive build keeps those symbols too.
- `wg_ffi.dart` opens `DynamicLibrary.process()` on iOS and looks the
  symbols up there. A build made without the script has no symbols, `load()`
  returns false, and the app dials the relay directly, as on other platforms.
- The `iOS app (unsigned IPA)` CI job runs the script before
  `flutter build ios --no-codesign` and fails unless `nm -gU` shows all four
  symbols in `Runner.app/Runner` and no separate engine library or
  `GoogleService-Info.plist` is in the bundle.

**Why not a `NEPacketTunnelProvider`.** A Packet Tunnel extension is how iOS
VPN apps route the whole device. Z deliberately does not do that: the engine
runs inside the app and carries only the app's own relay connection, exactly
as on Android, where `VpnService` was dropped for the same reason. An
extension would add a second target, the Network Extension entitlement and its
provisioning, a system VPN consent prompt, and App Store review as a VPN app
(Guideline 5.4), all for a capability Z does not want. The in-process engine
needs none of that and builds with `--no-codesign`.

Release builds keep the prototype off on iOS too (`kWgIsRelease`). The
managed release tunnel is on for Android and iOS (`wgManagedPlatform`).
Not yet done: a run on a real device and a measurement of the engine's
memory and battery cost in the iOS app lifecycle (the engine stops when
iOS suspends the app, and the tunnel comes back on resume, as on Android).

## Gaps and risks

- **iOS:** built and linked in CI, not yet run on a device (that waits for
  signing). See "iOS" below.
- **Desktop packaging:** the library has to be copied into each bundle by
  hand. It is not yet wired into CMake, Xcode or the Windows runner, and
  macOS signing and notarisation of the dylib is still needed.
- **Only the relay WebSockets are tunnelled.** Key-transparency lookups and
  the update check use their own `HttpClient` and go direct.
- **The exit's own name is resolved outside the tunnel** (normal device
  DNS), so the local network can see that the device uses the exit.
- **No kill switch, by design.** Fallback means the relay can see the real
  IP when the tunnel fails. It's a privacy improvement, not a guarantee.
- **Battery:** the engine runs only while the app process runs. In the
  background, Android Doze and desktop sleep suspend it. The tunnel goes
  stale and comes back on resume, and push stays the wake-up path. The 25 s
  keepalive while active hasn't been measured.
- **Lifecycle:** the tunnel isn't stopped on app lock or wipe, only when
  developer settings turn it off or the process ends.
- **Not run here:** `flutter test` (the Dart tests were run with plain
  `dart test` through a harness), an Android build, and an on-device run.
  `wg_exit.dart` and the tile use Flutter and were not analysed on this box.
- **Binary size:** about 9 MB per ABI for the Go engine (stripped). APK size
  goes up accordingly; per-ABI splits reduce what users download.
- **Supply chain:** wireguard-go and gVisor are new dependencies, pinned in
  `go.sum`. Adding them to OSV scanning and Dependabot is a follow-up.
