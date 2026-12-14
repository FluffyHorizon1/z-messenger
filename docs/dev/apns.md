# Enabling APNs push for iOS

Status: built, **off** until the maintainer supplies an APNs key. Nothing in
this repository holds a key, key id or team id, and nothing should.

## How it works

- **App** — `app/ios/Runner/PushBridge.swift` answers the `z/push` channel:
  it asks for notification permission, registers with Apple
  (`registerForRemoteNotifications`) and hands Dart the APNs device token
  with the environment the build's provisioning profile names
  (`aps-environment`: development → sandbox, otherwise production).
  `ApnsPushPlatform` in `app/lib/core/push_service.dart` registers it with
  the relay as `push-register` with `platform` `apns-sandbox` or
  `apns-production`. The same `PushService` rules as Android apply: nothing is
  registered without permission, and turning push off withdraws the token.
  **No Firebase runs on iOS**, and there is no `GoogleService-Info.plist`.
- **Wake** — the relay sends one fixed alert, `"New message"` / `"Open Z to
  read your messages."`, with `content-available: 1`, `apns-push-type: alert`,
  `apns-priority: 10` and `apns-collapse-id: z-wake`. The payload is the same
  bytes for every wake: no sender, message id or conversation. Android shows the
  same generic text from its background handler; on iOS it travels in the alert
  because a silent push is throttled and never reaches an app the user swiped
  away. With Z in front nothing is shown and the live link drains at once.
- **Relay** — `server/apns.js`: HTTP/2 with Node's built-in `http2`, an ES256
  provider token signed with Node's `crypto`, cached and re-minted every 50
  minutes. No new dependency. A 410 `Unregistered`, `BadDeviceToken` or
  `DeviceTokenNotForTopic` drops the token. Tokens stay where FCM tokens stay
  (RAM, or the shared store with the 30-day TTL); nothing goes to disk.

## What the maintainer must supply

From the Apple Developer account (Certificates, Identifiers & Profiles):

1. **An APNs auth key (.p8)** — Keys → "+" → enable *Apple Push Notifications
   service (APNs)*. The file downloads once (`AuthKey_<KEYID>.p8`); keep it
   in the password manager. One key serves sandbox and production.
2. **Its Key ID** — the 10-character id shown with the key.
3. **The Team ID** — Membership details.
4. **Push Notifications capability on the App ID** `com.zmessenger.www`, and
   provisioning profiles regenerated after it is enabled. Signing fails, or
   registration does, without it. `Runner.entitlements` already carries
   `aps-environment` (`development`; Xcode's export rewrites it to
   `production` for App Store, TestFlight and ad hoc).

## Where it goes on the relay host

Set as secret environment variables on the relay service (Render: the
service's *Environment* tab, as a secret, never in a `render*.yaml`; a
self-hosted relay: its secret store or an env file outside the repository):

| Variable | Value |
|---|---|
| `APNS_KEY_P8` | the .p8 file's contents (PEM; literal `\n` escapes are accepted), **or** |
| `APNS_KEY_PATH` | a path to the .p8 mounted as a secret file |
| `APNS_KEY_ID` | the Key ID |
| `APNS_TEAM_ID` | the Team ID |
| `APNS_TOPIC` | optional; default `com.zmessenger.www` |
| `APNS_ENV` | optional; `production` (default) or `sandbox` — used only for a registration that does not name its environment; current apps always do |

With none set, APNs is off and the relay logs `apns disabled` once at start.
With some set but not all, or a key that is not a P-256 key, it logs which
part is wrong (never the value) and stays off; nothing crashes. `/health`
and `/metrics` say `push: enabled` when FCM or APNs is on. After setting
the variables the relay needs a redeploy, which is the maintainer's.

## Checking it

`cd server && npm test` runs `test/apns.test.js` against a fake APNs
server. On a device: a development-signed build registers as
`apns-sandbox`, so the relay must reach Apple's sandbox, which it does for
that token whatever `APNS_ENV` says.
