# iOS milestones 6.1 and 6.2

Issue 16 asked for a written decision and a milestone list. **iOS remains a
1.0 gate.** G7 is not re-scoped: Android, iOS, Windows, macOS and Linux all
have to ship before 1.0. This page is the milestone list and the definition
of done for ROADMAP 6.1 and 6.2. Status is as of 28 Dec 2026.

The unsigned CI build, the signed TestFlight workflow, and the App Store
checklist live in [`IOS_RELEASE.md`](IOS_RELEASE.md). Nothing on this page
tags a release, uploads a build, or changes a store track.

## Decision

iOS stays on the 1.0 checklist (`docs/GA_CHECKLIST.md`, G7). The tree already
has `app/ios/`, an unsigned IPA on every CI run, a signed App Store IPA path,
and one App Store Connect upload. What G7 still lacks is a shipped iOS app:
a TestFlight (then App Store) build that has been run on a real iPhone,
including Keychain, APNs, invite links and the WireGuard engine.

## 6.1 — iOS target, Keychain vault, APNs

**DoD:** Z runs on a real iPhone from a signed build; the vault survives
lock, unlock and relaunch through the iOS Keychain (Secure Enclave when
biometric lock is on); a content-free APNs wake arrives on that phone.

| # | Milestone | Evidence | Status on 28 Dec 2026 |
|---|---|---|---|
| 6.1.1 | Unsigned iOS CI stays green | Job **iOS app (unsigned IPA)** in `.github/workflows/build.yml` builds `flutter build ios --release --no-codesign`, checks the iOS 27 SDK, the four `wg_*` symbols, the privacy manifest, and that `GoogleService-Info.plist` is absent. Artifact `z-ios-unsigned` is never a release asset. | Done. Latest `main` run succeeded. |
| 6.1.2 | Keychain vault and Secure Enclave biometric unlock | `flutter_secure_storage` on iOS; `BioKey.swift` (`z/biokey`); `tool/check_ios_readiness.py` in CI. Device proof: lock, unlock, relaunch, and a cancelled biometric prompt that does not drop the enrolled key. | Wired in source and CI. Device run still open. |
| 6.1.3 | APNs client and relay sender | `PushBridge.swift`, `server/apns.js`, `docs/dev/apns.md`. Relay stays off until `APNS_KEY_P8` (or `APNS_KEY_PATH`), `APNS_KEY_ID` and `APNS_TEAM_ID` are set. | Client and relay sender are in the tree. A real-device wake is still open. `/health` on the public relay reports `push: enabled`, which is true when FCM **or** APNs is on, so it is not by itself proof that APNs is live. |
| 6.1.4 | Real iPhone run of the rest of the iOS target | Signed install: first launch, conversation, Keychain after relaunch, invite universal link, WireGuard engine linked (`wg_*` in Runner). | Open. CI compiles this; none of it has a recorded device run in this repository. |

6.1 is done only when 6.1.1–6.1.4 are all done. Simulator and unsigned CI
do not close 6.1.2–6.1.4.

## 6.2 — TestFlight

**DoD:** a signed build is in TestFlight and can be installed from TestFlight
on a real iPhone.

| # | Milestone | Evidence | Status on 28 Dec 2026 |
|---|---|---|---|
| 6.2.1 | Signing secrets and a signed App Store IPA | `.github/workflows/ios-testflight.yml`, started by hand. With the Apple secrets present it imports the distribution certificate and profile, archives with manual signing, and uploads artifact `z-ios-signed`. With any signing secret missing it names the missing secrets and ends green. | Done. A hand-started run on 26 Dec 2026 produced `z-ios-signed`. A later run the same day rebuilt it with Xcode 27 and the iOS 27 SDK (`iphoneos27.2`) and skipped upload because upload was not requested. |
| 6.2.2 | App Store Connect accepts the upload | The same workflow, with **upload** ticked and the App Store Connect API key secrets set. `altool` reports success. | Upload accepted on 26 Dec 2026 (`UPLOAD SUCCEEDED`, delivery UUID `597ed776-e920-4c24-976b-7c782ddfb105`). That IPA was built with the iOS 26.5 SDK; Apple warned that from April 2027 uploads must use the iOS 27 SDK. The workflow on `main` now requires `iphoneos27`. This page does not start another upload. |
| 6.2.3 | TestFlight install on a real iPhone | A tester installs from TestFlight and opens Z. Processing in App Store Connect, export compliance, and tester access are checked there, not in CI. | Open. CI can upload; it cannot see TestFlight processing or a device install. |
| 6.2.4 | Store listing ready for a later App Store submission | Metadata draft in `app/distribution/appstore/`; screenshots still needed. App Store release is after 6.2 and needs the owner's OK. | Draft in the tree. Not part of the 6.2 DoD. |

6.2 is done when 6.2.1–6.2.3 are done. App Store submission is after that
and is listed in [`IOS_RELEASE.md`](IOS_RELEASE.md).

## What CI must keep doing

- The unsigned job stays on every push and pull request, and stays green.
- `ios-testflight` stays manual. Pull requests only run the gate and privacy
  manifest checks, on Linux, and never see a signing secret.
- A signed run still needs the Apple secrets **and** `ZWG_SERVER_PUBKEY` /
  `ZWG_PROVISION_URL`, the same WireGuard values Play release uses. Upload
  happens only when a person ticks **upload**.
- Do not attach `z-ios-unsigned` or `z-ios-signed` to a GitHub Release.
