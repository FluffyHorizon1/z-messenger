# Z Messenger on iOS: release checklist for TestFlight and the App Store

Status on 28 Dec 2026: **iOS remains a 1.0 gate (G7).** The unsigned CI
build is green. The signed TestFlight workflow is ready to run: Apple
signing secrets have already produced a signed IPA, and a hand-started
upload of 5.2.0 (262) was accepted by App Store Connect on 26 Dec 2026.
G7 stays open until a real iPhone run proves Keychain, APNs and the
WireGuard engine, and until iOS is actually shipped. This page does not
dispatch a workflow, upload a build, or change App Store Connect.

Issue 16 asked for two things this page now records: the 1.0 decision,
and a milestone list with a definition of done for 6.1 and 6.2.

## Decision (issue 16)

**iOS remains a 1.0 gate.** G7 still requires Android, iOS, Windows,
macOS and Linux. G7 is not re-scoped. `docs/GA_CHECKLIST.md` stays
honest: iOS is scaffolded and can be signed, and it is not shipped.

A Mac on someone's desk is no longer the build gate. GitHub's `xcode-27`
runner builds the unsigned IPA on every CI run, and the same runner
signs when the Apple secrets are present.

## What exists today

- `app/ios/`: bundle ID `com.zmessenger.www`, display name **Z**, minimum
  iOS 15.0, Swift Package Manager (no Podfile). The version comes from
  `app/pubspec.yaml`, and `tool/check_version_parity.py` keeps it equal to
  Android's. Main is 5.2.0 (262).
- CI job **"iOS app (unsigned IPA)"** in `.github/workflows/build.yml` builds
  `flutter build ios --release --no-codesign` on `xcode-27` with the iOS 27
  SDK, checks that Runner exports the four `wg_*` entry points of the
  WireGuard engine, and uploads `z-ios-unsigned` (an IPA with no signature,
  for inspection only). That job does not read Apple signing secrets.
- WireGuard (ZWG): the same **in-process** engine as Android, built by
  `app/native/wgnet/build_ios.sh` as `wgnet.xcframework` (a static archive)
  and linked into Runner. It tunnels only Z's own connection to the relay.
  **No Network Extension, no Packet Tunnel Provider target and no VPN
  entitlement are needed**, and adding them would be wrong for this design.
  `wgManagedPlatform` in `app/lib/core/wireguard/wg_flag.dart` now includes
  iOS, so a signed build that receives `ZWG_SERVER_PUBKEY` and
  `ZWG_PROVISION_URL` can run the managed tunnel. The unsigned CI build
  gets none of those defines and stays Direct.
- Push: APNs client in `app/ios/Runner/PushBridge.swift`, relay sender in
  `server/apns.js`. Off until the relay has an APNs key
  (`docs/dev/apns.md`). `Runner.entitlements` asks for `aps-environment`
  and the Associated Domains for invite links.
- Secure Enclave biometric unlock (`BioKey.swift`), screen protection
  (`ScreenGuard.swift`), the 1024 px App Store icon (opaque, no alpha).
- Usage strings in `Info.plist`: camera, Face ID, microphone, photo library.
- App Store metadata draft: `app/distribution/appstore/` (English UK and Spanish).
- Privacy manifest: `app/ios/Runner/PrivacyInfo.xcprivacy`, copied into
  Runner.app; `tool/check_ios_privacy_manifest.py` checks it.
- Signed build: `.github/workflows/ios-testflight.yml` is the one signer.
  A hand-started run with no Apple secrets skips cleanly and stays green.
  With them it signs an App Store IPA (`z-ios.ipa` in the `z-ios-signed`
  artifact) with the iOS 27 SDK, and uploads it to App Store Connect only
  if the run ticks **upload** and the App Store Connect API key secrets
  are set. Pull requests run the gate and privacy-manifest checks on Linux
  and never see a secret.
- Tagged GitHub releases: on a `v*` tag, `build.yml` job `sign-ios` calls
  that same workflow with **upload** left false, signing required, and the
  `release-signing` environment. The signed IPA is attached to the GitHub
  Release as `z-ios.ipa` and listed in `SHA256SUMS.txt`. That App Store
  signed IPA is **not directly installable** on an iPhone; install from
  the App Store (app id 6852403633). A tag does not upload to App Store
  Connect and does not submit the app for review, so it cannot collide
  with a hand-started TestFlight upload of the same build number.

## Milestones and definition of done

Each item names the proof. A green CI job is evidence for a build; a
device run is evidence for 6.1; TestFlight availability is evidence for
6.2. Store submission after TestFlight is the owner's, and is outside
this list.

### 6.1 iOS target + Keychain vault + APNs

**DoD:** the app is running on a real iPhone, the vault is sealed with
the Keychain / Secure Enclave path, and push wakes the device.

| # | Milestone | Status on 28 Dec 2026 | Proof |
|---|---|---|---|
| 6.1.1 | iOS target builds | Done | CI job "iOS app (unsigned IPA)" produces `z-ios-unsigned` with the iOS 27 SDK and the four `wg_*` symbols |
| 6.1.2 | Keychain vault and Secure Enclave unlock | Code and CI wiring done; device proof open | `tool/check_ios_readiness.py`; a real-iPhone lock, unlock, reinstall and restore |
| 6.1.3 | APNs client and relay sender | Built, relay still off until an APNs key is supplied | `docs/dev/apns.md`; a real-iPhone wake with the app swiped away |
| 6.1.4 | Real-iPhone run of the app | Open | Someone installs a signed build on a device and opens a chat |

6.1 is done only when 6.1.4 has happened and 6.1.2 and 6.1.3 have been
seen on that device. Simulator runs and unsigned CI do not close 6.1.

### 6.2 TestFlight

**DoD:** a signed build is in TestFlight.

| # | Milestone | Status on 28 Dec 2026 | Proof |
|---|---|---|---|
| 6.2.1 | Unsigned CI stays green, and does not need signing secrets | Done | The "iOS app (unsigned IPA)" job on `main` |
| 6.2.2 | TestFlight workflow is ready to sign once the Apple secrets exist | Done | `.github/workflows/ios-testflight.yml` on `xcode-27`; `tool/ios_testflight_gate.sh`; a signed `z-ios-signed` IPA built with `iphoneos27.2` |
| 6.2.3 | Hand-started upload to App Store Connect | Upload of 5.2.0 (262) accepted on 26 Dec 2026 (`UPLOAD SUCCEEDED`, delivery UUID `597ed776-e920-4c24-976b-7c782ddfb105`). That IPA was built with the iOS 26.5 SDK; Apple warned that from April 2027 uploads must use the iOS 27 SDK. Processing and tester install still need a person in App Store Connect | Workflow log "UPLOAD SUCCEEDED"; the build appearing in TestFlight |
| 6.2.4 | Internal testers can install from TestFlight | Open until a person confirms the processed build | The build listed for testers in App Store Connect |

6.2 is done when 6.2.4 is true. This repository change does not upload
another build and does not change testers, tracks or store listing.

## What is left, in order

| # | Step | Who |
|---|------|-----|
| 1 | Enrol SCS in the **Apple Developer Program as an organisation**. Done: Secured Cyber Solutions Limited. | Finnian / Mort |
| 2 | Note the **Team ID** (Membership details). The public AASA file names `Y2D8DJWNU9.com.zmessenger.www`. | Whoever holds the account |
| 3 | Register the App ID `com.zmessenger.www` with **Push Notifications** and **Associated Domains**. The App Store profile used on 26 Dec 2026 is named for push. | Account holder |
| 4 | Apple Distribution certificate and App Store profile in GitHub secrets. Present: a signed IPA has already been produced. | Account holder |
| 5 | App Store Connect app record for `com.zmessenger.www`. An upload was accepted, so the record exists. | Account holder |
| 6 | Confirm the 26 Dec 2026 upload finished processing and is installable from TestFlight. | Someone with App Store Connect |
| 7 | Real-iPhone run: Keychain / Secure Enclave, APNs wake, invite links, WireGuard engine. This is the 6.1 DoD. | Someone with an iPhone |
| 8 | APNs key for the relay (`docs/dev/apns.md`). The `apple-app-site-association` file is already on zmessengers.com and www.zmessengers.com and names `Y2D8DJWNU9.com.zmessenger.www`. | Account holder for the APNs key |
| 9 | App Store listing: text, URLs and App Privacy draft are in `app/distribution/appstore/`. Age rating: 17+. Still needed: screenshots for the required iPhone and iPad sizes, taken from an iOS build. | Owner approves the draft; screenshots need a Mac/Simulator or the signed build |
| 10 | **Review notes**: drafted in `app/distribution/appstore/metadata/review_information/notes.txt`. The review contact is Finnian Bond; the phone number is set in App Store Connect and is not kept in the repository. | Owner approves |
| 11 | **Export compliance.** Decided by the owner on 25 Dec 2026: standard encryption only (exempt). `Info.plist` sets `ITSAppUsesNonExemptEncryption` to false. | Done in the repo |
| 12 | Submit for review and release. Store releases need the owner's OK. | Owner / Mort |

A later TestFlight upload is a hand-started **ios-testflight** run with
**upload** ticked, after the owner asks for it. Pull requests never
upload.

## Known review points

- **Account deletion.** Apps that let people create an account must offer
  account deletion in the app. Z's identity is a key on the device; say so
  in the review notes, and check the in-app wipe covers it.
- **Sign in with Apple** is not needed: Z has no third-party login.
- **Background modes**: only `remote-notification`.
- iPad is supported (`UIDeviceFamily` 1 and 2), so iPad screenshots are
  required.

## Secrets the signed workflow needs

Add these as GitHub Actions repository secrets (Settings → Secrets and
variables → Actions). Values are never committed or printed. Encode files
with `base64 -w0 file` (Linux) and paste the result.

| Secret | What it is | Where it comes from |
|---|---|---|
| `APPLE_TEAM_ID` | 10-character Team ID | Developer account → Membership details |
| `IOS_DIST_CERT_P12_BASE64` | Apple Distribution certificate with its private key, `.p12`, base64 | Certificates, Identifiers & Profiles → Certificates → **Apple Distribution**; export from Keychain as `.p12` with a password |
| `IOS_DIST_CERT_PASSWORD` | that `.p12` password | chosen at export |
| `IOS_PROVISION_PROFILE_BASE64` | **App Store Connect** provisioning profile for `com.zmessenger.www`, base64 | Profiles → "+" → App Store Connect; must include the distribution certificate, Push Notifications and Associated Domains |
| `APP_STORE_CONNECT_API_KEY_P8_BASE64` | App Store Connect API key `.p8`, base64 | App Store Connect → Users and Access → Integrations → App Store Connect API; role **App Manager** |
| `APP_STORE_CONNECT_KEY_ID` | the API key's Key ID | shown beside the key |
| `APP_STORE_CONNECT_ISSUER_ID` | the issuer ID | top of the same API keys page |
| `ZWG_SERVER_PUBKEY` | pinned public key of the managed WireGuard exit | same repository secret Play release uses |
| `ZWG_PROVISION_URL` | HTTPS provisioning URL for that exit | same repository secret Play release uses |
| `ZWG_ENDPOINT` | optional `host:port` of the exit | same repository secret Play release uses |

The signed job fails if `ZWG_SERVER_PUBKEY` or `ZWG_PROVISION_URL` is
missing, because an iOS release build is otherwise Direct. A `v*` tag also
fails if any Apple signing secret is missing, so the GitHub Release cannot
publish without `z-ios.ipa`. No new secret names are required beyond the
ones already used by TestFlight and the Android release.

The certificate can be made without a Mac: `openssl` on Linux can create the
private key and a CSR, Apple issues the certificate, and `openssl pkcs12
-export` makes the `.p12`. The profile and the app record are created on the
web.

Then: Actions → **ios-testflight** → Run workflow, first with *upload*
unticked (produces the `z-ios-signed` artifact), then with it ticked to send
the build to TestFlight. With any signing secret missing the run says which
names are missing and ends green. The unsigned CI job is independent of
this workflow and stays the pull-request check that iOS still builds.

A later `v*` tag signs iOS in `build.yml` after the `release-signing`
approval, attaches `z-ios.ipa` to the GitHub Release, and does not upload
to App Store Connect. To sign an already-tagged version such as v5.2.0
after this change is on `main`, without moving the tag: Actions →
**ios-testflight** → Run workflow, choose branch `main`, set **source_ref**
to `v5.2.0`, leave **upload** unticked, then attach the downloaded
`z-ios.ipa` to the existing release and add its SHA-256 to that release's
`SHA256SUMS.txt`. Do not tick **upload** for 5.2.0 (262): that build
number is already in App Store Connect.
