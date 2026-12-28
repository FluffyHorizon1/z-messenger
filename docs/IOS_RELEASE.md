# Z Messenger on iOS: release checklist for TestFlight and the App Store

Status on 28 Dec 2026: **the unsigned iOS CI build is green, the Apple
signing secrets are in the repository, and App Store Connect accepted one
upload on 26 Dec 2026.** iOS is still not shipped: G7 needs a TestFlight
install on a real iPhone, then the App Store. Milestones and definitions of
done for ROADMAP 6.1 and 6.2 are in [`IOS_MILESTONES.md`](IOS_MILESTONES.md).
This page does not start an upload or change a store track.

## What exists today

- `app/ios/`: bundle ID `com.zmessenger.www`, display name **Z**, minimum
  iOS 15.0, Swift Package Manager (no Podfile). The version comes from
  `app/pubspec.yaml`, and `tool/check_version_parity.py` keeps it equal to
  Android's. Main is 5.2.0 (262).
- CI job **"iOS app (unsigned IPA)"** in `.github/workflows/build.yml` builds
  `flutter build ios --release --no-codesign`, checks that Runner exports the
  four `wg_*` entry points of the WireGuard engine, and uploads
  `z-ios-unsigned` (an IPA with no signature, for inspection only).
- WireGuard (ZWG): the same **in-process** engine as Android, built by
  `app/native/wgnet/build_ios.sh` as `wgnet.xcframework` (a static archive)
  and linked into Runner. It tunnels only Z's own connection to the relay.
  **No Network Extension, no Packet Tunnel Provider target and no VPN
  entitlement are needed**, and adding them would be wrong for this design.
  The managed release tunnel (per-device provisioning) is Android-only for
  now (`wgManagedPlatform` in `app/lib/core/wireguard/wg_flag.dart`), so an
  iOS release build stays Direct until that gate is widened on purpose.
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
- Signed build and upload: `.github/workflows/ios-testflight.yml`, started by
  hand only. With no Apple secrets it skips cleanly and stays green. With
  them it signs an App Store IPA (`z-ios-signed`), and uploads it to App
  Store Connect only if the run ticks **upload** and the App Store Connect
  API key secrets are set. The signed build also needs `ZWG_SERVER_PUBKEY`
  and `ZWG_PROVISION_URL`, the same WireGuard values Play release uses.
  Pull requests only run the gate and privacy-manifest checks.

## What is left, in order

| # | Step | Who |
|---|------|-----|
| 1 | Enrol SCS in the **Apple Developer Program as an organisation**. | Done. Signing secrets are present; a signed upload succeeded on 26 Dec 2026. |
| 2 | Note the **Team ID** (Membership details). | Done. The public AASA file names `Y2D8DJWNU9.com.zmessenger.www`. |
| 3 | Register the App ID `com.zmessenger.www` with **Push Notifications** and **Associated Domains**. | Done for signing: the 26 Dec profile was named `Z Messenger App Store Push`. |
| 4 | Create an **Apple Distribution** certificate, export it as a password-protected `.p12`. | Done. The signed workflow imported it. |
| 5 | Create an **App Store** provisioning profile for `com.zmessenger.www` that includes that certificate. | Done. The signed IPA carried `embedded.mobileprovision`. |
| 6 | In App Store Connect, create the **app record** for `com.zmessenger.www` (name, primary language, SKU). Uploads are refused without it. | Done. App Store Connect accepted the 26 Dec upload. |
| 7 | Create an **App Store Connect API key** (Users and Access → Integrations) with the App Manager role; keep the `.p8`, Key ID and Issuer ID. | Done. The upload step authenticated with that key. |
| 8 | Add the GitHub secrets: `IOS_DIST_CERT_P12_BASE64`, `IOS_DIST_CERT_PASSWORD`, `IOS_PROVISION_PROFILE_BASE64`, `APPLE_TEAM_ID`, `APP_STORE_CONNECT_API_KEY_P8_BASE64`, `APP_STORE_CONNECT_KEY_ID`, `APP_STORE_CONNECT_ISSUER_ID`. | Done. A hand-started run on 26 Dec logged `sign=true`. |
| 9 | Run **ios-testflight** by hand with upload off; check the `z-ios-signed` artifact. Then run it with upload on. | Signed IPA built. Upload on 26 Dec used the iOS 26.5 SDK. A later Xcode 27 run built `iphoneos27.2` with upload off. Do not start another upload from this checklist unless the owner asks. |
| 10 | **Export compliance.** Decided by the owner on 25 Dec 2026: standard encryption only (exempt). `Info.plist` sets `ITSAppUsesNonExemptEncryption` to false, so builds do not ask for compliance documents. | Done in the repo |
| 11 | App Store listing: the text, URLs and App Privacy draft are in `app/distribution/appstore/` (checked by `tool/check_appstore_metadata.py`). Age rating: 17+ (`app/distribution/appstore/age_rating.txt`). Still needed: screenshots for the required iPhone and iPad sizes, taken from an iOS build. | Owner approves the draft; screenshots need a Mac/Simulator or the signed build |
| 12 | **Review notes**: drafted in `app/distribution/appstore/metadata/review_information/notes.txt`, with steps for a reviewer to connect two devices, because Z has no usernames and pairs by QR code or invite. The review contact is Finnian Bond; the phone number is set in App Store Connect and is not kept in the repository. | Owner approves |
| 13 | TestFlight on a real iPhone: push delivery, biometric unlock, invite links, and the WireGuard engine. | Someone with an iPhone. This is the open 6.1 / 6.2 device proof. |
| 14 | APNs key for the relay (`docs/dev/apns.md`). The AASA file is already on www.zmessengers.com and names `Y2D8DJWNU9.com.zmessenger.www`; zmessengers.com redirects there. | Account holder for the APNs key |
| 15 | Submit for review and release. Store releases need the owner's OK. | Owner / Mort |

## Known review points

- **Account deletion.** Apps that let people create an account must offer
  account deletion in the app. Z's identity is a key on the device; say so
  in the review notes, and check the in-app wipe covers it.
- **Sign in with Apple** is not needed: Z has no third-party login.
- **Background modes**: only `remote-notification`.
- iPad is supported (`UIDeviceFamily` 1 and 2), so iPad screenshots are
  required.

## Secrets the signed workflow needs

These GitHub Actions repository secrets (Settings → Secrets and variables →
Actions) are already set: a signed run on 26 Dec 2026 found them. Values
are never committed or printed. If a secret is rotated, encode files with
`base64 -w0 file` (Linux) and paste the result.

| Secret | What it is | Where it comes from |
|---|---|---|
| `APPLE_TEAM_ID` | 10-character Team ID | Developer account → Membership details |
| `IOS_DIST_CERT_P12_BASE64` | Apple Distribution certificate with its private key, `.p12`, base64 | Certificates, Identifiers & Profiles → Certificates → **Apple Distribution**; export from Keychain as `.p12` with a password |
| `IOS_DIST_CERT_PASSWORD` | that `.p12` password | chosen at export |
| `IOS_PROVISION_PROFILE_BASE64` | **App Store Connect** provisioning profile for `com.zmessenger.www`, base64 | Profiles → "+" → App Store Connect; must include the distribution certificate, Push Notifications and Associated Domains |
| `APP_STORE_CONNECT_API_KEY_P8_BASE64` | App Store Connect API key `.p8`, base64 | App Store Connect → Users and Access → Integrations → App Store Connect API; role **App Manager** |
| `APP_STORE_CONNECT_KEY_ID` | the API key's Key ID | shown beside the key |
| `APP_STORE_CONNECT_ISSUER_ID` | the issuer ID | top of the same API keys page |

The certificate can be made without a Mac: `openssl` on Linux can create the
private key and a CSR, Apple issues the certificate, and `openssl pkcs12
-export` makes the `.p12`. The profile and the app record are created on the
web.

Then: Actions → **ios-testflight** → Run workflow, first with *upload*
unticked (produces the `z-ios-signed` artifact), then with it ticked to send
the build to TestFlight. With any signing secret missing the run says which
names are missing and ends green. A signed run also needs the WireGuard
secrets `ZWG_SERVER_PUBKEY` and `ZWG_PROVISION_URL`. Do not tick upload
unless a new TestFlight build is wanted.
