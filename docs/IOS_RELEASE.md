# Z Messenger on iOS: release checklist for TestFlight and the App Store

Status on 24 Dec 2026: **the iOS app builds, unsigned, on every CI run.**
Nothing is signed, on TestFlight or in the App Store, because SCS has no
Apple Developer account yet. Everything that can be done without that
account is in the repository; the rest is listed below with who does it.

## What exists today

- `app/ios/`: bundle ID `com.zmessenger.www`, display name **Z**, minimum
  iOS 15.0, Swift Package Manager (no Podfile). The version comes from
  `app/pubspec.yaml`, and `tool/check_version_parity.py` keeps it equal to
  Android's. Main is 5.1.2 (258).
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
  API key secrets are set.

## What is left, in order

| # | Step | Who |
|---|------|-----|
| 1 | Enrol SCS in the **Apple Developer Program as an organisation** (needs a D-U-N-S number for Secured Cyber Solutions, a legal-entity check and the yearly fee). **In progress on 24 Dec 2026** as Secured Cyber Solutions Limited, with developer@sc-solutions.co.uk as the Apple ID. | Finnian / Mort |
| 2 | Note the **Team ID** (Membership details). | Whoever holds the account |
| 3 | Register the App ID `com.zmessenger.www` with **Push Notifications** and **Associated Domains**. | Account holder |
| 4 | Create an **Apple Distribution** certificate, export it as a password-protected `.p12`. | Account holder (needs a Mac or a CSR) |
| 5 | Create an **App Store** provisioning profile for `com.zmessenger.www` that includes that certificate. | Account holder |
| 6 | In App Store Connect, create the **app record** for `com.zmessenger.www` (name, primary language, SKU). Uploads are refused without it. | Account holder |
| 7 | Create an **App Store Connect API key** (Users and Access → Integrations) with the App Manager role; keep the `.p8`, Key ID and Issuer ID. | Account holder |
| 8 | Add the GitHub secrets: `IOS_DIST_CERT_P12_BASE64`, `IOS_DIST_CERT_PASSWORD`, `IOS_PROVISION_PROFILE_BASE64`, `APPLE_TEAM_ID`, `APP_STORE_CONNECT_API_KEY_P8_BASE64`, `APP_STORE_CONNECT_KEY_ID`, `APP_STORE_CONNECT_ISSUER_ID`. | Account holder, or a bot once given the files |
| 9 | Run **ios-testflight** by hand with upload off; check the `z-ios-signed` artifact. Then run it with upload on. | Han, after 8 |
| 10 | **Export compliance.** `Info.plist` sets `ITSAppUsesNonExemptEncryption` to true, so each build asks for compliance information. Z is an end-to-end encrypted messenger, and France requires a declaration for encryption apps. Decide the classification and file any documents (for example a French declaration, or a CCATS if one is needed). | Owner, with Legal |
| 11 | App Store listing: the text, URLs and App Privacy draft are in `app/distribution/appstore/` (checked by `tool/check_appstore_metadata.py`). Still needed: screenshots for the required iPhone and iPad sizes, taken from an iOS build, and the age rating answers. | Owner approves the draft; screenshots need a Mac/Simulator or the signed build |
| 12 | **Review notes**: drafted in `app/distribution/appstore/metadata/review_information/notes.txt`, with steps for a reviewer to connect two devices, because Z has no usernames and pairs by QR code or invite. The review contact name and phone are still needed. | Owner approves |
| 13 | TestFlight on a real iPhone: push delivery, biometric unlock, invite links, and the WireGuard engine. | Someone with an iPhone |
| 14 | APNs key for the relay (`docs/dev/apns.md`), and `apple-app-site-association` on zmessengers.com and www.zmessengers.com naming `TEAMID.com.zmessenger.www`. | Account holder; Han for the website file |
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

The certificate can be made without a Mac: `openssl` on Linux can create the
private key and a CSR, Apple issues the certificate, and `openssl pkcs12
-export` makes the `.p12`. The profile and the app record are created on the
web.

Then: Actions → **ios-testflight** → Run workflow, first with *upload*
unticked (produces the `z-ios-signed` artifact), then with it ticked to send
the build to TestFlight. With any signing secret missing the run says which
names are missing and ends green.
