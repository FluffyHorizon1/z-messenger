# Building Z from source

Z is one Flutter app plus a Node relay and a pure‑Dart crypto library. CI in
`.github/workflows/build.yml` builds installable artifacts for Android,
Windows, Linux, and macOS on every push and attaches them to tagged releases.
It also builds an unsigned iOS IPA on every push; that IPA is not a release
asset. On a `v*` tag, `sign-ios` calls the signer in
`.github/workflows/ios-testflight.yml` behind the same `release-signing`
approval as the other platforms, and the GitHub Release attaches `z-ios.ipa`.
That App Store signed IPA is not directly installable on an iPhone. A
TestFlight upload stays a separate hand-started run of **ios-testflight**
with **upload** ticked (`docs/IOS_RELEASE.md`). The steps below are the same
unsigned build by hand.

## Toolchain

| Tool | Version used / minimum |
|------|------------------------|
| Flutter | 3.44.7 stable (Dart 3.9+) |
| Node.js | 20+ (relay & protocol integration test) |
| Android | JDK 17, Android SDK (compileSdk 37, NDK 28.2.13676358, **CMake 3.31.5** — `sdkmanager --install "cmake;3.31.5"`; the build pins it in `app/android/build.gradle.kts` and fetches no toolchain of its own), the Gradle version pinned in `app/android/gradle/wrapper/gradle-wrapper.properties` (Android Gradle Plugin in `app/android/settings.gradle.kts`) |
| Linux | clang, cmake, ninja, `libgtk-3-dev`, `libsecret-1-dev`, `liblzma-dev` |
| Windows | Visual Studio 2022 with “Desktop development with C++” |
| macOS | Xcode 15+ |
| iOS | a Mac, Xcode, and Go. CI builds with Xcode 27 and the iOS 27 SDK (`tool/select_xcode27.sh`) |

> Note on the Android Gradle toolchain: the repo ships the Flutter‑generated
> default (AGP 9.0.1 / Gradle 9.1.0). If you build on a machine that cannot
> reach `services.gradle.org` for that exact distribution, you can pin any
> AGP 8.7+/Gradle 8.9+ pair instead (e.g. AGP `8.7.3` with
> `gradle-8.14.3-bin.zip`) — the app and all plugins compile cleanly on both;
> only the wrapper/plugin versions change, not the code.

## Clients (Flutter)

```bash
cd app
flutter pub get

flutter build apk --release            # Android → build/app/outputs/flutter-apk/
flutter build apk --release --split-per-abi   # smaller per-ABI APKs
flutter build linux   --release        # → build/linux/x64/release/bundle/
flutter build windows --release        # → build/windows/x64/runner/Release/
flutter build macos   --release        # → build/macos/Build/Products/Release/

# iOS, on a Mac. The engine has to be built first: without
# app/native/wgnet/build_ios.sh the wg_* symbols are absent and the app
# dials the relay directly. The result is unsigned.
(cd native/wgnet && go mod download)
native/wgnet/build_ios.sh
flutter build ios --release --no-codesign   # → build/ios/iphoneos/Runner.app
```

Run locally during development with `flutter run -d linux`
(or `windows`, `macos`, an attached Android device, or an iOS simulator
or device on a Mac). The iOS run needs the same `build_ios.sh` step first.
Signing, TestFlight, and the App Store are in [`IOS_RELEASE.md`](IOS_RELEASE.md).

`flutter build linux` downloads mimalloc's source from GitHub during the build
(a step of `media_kit_libs_linux`); it is compiled but nothing in Z links it.

### What the Linux build needs on the machine that runs it

The Linux bundle carries Flutter and the app's own plugins, and two things it
uses come from the system instead. Neither is needed to start Z.

| Used for | What | Debian, Ubuntu | Fedora | Arch |
|---|---|---|---|---|
| Playing voice messages | libmpv (`libmpv.so.2`, or `libmpv.so.1`) | `libmpv2` (`libmpv1` on Debian 11 and Ubuntu 22.04) | `mpv-libs` | `mpv` |
| Recording voice messages | `parecord` | `pulseaudio-utils` | `pulseaudio-utils` | `libpulse` |

Without libmpv, Z starts as usual and says above its first screen that voice
messages cannot play and what to install; everything else works, and a voice
message can still be saved from its menu (ADR 0013, amended 2026‑10‑04).
Without `parecord`, recording says it is unavailable. The Windows build ships
its own `libmpv-2.dll` beside `zapp.exe`; macOS and Android use their native
players.

### What the Windows build ships next to `libmpv-2.dll`

`flutter build windows` installs `THIRD_PARTY_NOTICES.md` and
`LICENSES/LGPL-2.1.txt`, `GPL-2.0.txt`, `LGPL-3.0.txt`, and `GPL-3.0.txt`
into the Release folder, beside `zapp.exe` and `libmpv-2.dll`. The Windows
CI job zips that whole folder and stops if any of those files is missing.
`sign-windows` unpacks the zip and packs it again with the same contents, so
a signed tag keeps them. Keep the `LICENSES` folder and
`THIRD_PARTY_NOTICES.md` next to the exe when you copy the build by hand.

The DLL fetched by `media_kit_libs_windows_audio` 1.0.9 is the 2023‑09‑24
audio build (mpv `652a1dd`, archive MD5 `cd738e16e2a19626d7cfa48801524f8c`).
Strings in that DLL include mpv `-Dgpl=false` and FFmpeg
`--disable-gpl --disable-nonfree --enable-version3`, version string
`n6.0`, with the FFmpeg libraries naming LGPL version 3 or later.
`THIRD_PARTY_NOTICES.md` has the full strings, the source offer, and the
checks that are still open: the DLL does not embed an FFmpeg commit, and
`packages/ffmpeg.cmake` in the media-kit build repos from that week still
contains `--enable-gpl --enable-nonfree`, which is not the string in the
DLL. Read the new DLL before reusing the notice if that package is bumped.
`tool/check_windows_notices.py` checks the files and the workflow. It does
not open a DLL.

## Relay (Node)

```bash
cd server
npm install
npm start            # ws://0.0.0.0:8080
# container (read-only fs, no volumes → provably storage-less):
docker compose up --build
```

## Checks

From the repository root, after the Flutter SDK in the table above is on
`PATH`:

```bash
python3 tool/dev_check.py
```

That script resolves `app/` and `protocol/`, then runs the same format check
CI runs (`dart format --output=none --set-exit-if-changed .`) and the
repository checks that need no secret, no live host, and no built artifact.
It prints each command and stops at the first failure. Those checks are
`check_version_parity.py`, `check_ios_readiness.py`, `check_osv_ignores.py`,
`check_crypto_pins.py`, `check_audit_scope.py`, `check_workflow.py`,
`check_ios_release_signing.py`,
`check_windows_notices.py`, `check_blueprints.py`,
`check_android_data_safety.py`, `check_a11y.py`, `check_test_criteria.py`,
`check_l10n.py`, `check_relay_url.py`, `check_ga.py`,
`check_ios_privacy_manifest.py`, and `check_appstore_metadata.py`, plus the
`test_check_*.py` scripts that cover them. `check_workflow.py` and
`check_crypto_pins.py` need PyYAML (`python3 -m pip install PyYAML`).

Static analysis is a separate command, the same one CI runs:

```bash
cd app && flutter analyze --no-fatal-infos
```

CI also runs `npm audit`, `osv-scanner`, `tool/dry_run_release.py`, and
`tool/test_release_verify.py`. Those are not part of the fast script.

## Tests

```bash
cd server   && npm test    # relay: auth, RAM queueing, no-disk-writes, spoofing
cd protocol && dart test   # crypto + a REAL conversation through the Node relay
cd kt       && npm test    # the transparency log
cd app      && flutter test --concurrency=1
```

CI runs the app suite serially (`--concurrency=1`): several files start a
relay and several clients, and running them together is what made unrelated
tests time out on a loaded machine.

CI also attaches line-coverage reports for those suites, the app, and the
transparency log. See [`COVERAGE.md`](COVERAGE.md) for how to read them and
how to produce the same files locally.

The protocol suite includes `test/relay_integration_test.dart`, which launches
the actual relay process, connects two real clients, and verifies the full
handshake / ratchet / offline‑queue / attachment / receipt flow end‑to‑end —
and asserts the relay never observed any plaintext.

## Signing for distribution

- **Android:** the release build is debug‑signed by default so
  `flutter build apk` works out of the box. For store/public distribution,
  create a keystore and a `app/android/key.properties`, and wire a `signingConfig`
  in `app/android/app/build.gradle.kts`.
- **macOS/Windows:** sign/notarize with your platform certificates before wide
  distribution. Unsigned builds run locally and for testing.
