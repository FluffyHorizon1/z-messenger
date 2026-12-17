#!/usr/bin/env bash
# CI entry point: fetches the Go modules (with retries) and builds
# libwgnet.so for arm64-v8a, armeabi-v7a and x86_64 into
# app/android/app/src/main/jniLibs/ (git-ignored; Gradle packages it).
#
# Same inputs, same bytes:
#   * Go: the version in go.mod, through actions/setup-go (go-version-file).
#   * NDK: one fixed version, the one the app's Gradle build uses
#     (flutter.ndkVersion of the pinned Flutter SDK), or ZWG_NDK_VERSION when
#     set. It is installed with sdkmanager if the runner image lacks it.
#   * build_android.sh builds with -trimpath and an empty build id; VCS
#     stamping is off, so the checkout directory and its state never reach
#     the library.
# The reproducible-build slots build the engine the same way, in different
# directories, so a path or toolchain leak shows up in their comparison.
set -euo pipefail
cd "$(dirname "$0")"

sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
: "${sdk:?ANDROID_HOME is not set (the runner image sets it)}"
ver="${ZWG_NDK_VERSION:-}"
if [ -z "$ver" ]; then
  root="${FLUTTER_ROOT:-}"
  if [ -z "$root" ] && command -v flutter >/dev/null; then
    root="$(cd "$(dirname "$(readlink -f "$(command -v flutter)")")/.." && pwd)"
  fi
  ext="$root/packages/flutter_tools/gradle/src/main/kotlin/FlutterExtension.kt"
  if [ -f "$ext" ]; then
    ver="$(sed -n 's/^ *val ndkVersion: String = "\([0-9.]*\)".*/\1/p' "$ext" | head -1)"
  fi
fi
if [ -z "$ver" ]; then
  echo "could not tell which NDK the app builds with; set ZWG_NDK_VERSION" >&2
  exit 1
fi
ndk="$sdk/ndk/$ver"
if [ ! -f "$ndk/source.properties" ]; then
  sdkm="$(ls "$sdk"/cmdline-tools/latest/bin/sdkmanager "$sdk"/cmdline-tools/*/bin/sdkmanager 2>/dev/null | head -1 || true)"
  if [ -z "$sdkm" ]; then
    echo "NDK $ver is not installed and no sdkmanager was found" >&2
    exit 1
  fi
  # Licences are answered from a process substitution, not a pipe: with
  # pipefail, "yes | sdkmanager" fails on yes's SIGPIPE when sdkmanager has
  # finished and stopped reading, even though the install worked. Success
  # is judged by the NDK being there.
  for i in 1 2 3; do
    "$sdkm" --install "ndk;$ver" >/dev/null < <(yes 2>/dev/null) || true
    [ -f "$ndk/source.properties" ] && break
    [ "$i" = 3 ] && { echo "could not install NDK $ver" >&2; exit 1; }
    sleep 15
  done
fi
rev=$(sed -n 's/^Pkg.Revision *= *//p' "$ndk/source.properties")
if [ "$rev" != "$ver" ]; then
  echo "NDK at $ndk reports $rev, expected $ver" >&2
  exit 1
fi
if [ "${rev%%.*}" -lt 27 ]; then
  echo "NDK r27 or newer is required (16 KB pages)" >&2
  exit 1
fi
export ANDROID_NDK_HOME="$ndk"
echo "NDK $rev, $(go version)"

# One TLS timeout from the module proxy is not a build error.
for i in 1 2 3; do
  go mod download && break
  [ "$i" = 3 ] && exit 1
  sleep 15
done
export GOFLAGS="-mod=readonly -buildvcs=false"
./build_android.sh
