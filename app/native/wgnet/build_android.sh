#!/usr/bin/env bash
# Builds libwgnet.so for each Android ABI with the NDK's clang and drops it
# where Gradle packages it (app/android/app/src/main/jniLibs/<abi>/, which
# is git-ignored). Needs Go and ANDROID_NDK_HOME (NDK r27 or newer).
# 64-bit libraries are linked for 16 KB pages (Play, Android 15+);
# tool/check_16k.sh verifies the APK afterwards.
set -euo pipefail
cd "$(dirname "$0")"
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the NDK}"
api=24
case "$(uname -s)" in
  Linux*) host=linux-x86_64 ;;
  Darwin*) host=darwin-x86_64 ;;
  *) host=windows-x86_64 ;;
esac
tc="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host/bin"
jni=../../android/app/src/main/jniLibs
build() { # abi goarch cc [goarm]
  local abi=$1 goarch=$2 cc=$3
  mkdir -p "$jni/$abi"
  GOOS=android GOARCH=$goarch GOARM=${4:-} CGO_ENABLED=1 CC="$tc/$cc" \
    go build -buildmode=c-shared -trimpath \
    -ldflags="-s -w -buildid= -extldflags=-Wl,-z,max-page-size=16384" \
    -o "$jni/$abi/libwgnet.so" ./capi
  rm -f "$jni/$abi/libwgnet.h"
  echo "$jni/$abi/libwgnet.so"
}
build arm64-v8a   arm64 "aarch64-linux-android${api}-clang"
build x86_64      amd64 "x86_64-linux-android${api}-clang"
build armeabi-v7a arm   "armv7a-linux-androideabi${api}-clang" 7
