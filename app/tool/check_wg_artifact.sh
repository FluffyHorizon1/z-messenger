#!/usr/bin/env bash
# Checks a BUILT release artefact (APK or AAB) for the WireGuard engine and
# its gate, instead of trusting the source:
#
#   * libwgnet.so is in the artefact for every ABI asked for, and exports the
#     four C entry points the app looks up (wg_start, wg_free,
#     wg_last_handshake, wg_stop);
#   * the Dart snapshot (libapp.so) of each ABI carries the gate's marker, so
#     the gate code is compiled into this build;
#   * the merged manifest declares no VpnService and no BIND_VPN_SERVICE
#     (the tunnel runs in-process; Play's VPN declaration does not apply);
#   * with ZWG_EXPECT_CONFIGURED=1 (the Play build): the pinned exit key and
#     the provisioning URL passed to the build are compiled in. Their values
#     are never printed.
#
#   tool/check_wg_artifact.sh build/app/outputs/flutter-apk/app-release.apk
#   tool/check_wg_artifact.sh build/app/outputs/bundle/release/app-release.aab
#   tool/check_wg_artifact.sh app-arm64-v8a-release.apk arm64-v8a   # split APK
#
# Needs unzip, the NDK's llvm-nm (or readelf) and grep; aapt2 (Android build-tools) for an APK's
# manifest. Exit 1 on any miss.
set -euo pipefail

artifact="${1:?apk or aab path}"
shift || true
abis=("$@")
if [ "${#abis[@]}" -eq 0 ]; then abis=(arm64-v8a armeabi-v7a x86_64); fi
marker='zwg-gate-1'
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

case "$artifact" in
  *.aab) kind=aab; libdir=base/lib; manifest=base/manifest/AndroidManifest.xml ;;
  *.apk) kind=apk; libdir=lib; manifest=AndroidManifest.xml ;;
  *) echo "expected an .apk or .aab: $artifact" >&2; exit 1 ;;
esac
unzip -q -o "$artifact" "$libdir/*" "$manifest" -d "$tmp"

# The NDK's llvm-nm reads every ABI's ELF; readelf only if there is no NDK.
nm_bin="$(ls "${ANDROID_NDK_HOME:-/nonexistent}"/toolchains/llvm/prebuilt/*/bin/llvm-nm \
  "${ANDROID_HOME:-/nonexistent}"/ndk/*/toolchains/llvm/prebuilt/*/bin/llvm-nm 2>/dev/null | sort -V | tail -1 || true)"
defined_syms() {
  if [ -n "$nm_bin" ]; then
    "$nm_bin" -D --defined-only --format=posix "$1" | awk '{print $1}'
  else
    readelf -W --dyn-syms "$1" | awk '$7 != "UND" {print $8}'
  fi
}
echo "symbols read with ${nm_bin:-readelf}"

bad=0
fail() { echo "FAIL $*" >&2; bad=$((bad + 1)); }

for abi in "${abis[@]}"; do
  so="$tmp/$libdir/$abi/libwgnet.so"
  if [ ! -f "$so" ]; then fail "$abi: libwgnet.so is not in the artefact"; continue; fi
  syms="$(defined_syms "$so")"
  for sym in wg_start wg_free wg_last_handshake wg_stop; do
    if printf '%s\n' "$syms" | grep -qx "$sym"; then :; else fail "$abi: libwgnet.so does not export $sym"; fi
  done
  app="$tmp/$libdir/$abi/libapp.so"
  if [ ! -f "$app" ]; then fail "$abi: libapp.so is not in the artefact"; continue; fi
  if ! grep -aqF "$marker" "$app"; then fail "$abi: the WireGuard gate is not compiled into libapp.so"; fi
  if [ "${ZWG_EXPECT_CONFIGURED:-}" = 1 ]; then
    : "${ZWG_SERVER_PUBKEY:?ZWG_SERVER_PUBKEY is needed with ZWG_EXPECT_CONFIGURED=1}"
    : "${ZWG_PROVISION_URL:?ZWG_PROVISION_URL is needed with ZWG_EXPECT_CONFIGURED=1}"
    grep -aqF -- "$ZWG_SERVER_PUBKEY" "$app" || fail "$abi: the pinned exit key is not compiled in"
    grep -aqF -- "$ZWG_PROVISION_URL" "$app" || fail "$abi: the provisioning URL is not compiled in"
  fi
  echo "ok   $abi: libwgnet.so exports the engine, the gate is compiled in"
done

# The merged manifest: no VpnService, no BIND_VPN_SERVICE.
if [ "$kind" = apk ]; then
  aapt2="$(ls "${ANDROID_HOME:-/nonexistent}"/build-tools/*/aapt2 2>/dev/null | sort -V | tail -1 || true)"
  if [ -z "$aapt2" ]; then fail "aapt2 not found under ANDROID_HOME/build-tools"; text=""; else
    text="$("$aapt2" dump xmltree --file AndroidManifest.xml "$artifact")"
  fi
else
  # The bundle's manifest is protobuf; its strings are plain UTF-8.
  text="$(strings -a "$tmp/$manifest")"
fi
if [ -z "$text" ]; then fail "could not read the merged manifest"; fi
if printf '%s\n' "$text" | grep -qE 'BIND_VPN_SERVICE|VpnService|android\.net\.VpnService'; then
  fail "the merged manifest declares a VpnService (the tunnel must stay in-process)"
else
  echo "ok   the merged manifest has no VpnService / BIND_VPN_SERVICE"
fi

if [ "$bad" -ne 0 ]; then
  echo "$bad WireGuard artefact check(s) failed for $artifact" >&2
  exit 1
fi
echo "WireGuard artefact checks passed for $artifact"
