#!/usr/bin/env bash
# Decides whether the iOS TestFlight workflow can sign, and whether it can
# upload. Reads secret values only from the environment, and prints only
# secret NAMES, never values.
#
#   SIGN_SECRETS   IOS_DIST_CERT_P12_BASE64, IOS_DIST_CERT_PASSWORD,
#                  IOS_PROVISION_PROFILE_BASE64, APPLE_TEAM_ID
#   UPLOAD_SECRETS APP_STORE_CONNECT_API_KEY_P8_BASE64,
#                  APP_STORE_CONNECT_KEY_ID, APP_STORE_CONNECT_ISSUER_ID
#
# Writes to $GITHUB_OUTPUT (if set):
#   sign=true|false     every signing secret is present
#   upload=true|false   sign=true, every App Store Connect secret is present,
#                       and the run asked to upload (UPLOAD_REQUESTED=true)
#
# Missing secrets are not an error: the workflow then skips cleanly, so the
# repository stays green until the Apple Developer account exists.
set -euo pipefail

missing_sign=()
for name in IOS_DIST_CERT_P12_BASE64 IOS_DIST_CERT_PASSWORD IOS_PROVISION_PROFILE_BASE64 APPLE_TEAM_ID; do
  if [ -z "${!name:-}" ]; then missing_sign+=("$name"); fi
done

missing_upload=()
for name in APP_STORE_CONNECT_API_KEY_P8_BASE64 APP_STORE_CONNECT_KEY_ID APP_STORE_CONNECT_ISSUER_ID; do
  if [ -z "${!name:-}" ]; then missing_upload+=("$name"); fi
done

sign=false
upload=false
if [ "${#missing_sign[@]}" -eq 0 ]; then
  sign=true
else
  echo "iOS signing secrets not set: ${missing_sign[*]}"
  echo "Skipping the signed build. See docs/IOS_RELEASE.md."
fi

if [ "$sign" = true ]; then
  if [ "${UPLOAD_REQUESTED:-false}" != true ]; then
    echo "Upload not requested for this run; a signed IPA will be built only."
  elif [ "${#missing_upload[@]}" -ne 0 ]; then
    echo "Upload requested, but App Store Connect secrets are not set: ${missing_upload[*]}"
    echo "The signed IPA will be kept as an artifact and not uploaded."
  else
    upload=true
  fi
fi

echo "sign=$sign upload=$upload"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "sign=$sign"
    echo "upload=$upload"
  } >> "$GITHUB_OUTPUT"
fi
