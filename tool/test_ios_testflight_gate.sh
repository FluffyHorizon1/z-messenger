#!/usr/bin/env bash
# Prove the TestFlight gate: missing Apple secrets skip cleanly, a full
# signing set can sign, and upload stays off unless the run asked for it
# and the App Store Connect secrets are present. Prints only names.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATE="$ROOT/tool/ios_testflight_gate.sh"
out=$(mktemp)
trap 'rm -f "$out"' EXIT

run_gate() {
  : > "$out"
  env GITHUB_OUTPUT="$out" "$@" bash "$GATE" >/dev/null
}

expect() {
  local sign=$1 upload=$2
  grep -qx "sign=$sign" "$out"
  grep -qx "upload=$upload" "$out"
}

# No secrets: skip, stay green.
run_gate
expect false false

# Signing secrets only, upload not requested.
run_gate IOS_DIST_CERT_P12_BASE64=x IOS_DIST_CERT_PASSWORD=x \
  IOS_PROVISION_PROFILE_BASE64=x APPLE_TEAM_ID=x UPLOAD_REQUESTED=false
expect true false

# Signing secrets, upload requested, App Store Connect secrets missing.
run_gate IOS_DIST_CERT_P12_BASE64=x IOS_DIST_CERT_PASSWORD=x \
  IOS_PROVISION_PROFILE_BASE64=x APPLE_TEAM_ID=x UPLOAD_REQUESTED=true
expect true false

# Full set, upload requested.
run_gate IOS_DIST_CERT_P12_BASE64=x IOS_DIST_CERT_PASSWORD=x \
  IOS_PROVISION_PROFILE_BASE64=x APPLE_TEAM_ID=x UPLOAD_REQUESTED=true \
  APP_STORE_CONNECT_API_KEY_P8_BASE64=x APP_STORE_CONNECT_KEY_ID=x \
  APP_STORE_CONNECT_ISSUER_ID=x
expect true true

# Full set, upload not requested: sign only.
run_gate IOS_DIST_CERT_P12_BASE64=x IOS_DIST_CERT_PASSWORD=x \
  IOS_PROVISION_PROFILE_BASE64=x APPLE_TEAM_ID=x UPLOAD_REQUESTED=false \
  APP_STORE_CONNECT_API_KEY_P8_BASE64=x APP_STORE_CONNECT_KEY_ID=x \
  APP_STORE_CONNECT_ISSUER_ID=x
expect true false

# One signing secret missing: do not sign, even if upload was asked.
run_gate IOS_DIST_CERT_P12_BASE64=x IOS_DIST_CERT_PASSWORD=x \
  IOS_PROVISION_PROFILE_BASE64=x UPLOAD_REQUESTED=true \
  APP_STORE_CONNECT_API_KEY_P8_BASE64=x APP_STORE_CONNECT_KEY_ID=x \
  APP_STORE_CONNECT_ISSUER_ID=x
expect false false

# A tagged release requires signing: missing secrets fail, they do not skip.
if env GITHUB_OUTPUT="$out" REQUIRE_SIGNING=true bash "$GATE" >/dev/null 2>&1; then
  echo "REQUIRE_SIGNING=true with no secrets must fail" >&2
  exit 1
fi
: > "$out"
env GITHUB_OUTPUT="$out" REQUIRE_SIGNING=true \
  IOS_DIST_CERT_P12_BASE64=x IOS_DIST_CERT_PASSWORD=x \
  IOS_PROVISION_PROFILE_BASE64=x APPLE_TEAM_ID=x UPLOAD_REQUESTED=false \
  bash "$GATE" >/dev/null
expect true false

echo "iOS TestFlight gate: skip without secrets, sign when they are present, upload only when asked, fail a required release sign."
