#!/usr/bin/env bash
# Select the newest stable Xcode 27 on the xcode-27 runner image and record
# the Xcode and iOS SDK versions in the log. Apple's ITMS-90725: from April
# 2027, App Store uploads must be built with the iOS 27 SDK or later.
set -euo pipefail
ls -d /Applications/Xcode*.app
# Skip release candidates and betas. The image also exposes them through
# plain symlinks (Xcode_27.3.app -> Xcode_27.3_Release_Candidate.app), so
# judge each entry by the bundle it resolves to, not by its own name.
best=""
best_real=""
for app in /Applications/Xcode_27*.app; do
  real=$(cd "$app" && pwd -P)
  case "$real" in
    *[Rr]elease_[Cc]andidate*|*[Bb]eta*) echo "skipping $app -> $real"; continue ;;
  esac
  ver=$(basename "$real" .app); ver=${ver#Xcode_}
  if [ -z "$best" ] || [ "$(printf '%s\n%s\n' "$best" "$ver" | sort -V | tail -n1)" = "$ver" ]; then
    best=$ver
    best_real=$real
  fi
done
if [ -z "$best_real" ]; then echo "no stable Xcode 27 found" >&2; exit 1; fi
sudo xcode-select -s "$best_real/Contents/Developer"
echo "Selected $best_real"
xcodebuild -version
sdk=$(xcrun --sdk iphoneos --show-sdk-version)
echo "iOS SDK: iphoneos$sdk"
case "$sdk" in
  27.*) ;;
  *) echo "expected the iOS 27 SDK, got iphoneos$sdk" >&2; exit 1 ;;
esac
