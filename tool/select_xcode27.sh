#!/usr/bin/env bash
# Select the newest stable Xcode 27 on the xcode-27 runner image and record
# the Xcode and iOS SDK versions in the log. Apple's ITMS-90725: from April
# 2027, App Store uploads must be built with the iOS 27 SDK or later.
set -euo pipefail
ls -d /Applications/Xcode*.app
# Skip release candidates and betas (for example Xcode_27.3_Release_Candidate.app).
app=$(ls -d /Applications/Xcode_27*.app | grep -Ev 'Release_Candidate|[Bb]eta' | sort -V | tail -n1)
if [ -z "$app" ]; then echo "no stable Xcode 27 found" >&2; exit 1; fi
sudo xcode-select -s "$app/Contents/Developer"
echo "Selected $app"
xcodebuild -version
sdk=$(xcrun --sdk iphoneos --show-sdk-version)
echo "iOS SDK: iphoneos$sdk"
case "$sdk" in
  27.*) ;;
  *) echo "expected the iOS 27 SDK, got iphoneos$sdk" >&2; exit 1 ;;
esac
