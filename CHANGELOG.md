# Changelog

## 5.2.1 (263) - 2026-12-31

Changes since 5.2.0 (262).

### App
- When the app loads saved developer-mode settings, it now refuses remote handle log, transparency log and witness addresses that do not use https. Settings explains which address was refused. Handles remain optional. (#195)
- New contact and group invites are now created as version 3. A version-3 invite needs a recipient whose app can read that version; Z 5.2.0 can. This version still opens version-2 invites. (#197)
- A held post-quantum device-list signature and its version are now saved together, so a crash can't leave them mismatched. (#205)

### Website
- The website names the current release, links its download buttons to that release on GitHub, adds a list of changes, and says that the iOS app is coming soon to the App Store. It also explains the invite change. (#184, #197)

### Builds and maintenance
- iOS builds now use Xcode 27 and the iOS 27 SDK. (#185)
- Tagged GitHub releases now require and attach a signed iOS IPA, and list it in SHA256SUMS.txt. This IPA is not directly installable on an iPhone, and a tag does not upload it to App Store Connect. (#193)
- The required CI check now fails if the main test job fails. Other tests and developer tools were updated. (#186, #188, #189, #196, #198, #201, #202)
- Documentation and App Store listing text were clarified, including the optional server telemetry agent, iOS release status and Cloudflare coverage. (#187, #188, #190, #191, #192, #194, #200)
