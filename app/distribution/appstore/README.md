# App Store Connect metadata draft (not submitted)

Draft listing text for Z on the App Store, prepared from the live Google Play
listing (read 24 Dec 2026) and the repository's own docs. **Nothing here has
been entered in App Store Connect**, and nothing is uploaded by CI. The owner
approves the text before it is used.

Layout follows the folders `fastlane deliver` reads, so it can be uploaded
later with an App Store Connect API key if wanted:

```
appstore/
  primary_category.txt
  copyright.txt
  privacy_url.txt
  support_url.txt
  marketing_url.txt
  metadata/en-GB/{name,subtitle,description,keywords,promotional_text,release_notes}.txt
  metadata/es-ES/{name,subtitle,description,keywords,promotional_text,release_notes}.txt
  metadata/review_information/{notes,email_address}.txt
  app_privacy.md          draft answers for the App Privacy section
  screenshots/            (empty: see below)
```

Limits checked by `tool/check_appstore_metadata.py`: name 30, subtitle 30,
keywords 100 bytes, promotional text 170, description 4000, release notes 4000.

## Still needed before submission

- **Screenshots.** App Store Connect needs 6.9" or 6.5" iPhone screenshots,
  and 13" iPad screenshots because the app supports iPad
  (`UIDeviceFamily` 1 and 2). They must come from an iOS build, on a
  simulator or device, so they wait for a Mac with the iOS Simulator or for
  the signed build. The Play screenshots are Android and should not be reused.
- **Review contact** (first name, last name, phone, email) and a **demo
  setup**: Z pairs by QR code or invite, so the notes explain how a reviewer
  connects two devices.
- **Age rating** questionnaire answers.
- **App Privacy** answers: draft in `app_privacy.md`.
- **Export compliance**: `ITSAppUsesNonExemptEncryption` is true in
  `Info.plist`; see `docs/IOS_RELEASE.md`.
