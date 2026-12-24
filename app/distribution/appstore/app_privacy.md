# App Privacy answers (draft)

Draft for the App Store Connect "App Privacy" section, based on the Play
Data safety form in `app/distribution/play-data-safety.csv` and
`docs/DATA_MAP.md`. The owner confirms before it is entered.

- **Tracking:** No. Z does not track users across apps or websites. The
  privacy manifest says the same (`NSPrivacyTracking` false).
- **Data collected:**
  - *Identifiers > User ID*: the account's routing identifier, a hash of a
    public key, used to deliver messages. Not linked to a name, phone number
    or email, because none is collected. Purpose: App Functionality.
  - *Identifiers > Device ID*: the push token, only if the user turns on
    notifications. Purpose: App Functionality.
  - Messages are end-to-end encrypted and held only in memory until
    delivered; they are not collected in readable form.
- **Data linked to the user:** No, in the sense that no identity outside the
  app is attached. Confirm with the owner, because Apple treats a persistent
  identifier as linkable if it can be tied to the user.
- **Data used to track:** No.
- **Privacy policy:** https://www.zmessengers.com/privacy
