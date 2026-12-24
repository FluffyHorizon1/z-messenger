// Android key storage across the flutter_secure_storage 10 → 11 upgrade.
//
// 10.3.4 is what shipped. Every call site passed
// `AndroidOptions(encryptedSharedPreferences: true)` and left
// `migrateOnAlgorithmChange` at its default, true. In that combination the
// plugin does not keep the Jetpack EncryptedSharedPreferences (Tink) store:
// `FlutterSecureStorage.java` in 10.3.4 stays on Tink only when the flag is
// true AND migration is off. Otherwise the first access copies any Tink
// entries into the custom cipher (RSA-OAEP key wrap, AES-GCM data) and
// reads and writes that cipher from then on. The parameter is ignored once
// that copy has been made.
//
// 11.2.0 removed the Tink backend and the parameter. It did not remove the
// custom cipher, and it did not change the store's name or key prefix when
// no namespace and no prefix are set (both versions use
// SharedPreferences "FlutterSecureStorage" and the prefix
// [androidSecureStorageKeyPrefix]). [zAndroidOptions] names that cipher
// explicitly so a later default cannot move the store.
//
// Data that is STILL in the Tink store — a migration 10.3.4 did not finish —
// cannot be decrypted by 11. The plugin's own check says so, and with
// `resetOnError` (on by default, and what this app has been running) the
// next read or write deletes it. [ensureAndroidSecretsStillReadable] runs
// first and refuses, so that data is left on disk for a 10.3.4 build to
// migrate. It is not replaced with a new device secret.

import 'package:flutter/foundation.dart' show FlutterError, visibleForTesting;
import 'package:flutter/services.dart' show ServicesBinding;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// Default key prefix in flutter_secure_storage 10.3.4 and 11.2.0
/// (`FlutterSecureStorageConfig.DEFAULT_KEY_PREFIX`). An empty
/// `preferencesKeyPrefix` means "use this". Changing it makes old entries
/// unreadable.
const androidSecureStorageKeyPrefix =
    'VGhpcyBpcyB0aGUgcHJlZml4IGZvciBhIHNlY3VyZSBzdG9yYWdlCg';

/// The Android store 11.2.0 opens for data 10.3.4 wrote with migration on.
const AndroidOptions zAndroidOptions = AndroidOptions(
  resetOnError: true,
  migrateOnAlgorithmChange: true,
  migrateWithBackup: false,
  keyCipherAlgorithm: KeyCipherAlgorithm.RSA_ECB_OAEPwithSHA_256andMGF1Padding,
  storageCipherAlgorithm: StorageCipherAlgorithm.AES_GCM_NoPadding,
);

/// One handle, so a wipe and a write cannot aim at different stores.
const FlutterSecureStorage zSecureStorage = FlutterSecureStorage(
  aOptions: zAndroidOptions,
  // Same macOS keychain choice every call site on main makes. The runner
  // entitlements are what make the write succeed; this names no access group.
  mOptions: MacOsOptions(),
);

/// Which Android backend 10.3.4 selects. Mirrors the condition in
/// `FlutterSecureStorage.readUnsafe` / `continueInitialize`: Tink is kept
/// only when encrypted shared preferences are requested and migration is off.
enum AndroidSecretBackend {
  customCipher,
  tinkEncryptedSharedPreferences,
}

AndroidSecretBackend androidSecretBackend({
  required bool encryptedSharedPreferences,
  required bool migrateOnAlgorithmChange,
}) {
  if (encryptedSharedPreferences && !migrateOnAlgorithmChange) {
    return AndroidSecretBackend.tinkEncryptedSharedPreferences;
  }
  return AndroidSecretBackend.customCipher;
}

/// What vault.dart and app_lock.dart passed before this upgrade.
const bool historicalEncryptedSharedPreferences = true;

/// The 10.3.4 default those call sites did not override.
const bool historicalMigrateOnAlgorithmChange = true;

/// Thrown when 11 reports existing Android entries it cannot decrypt.
/// Nothing was deleted and no replacement secret was written.
class SecureStorageLegacyUnreadable implements Exception {
  final SecureStorageUpgradeStatus status;
  const SecureStorageLegacyUnreadable(this.status);

  @override
  String toString() => 'SecureStorageLegacyUnreadable(${status.state.name}/'
      '${status.reason.name}, ${status.entryCount} entr'
      '${status.entryCount == 1 ? 'y' : 'ies'}): '
      'Android secure-storage data from an older plugin is not readable '
      'by flutter_secure_storage 11. It was left in place.';
}

/// False when the next read or write would fail to decrypt existing entries
/// or, with `resetOnError`, delete them.
bool androidUpgradeKeepsExistingData(SecureStorageUpgradeStatus status) =>
    !status.hasDataLoss;

bool _androidSecretsChecked = false;

@visibleForTesting
void debugResetAndroidSecretCheck() {
  _androidSecretsChecked = false;
}

/// True when Flutter has a binding, so a method channel can be invoked.
/// A unit test that never called `TestWidgetsFlutterBinding.ensureInitialized`
/// has none. That is not an Android device, and it is the only case where
/// the inspection is skipped. Every other failure is propagated: swallowing
/// it would let the next read, with `resetOnError`, delete a store this
/// build cannot decrypt and then write a new device secret.
bool androidUpgradeInspectionAvailable() {
  try {
    ServicesBinding.instance;
    return true;
  } on FlutterError {
    return false;
  }
}

/// Refuses before a read or write when 11 would not be able to decrypt what
/// is already stored, or when the inspection itself fails. Platforms without
/// the check report [SecureStorageUpgradeStatus.unsupported], whose state is
/// ok. A thrown inspection is not treated as "no data".
Future<void> ensureAndroidSecretsStillReadable() async {
  if (_androidSecretsChecked) return;
  if (!androidUpgradeInspectionAvailable()) return;
  final status = await zSecureStorage.checkUpgradeStatus(
    aOptions: zAndroidOptions,
  );
  if (!androidUpgradeKeepsExistingData(status)) {
    throw SecureStorageLegacyUnreadable(status);
  }
  _androidSecretsChecked = true;
}
