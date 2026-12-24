// The Android keystore across flutter_secure_storage 10.3.4 → 11.2.0.
//
// The shipped call sites passed encryptedSharedPreferences: true and did
// not turn migration off. 10.3.4 then stores in its custom cipher, which
// 11.2.0 still opens when the name, prefix and ciphers are left alone.
// Entries that are still in the removed Tink store must not be replaced:
// the next read would delete them (resetOnError) and a new device secret
// would make the vault unopenable.

import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zapp/core/secure_storage.dart';
import 'package:zapp/core/vault.dart';

const _channel = MethodChannel('plugins.it_nomads.com/flutter_secure_storage');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  tearDown(debugResetAndroidSecretCheck);

  test('the options this app shipped select the custom cipher, not Tink', () {
    expect(
      androidSecretBackend(
        encryptedSharedPreferences: historicalEncryptedSharedPreferences,
        migrateOnAlgorithmChange: historicalMigrateOnAlgorithmChange,
      ),
      AndroidSecretBackend.customCipher,
    );
    // The only combination 10.3.4 keeps on EncryptedSharedPreferences.
    // 11 removed that backend and cannot read it.
    expect(
      androidSecretBackend(
        encryptedSharedPreferences: true,
        migrateOnAlgorithmChange: false,
      ),
      AndroidSecretBackend.tinkEncryptedSharedPreferences,
    );
    expect(
      androidSecretBackend(
        encryptedSharedPreferences: false,
        migrateOnAlgorithmChange: true,
      ),
      AndroidSecretBackend.customCipher,
    );
  });

  test('v11 options name the same custom cipher and do not move the store', () {
    final sent = zAndroidOptions.toMap();
    expect(sent.containsKey('encryptedSharedPreferences'), isFalse);
    expect(sent['storageNamespace'], '');
    expect(
      sent['preferencesKeyPrefix'],
      '',
      reason: 'empty means the plugin default $androidSecureStorageKeyPrefix',
    );
    expect(
      sent['keyCipherAlgorithm'],
      'RSA_ECB_OAEPwithSHA_256andMGF1Padding',
    );
    expect(sent['storageCipherAlgorithm'], 'AES_GCM_NoPadding');
    expect(sent['migrateOnAlgorithmChange'], 'true');
    expect(sent['resetOnError'], 'true');
    // Same map as constructing the defaults and then pinning the ciphers
    // we depend on. A namespace or a prefix would be a different store.
    expect(sent['storageNamespace'],
        AndroidOptions.defaultOptions.toMap()['storageNamespace']);
    expect(
      sent['preferencesKeyPrefix'],
      AndroidOptions.defaultOptions.toMap()['preferencesKeyPrefix'],
    );
  });

  test('an unreadable legacy report blocks access; a clean one does not', () {
    expect(
      androidUpgradeKeepsExistingData(
        const SecureStorageUpgradeStatus(state: SecureStorageUpgradeState.ok),
      ),
      isTrue,
    );
    expect(
      androidUpgradeKeepsExistingData(SecureStorageUpgradeStatus.unsupported),
      isTrue,
    );
    expect(
      androidUpgradeKeepsExistingData(
        const SecureStorageUpgradeStatus(
          state: SecureStorageUpgradeState.unknown,
          reason: SecureStorageUpgradeReason.authenticationRequired,
        ),
      ),
      isTrue,
    );
    for (final state in [
      SecureStorageUpgradeState.legacyDataUnreadable,
      SecureStorageUpgradeState.legacyDataDiscarded,
    ]) {
      expect(
        androidUpgradeKeepsExistingData(
          SecureStorageUpgradeStatus(
            state: state,
            reason: SecureStorageUpgradeReason.legacyBackendPresent,
            entryCount: 2,
            willDiscardOnNextAccess: true,
          ),
        ),
        isFalse,
        reason: state.name,
      );
    }
  });

  test('Tink entries are not replaced with a new device secret', () async {
    final writes = <String>[];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'checkUpgradeStatus') {
        return <String, Object?>{
          'state': 'legacyDataUnreadable',
          'reason': 'legacyBackendPresent',
          'entryCount': 2,
          'willDiscardOnNextAccess': true,
          'details': 'still in EncryptedSharedPreferences',
        };
      }
      if (call.method == 'write') {
        final args = (call.arguments as Map).cast<String, Object?>();
        writes.add(args['key'] as String);
      }
      return null;
    });
    final dir = await Directory.systemTemp.createTemp('z_legacy_esp_');
    addTearDown(() async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, null);
      if (dir.existsSync()) dir.deleteSync(recursive: true);
    });

    await expectLater(
      Vault.open(rootOverride: dir),
      throwsA(
        isA<SecureStorageLegacyUnreadable>().having(
          (e) => e.status.reason,
          'reason',
          SecureStorageUpgradeReason.legacyBackendPresent,
        ),
      ),
    );
    expect(writes, isEmpty);
    expect(File('${dir.path}/key.json').existsSync(), isFalse);
    expect(File('${dir.path}/.device').existsSync(), isFalse);
  });

  test('a failed upgrade inspection does not touch storage', () async {
    final calls = <String>[];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, (call) async {
      calls.add(call.method);
      if (call.method == 'checkUpgradeStatus') {
        throw PlatformException(code: 'inspect_failed', message: 'keystore');
      }
      return null;
    });
    final dir = await Directory.systemTemp.createTemp('z_inspect_fail_');
    addTearDown(() async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, null);
      if (dir.existsSync()) dir.deleteSync(recursive: true);
    });

    await expectLater(
      Vault.open(rootOverride: dir),
      throwsA(
        isA<PlatformException>().having(
          (e) => e.code,
          'code',
          'inspect_failed',
        ),
      ),
    );
    expect(calls, ['checkUpgradeStatus']);
    expect(File('${dir.path}/key.json').existsSync(), isFalse);
    expect(File('${dir.path}/.device').existsSync(), isFalse);
  });

  test('a readable custom-cipher secret is kept', () async {
    final existing = base64Encode(Uint8List(32));
    final writes = <String>[];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, (call) async {
      switch (call.method) {
        case 'checkUpgradeStatus':
          return <String, Object?>{
            'state': 'ok',
            'reason': 'none',
            'entryCount': 1,
            'willDiscardOnNextAccess': false,
          };
        case 'read':
          final args = (call.arguments as Map).cast<String, Object?>();
          if (args['key'] == 'z_device_secret') return existing;
          return null;
        case 'write':
          final args = (call.arguments as Map).cast<String, Object?>();
          writes.add(args['key'] as String);
          return null;
        default:
          return null;
      }
    });
    final dir = await Directory.systemTemp.createTemp('z_custom_cipher_');
    addTearDown(() async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, null);
      if (dir.existsSync()) dir.deleteSync(recursive: true);
    });

    final vault = await Vault.open(rootOverride: dir);
    addTearDown(vault.db.close);
    expect(writes, isNot(contains('z_device_secret')));
    expect(File('${dir.path}/.device').existsSync(), isFalse);
  });
}
