// The device secret that helps wrap the vault's master key lives in the OS
// keystore, or in a 0600 .device file where the keystore could not be
// written. These cover moving it into the keystore once that works (macOS,
// once a signed build can write it) without locking anyone out of their vault.
// The legacy file is removed only after the keychain read-back matches.

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:zapp/core/vault.dart';

class _Store implements DeviceSecretStore {
  final map = <String, String>{};
  bool failWrites = false;
  bool unreachable = false;
  int writes = 0;

  @override
  Future<String?> read(String key) async {
    if (unreachable) throw StateError('no keystore');
    return map[key];
  }

  @override
  Future<void> write(String key, String value) async {
    if (unreachable) throw StateError('no keystore');
    writes++;
    if (failWrites) return; // accepted but not kept, as -34018 looks
    map[key] = value;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late Directory dir;
  late _Store store;
  const secret = '{"identity":"device-secret-migration"}';

  File device() => File(p.join(dir.path, '.device'));

  setUp(() async {
    dir = await Directory.systemTemp.createTemp('zvault_dev');
    store = _Store();
    Vault.debugDeviceSecretStore = store;
    Vault.debugIsMacOS = true;
  });

  tearDown(() async {
    Vault.debugDeviceSecretStore = null;
    Vault.debugIsMacOS = null;
    await dir.delete(recursive: true);
  });

  /// A vault made while the keystore could not be used: the secret is in
  /// .device.
  Future<String> fileBackedVault() async {
    store.unreachable = true;
    final v = await Vault.open(rootOverride: dir);
    await v.kvPut('identity', secret);
    await v.db.close();
    store.unreachable = false;
    expect(await device().exists(), isTrue);
    return (await device().readAsString()).trim();
  }

  test(
      'verified keychain read-back removes the legacy .device file and the '
      'existing vault still opens', () async {
    final bytes = await fileBackedVault();
    final v = await Vault.open(rootOverride: dir);
    expect(await v.kvGet('identity'), secret);
    await v.db.close();
    expect(store.map['z_device_secret'], bytes);
    expect(await device().exists(), isFalse);

    // From now on the keystore entry is what opens it.
    final again = await Vault.open(rootOverride: dir);
    expect(await again.kvGet('identity'), secret);
    await again.db.close();
    expect(await device().exists(), isFalse);
  });

  test('a keychain read-back that does not match keeps .device', () async {
    final bytes = await fileBackedVault();
    store.failWrites = true;
    final v = await Vault.open(rootOverride: dir);
    expect(await v.kvGet('identity'), secret);
    await v.db.close();
    expect(store.writes, 1);
    expect(store.map, isEmpty);
    expect(await device().exists(), isTrue);
    expect((await device().readAsString()).trim(), bytes);
  });

  test(
      'a keychain entry that already matches .device removes the file '
      'without writing a new secret', () async {
    final bytes = await fileBackedVault();
    store.map['z_device_secret'] = bytes;
    store.writes = 0;
    final v = await Vault.open(rootOverride: dir);
    expect(await v.kvGet('identity'), secret);
    await v.db.close();
    expect(store.writes, 0);
    expect(store.map['z_device_secret'], bytes);
    expect(await device().exists(), isFalse);
  });

  test('a keystore entry that differs from .device leaves the file', () async {
    final v0 = await Vault.open(rootOverride: dir);
    await v0.kvPut('identity', secret);
    await v0.db.close();
    final kept = store.map['z_device_secret']!;
    expect(await device().exists(), isFalse);

    // A stray file must not replace the keystore's secret, and it is not
    // this secret's copy, so it is not erased.
    const stray = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    await device().writeAsString(stray);
    final v = await Vault.open(rootOverride: dir);
    expect(await v.kvGet('identity'), secret);
    await v.db.close();
    expect(store.map['z_device_secret'], kept);
    expect(store.writes, 1, reason: 'nothing is written on a later open');
    expect((await device().readAsString()).trim(), stray);
  });
}
