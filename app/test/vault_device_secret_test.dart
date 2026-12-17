// The device secret that helps wrap the vault's master key lives in the OS
// keystore, or in a 0600 .device file where the keystore could not be
// written. These cover moving it into the keystore once that works (macOS,
// once a signed build can write it) without locking anyone out of their vault.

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
      'keystore empty, .device present: the same bytes move in and the '
      'existing vault opens', () async {
    final bytes = await fileBackedVault();
    final v = await Vault.open(rootOverride: dir);
    expect(await v.kvGet('identity'), secret);
    await v.db.close();
    expect(store.map['z_device_secret'], bytes);

    // From now on the keystore entry is what opens it.
    final again = await Vault.open(rootOverride: dir);
    expect(await again.kvGet('identity'), secret);
    await again.db.close();
  });

  test('a keystore write that does not persist falls back to .device',
      () async {
    final bytes = await fileBackedVault();
    store.failWrites = true;
    final v = await Vault.open(rootOverride: dir);
    expect(await v.kvGet('identity'), secret);
    await v.db.close();
    expect(store.writes, 1);
    expect(store.map, isEmpty);
    expect((await device().readAsString()).trim(), bytes);
  });

  test('a keystore entry that already exists wins over .device', () async {
    final v0 = await Vault.open(rootOverride: dir);
    await v0.kvPut('identity', secret);
    await v0.db.close();
    final kept = store.map['z_device_secret']!;
    expect(await device().exists(), isFalse);

    // A stray file must not replace the keystore's secret.
    await device()
        .writeAsString('AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');
    final v = await Vault.open(rootOverride: dir);
    expect(await v.kvGet('identity'), secret);
    await v.db.close();
    expect(store.map['z_device_secret'], kept);
    expect(store.writes, 1, reason: 'nothing is written on a later open');
  });
}
