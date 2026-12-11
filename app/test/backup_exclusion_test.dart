// iOS: the vault and its backup folder are kept out of iCloud and device
// backups (docs/BACKUP.md §9). The native half (ios/Runner/AppDelegate.swift)
// cannot run here, so these tests stand in for it on the channel and check
// what the Dart half asks for, and that it never gets in the way:
//
//   1. On iOS, exclude() asks the native side to mark exactly the given path.
//   2. Off iOS it does nothing and touches no channel.
//   3. A missing native side or a native error is reported as false, never
//      thrown, so a vault that cannot be marked still opens.
//   4. Opening the vault marks its root, and opening the backup store marks
//      the backups/ folder inside it.
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zapp/core/backup_exclusion.dart';
import 'package:zapp/core/backup_store.dart';
import 'package:zapp/core/vault.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  final calls = <MethodCall>[];
  final temps = <Directory>[];

  void answer(Object? Function(MethodCall call) reply) {
    messenger.setMockMethodCallHandler(BackupExclusion.channel, (call) async {
      calls.add(call);
      return reply(call);
    });
  }

  setUp(calls.clear);
  tearDown(() {
    BackupExclusion.debugIsIOS = null;
    messenger.setMockMethodCallHandler(BackupExclusion.channel, null);
  });
  tearDownAll(() {
    for (final d in temps) {
      if (d.existsSync()) d.deleteSync(recursive: true);
    }
  });

  Future<Directory> tempDir() async {
    final d = await Directory.systemTemp.createTemp('z_bx_');
    temps.add(d);
    return d;
  }

  test('on iOS it asks the native side to mark the path', () async {
    BackupExclusion.debugIsIOS = true;
    answer((_) => true);
    final dir = await tempDir();

    expect(await BackupExclusion.exclude(dir), isTrue);
    expect(calls, hasLength(1));
    expect(calls.single.method, 'exclude');
    expect(calls.single.arguments, {'path': dir.path});
  });

  test('off iOS it does nothing', () async {
    BackupExclusion.debugIsIOS = false;
    answer((_) => true);

    expect(await BackupExclusion.exclude(await tempDir()), isFalse);
    expect(calls, isEmpty);
  });

  test('a missing or failing native side is false, not an exception', () async {
    BackupExclusion.debugIsIOS = true;
    final dir = await tempDir();

    // No handler registered: MissingPluginException.
    expect(await BackupExclusion.exclude(dir), isFalse);

    answer((_) => throw PlatformException(code: 'exclude_failed'));
    expect(await BackupExclusion.exclude(dir), isFalse);
  });

  test('opening the vault and the backup store marks both folders', () async {
    BackupExclusion.debugIsIOS = true;
    answer((_) => true);
    final root = await tempDir();

    final vault = await Vault.open(rootOverride: root);
    expect(calls.map((c) => (c.arguments as Map)['path']), [root.path]);

    final store = await BackupStore.open(vault);
    expect(calls.map((c) => (c.arguments as Map)['path']), [
      root.path,
      store.dir.path,
    ]);
    await vault.db.close();
  });
}
