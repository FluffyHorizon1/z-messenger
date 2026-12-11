// Keeping the vault and its backup folder out of iCloud and device backups
// on iOS (docs/BACKUP.md §9).
//
// Android does this in the manifest (`allowBackup="false"` and
// `data_extraction_rules.xml`). iOS has no manifest switch: every file under
// Application Support is in the backup set unless its URL, or a directory
// above it, carries `isExcludedFromBackup`. A restored copy of the vault is
// worse than none — the wrapped master key without the device secret that
// unwraps it, and the contact graph and message timing in the clear — so the
// flag goes on the vault root, which holds `backups/` too.
//
// The native half is `ios/Runner/AppDelegate.swift`, channel
// `z/backup_exclusion`, which also re-marks both folders at every launch.
// Everywhere else this is a no-op.

import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

class BackupExclusion {
  static const MethodChannel channel = MethodChannel('z/backup_exclusion');

  /// Overrides the platform check, so a test on Linux can drive the iOS path.
  @visibleForTesting
  static bool? debugIsIOS;

  static bool get _isIOS => debugIsIOS ?? (!kIsWeb && Platform.isIOS);

  /// Marks [dir] excluded from backup. True once it is marked; false where
  /// there is nothing to do (not iOS), the native side is missing (a test),
  /// or it failed. Never throws: a vault that cannot be marked still has to
  /// open, and the next launch tries again.
  static Future<bool> exclude(Directory dir) async {
    if (!_isIOS) return false;
    try {
      final ok = await channel.invokeMethod<bool>('exclude', {
        'path': dir.path,
      });
      return ok ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException catch (e) {
      debugPrint('backup exclusion failed for ${dir.path}: ${e.message}');
      return false;
    }
  }
}
