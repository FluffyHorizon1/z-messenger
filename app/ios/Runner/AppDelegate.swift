import Flutter
import Foundation
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  /// Channel `z/backup_exclusion`, answered here and called from
  /// `lib/core/backup_exclusion.dart`:
  ///   exclude({"path": String}) -> Bool (true once the path is marked)
  static let backupExclusionChannel = "z/backup_exclusion"

  private var backupExclusion: FlutterMethodChannel?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    // The vault and the backup folder beside it must never reach iCloud or
    // an iTunes/Finder backup (docs/BACKUP.md §9): a restored copy carries
    // the wrapped master key without the device secret, and the metadata in
    // the clear. Re-mark them at every launch in case the flag was lost; Dart
    // marks them again as it creates them.
    AppDelegate.excludeVaultFromBackup()
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)

    let channel = FlutterMethodChannel(
      name: AppDelegate.backupExclusionChannel,
      binaryMessenger: engineBridge.applicationRegistrar.messenger()
    )
    channel.setMethodCallHandler { call, result in
      guard call.method == "exclude" else {
        result(FlutterMethodNotImplemented)
        return
      }
      guard let args = call.arguments as? [String: Any],
        let path = args["path"] as? String, !path.isEmpty
      else {
        result(FlutterError(code: "bad_args", message: "exclude needs a path", details: nil))
        return
      }
      do {
        result(try AppDelegate.excludeFromBackup(path: path))
      } catch {
        result(
          FlutterError(
            code: "exclude_failed", message: error.localizedDescription, details: nil))
      }
    }
    backupExclusion = channel
  }

  /// Marks [path] excluded from iCloud and device backups. A directory's
  /// flag covers everything inside it. Returns false if nothing is there yet.
  static func excludeFromBackup(path: String) throws -> Bool {
    guard FileManager.default.fileExists(atPath: path) else { return false }
    var url = URL(fileURLWithPath: path)
    var values = URLResourceValues()
    values.isExcludedFromBackup = true
    try url.setResourceValues(values)
    return true
  }

  /// `Vault.defaultRoot()`: `<Application Support>/z`, which holds the
  /// vault, its files, the app-lock settings and `backups/`.
  private static func excludeVaultFromBackup() {
    guard
      let support = FileManager.default.urls(
        for: .applicationSupportDirectory, in: .userDomainMask
      ).first
    else { return }
    let root = support.appendingPathComponent("z", isDirectory: true)
    for dir in [root, root.appendingPathComponent("backups", isDirectory: true)] {
      _ = try? excludeFromBackup(path: dir.path)
    }
  }
}
