import Flutter
import UIKit
import UserNotifications

/// The `z/push` channel: Apple Push Notification service (APNs) for Z —
/// the iOS side of what Firebase Cloud Messaging does on Android. No Firebase
/// runs on iOS: the token handed to Dart is the APNs device token itself, and
/// the relay sends to Apple directly (server/apns.js).
///
/// What the relay sends is one fixed alert ("New message" / "Open Z to read
/// your messages."), the same bytes for every wake: no sender, no message, no
/// conversation. iOS shows it itself, which is the counterpart of the generic
/// local notification Android's background handler raises. It also carries
/// content-available, so a backgrounded app gets a moment to reconnect and
/// drain its queue. While Z is in front nothing is shown: the wake is handed
/// to Dart, which nudges the live link.
///
/// Dart calls: `requestPermission`, `permitted`, `token` (→ {token, environment}),
/// `forgetToken`. Pushed to Dart: `tokenRefresh` (a new token), `wake`.
///
/// Registration needs a signed build whose provisioning profile has the Push
/// Notifications capability (the `aps-environment` entitlement); an unsigned
/// build fails to register and `token` answers nil, so push stays off.
final class PushBridge: NSObject, UNUserNotificationCenterDelegate {
  static let channelName = "z/push"

  private var channel: FlutterMethodChannel?
  private var waiting: [FlutterResult] = []
  private var lastToken: String?
  private var dartReady = false

  func attach(messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(name: PushBridge.channelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self else { return }
      self.dartReady = true
      switch call.method {
      case "requestPermission":
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) {
          granted, _ in
          DispatchQueue.main.async { result(granted) }
        }
      case "permitted":
        UNUserNotificationCenter.current().getNotificationSettings { settings in
          let ok: Bool
          switch settings.authorizationStatus {
          case .authorized, .provisional, .ephemeral: ok = true
          default: ok = false
          }
          DispatchQueue.main.async { result(ok) }
        }
      case "token":
        self.waiting.append(result)
        UIApplication.shared.registerForRemoteNotifications()
        // An answer that never comes (no network to Apple at all) must not
        // leave Dart waiting for ever: nil after 30 s, push simply stays off.
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { [weak self] in
          self?.answer(token: nil)
        }
      case "forgetToken":
        UIApplication.shared.unregisterForRemoteNotifications()
        self.lastToken = nil
        result(nil)
      default:
        result(FlutterMethodNotImplemented)
      }
    }
    self.channel = channel
    // Set after the plugins have registered, so this — not a linked but
    // unconfigured plugin — decides what a wake does while Z is in front.
    UNUserNotificationCenter.current().delegate = self
  }

  // MARK: AppDelegate forwards these.

  func didRegister(deviceToken: Data) {
    let hex = deviceToken.map { String(format: "%02x", $0) }.joined()
    let renewed = lastToken != nil && lastToken != hex
    lastToken = hex
    if waiting.isEmpty, renewed, dartReady {
      channel?.invokeMethod("tokenRefresh", arguments: hex)
    }
    answer(token: hex)
  }

  func didFailToRegister() {
    answer(token: nil)
  }

  /// A wake that arrived with Z in the background (content-available): tell
  /// Dart, and give the link time to drain before iOS suspends the app again.
  func didReceiveRemote(completion: @escaping (UIBackgroundFetchResult) -> Void) {
    if dartReady { channel?.invokeMethod("wake", arguments: nil) }
    DispatchQueue.main.asyncAfter(deadline: .now() + 20) { completion(.newData) }
  }

  private func answer(token: String?) {
    let pending = waiting
    waiting.removeAll()
    guard !pending.isEmpty else { return }
    let reply: Any? = token.map { ["token": $0, "environment": PushBridge.environment()] }
    for r in pending { r(reply) }
  }

  // MARK: UNUserNotificationCenterDelegate

  /// Z is in front: show nothing (the live link is about to deliver the
  /// message itself) and nudge it.
  func userNotificationCenter(
    _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
    withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
  ) {
    if dartReady { channel?.invokeMethod("wake", arguments: nil) }
    completionHandler([])
  }

  /// The alert was tapped: iOS has opened Z, which connects and drains.
  func userNotificationCenter(
    _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
    withCompletionHandler completionHandler: @escaping () -> Void
  ) {
    if dartReady { channel?.invokeMethod("wake", arguments: nil) }
    completionHandler()
  }

  /// Which APNs environment this build's token belongs to: "sandbox" when
  /// the embedded provisioning profile grants aps-environment=development (a
  /// development-signed build), otherwise "production" — App Store and
  /// TestFlight builds carry no embedded profile, and an ad-hoc or
  /// distribution profile says production.
  static func environment() -> String {
    guard
      let url = Bundle.main.url(forResource: "embedded", withExtension: "mobileprovision"),
      let data = try? Data(contentsOf: url),
      let text = String(data: data, encoding: .isoLatin1),
      let key = text.range(of: "<key>aps-environment</key>")
    else { return "production" }
    let rest = text[key.upperBound...]
    guard let open = rest.range(of: "<string>"), let close = rest.range(of: "</string>"),
      open.upperBound <= close.lowerBound
    else { return "production" }
    let value = rest[open.upperBound..<close.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
    return value == "development" ? "sandbox" : "production"
  }
}
