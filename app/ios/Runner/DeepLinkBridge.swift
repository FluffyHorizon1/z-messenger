import Flutter
import UIKit

/// The `z/deeplink` channel: invite links, handed to Dart — the iOS side of
/// `Deeplink.kt`.
///
/// An invite is `https://www.zmessengers.com/i#<code>`, and the code is in the
/// FRAGMENT, which no browser sends to a server. It arrives here as a universal
/// link (an `NSUserActivity` of type browsing-web) and is handed over as a
/// plain string; what is and is not an invite is `DeepLinks.filterClaims` and
/// `ConnectInvites.parseInvite`'s judgement, in Dart, in one place.
///
/// Two ways in, as on Android: Dart drains the link the app was launched with
/// by calling `take`, and a link that arrives while the app runs is pushed with
/// `link`. Until Dart has called `take` nothing is pushed — it has no handler
/// yet — so such a link waits for `take` instead.
final class DeepLinkBridge: NSObject, FlutterSceneLifeCycleDelegate {
  static let channelName = "z/deeplink"

  private var channel: FlutterMethodChannel?
  private var pending: String?
  private var dartReady = false

  func attach(messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: DeepLinkBridge.channelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self = self, call.method == "take" else {
        result(FlutterMethodNotImplemented)
        return
      }
      // Drained, not peeked: an invite handed over twice would be opened
      // twice, and the second attempt refused as already open.
      self.dartReady = true
      let link = self.pending
      self.pending = nil
      result(link)
    }
    self.channel = channel
  }

  /// The link the app was launched with, if it was launched with one.
  func scene(
    _ scene: UIScene, willConnectTo session: UISceneSession,
    options connectionOptions: UIScene.ConnectionOptions?
  ) -> Bool {
    guard let link = connectionOptions?.userActivities.compactMap { DeepLinkBridge.link(of: $0) }.first
    else { return false }
    deliver(link)
    return true
  }

  /// A link that arrived while the app was already running.
  func scene(_ scene: UIScene, continue userActivity: NSUserActivity) -> Bool {
    guard let link = DeepLinkBridge.link(of: userActivity) else { return false }
    deliver(link)
    return true
  }

  private func deliver(_ link: String) {
    if dartReady, let channel = channel {
      channel.invokeMethod("link", arguments: link)
    } else {
      pending = link
    }
  }

  private static func link(of activity: NSUserActivity) -> String? {
    guard activity.activityType == NSUserActivityTypeBrowsingWeb else { return nil }
    return activity.webpageURL?.absoluteString
  }
}
