import Flutter
import UIKit

/// The `z/share` channel: hands one piece of text to the iOS share sheet —
/// the iOS side of `ShareText.kt`.
///
/// Text only, deliberately: an invite is a bearer token (R23), so no subject,
/// title, or file attachment is supplied. Returns `true` when the sheet is
/// presented and `false` otherwise so Dart can fall back to the clipboard.
final class ShareTextBridge {
  static let channelName = "z/share"

  private var channel: FlutterMethodChannel?

  func attach(messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: ShareTextBridge.channelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      guard call.method == "text" else {
        result(FlutterMethodNotImplemented)
        return
      }
      guard
        let args = call.arguments as? [String: Any],
        let text = args["text"] as? String,
        !text.isEmpty
      else {
        result(false)
        return
      }
      self?.present(text: text, result: result)
    }
    self.channel = channel
  }

  private func present(text: String, result: @escaping FlutterResult) {
    DispatchQueue.main.async {
      guard let presenter = Self.topViewController() else {
        result(false)
        return
      }
      let sheet = UIActivityViewController(
        activityItems: [text], applicationActivities: nil)
      if let popover = sheet.popoverPresentationController {
        popover.sourceView = presenter.view
        popover.sourceRect = CGRect(
          x: presenter.view.bounds.midX,
          y: presenter.view.bounds.midY,
          width: 0,
          height: 0)
        popover.permittedArrowDirections = []
      }
      presenter.present(sheet, animated: true) {
        result(true)
      }
    }
  }

  private static func topViewController() -> UIViewController? {
    let scenes = UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
    let activeScene =
      scenes.first(where: { $0.activationState == .foregroundActive })
      ?? scenes.first
    let window =
      activeScene?.windows.first(where: { $0.isKeyWindow })
      ?? activeScene?.windows.first
    var top = window?.rootViewController
    while let presented = top?.presentedViewController {
      top = presented
    }
    return top
  }
}
