import Flutter
import UIKit

/// The `z/screen` channel: keeps Z's window out of screenshots and screen
/// recordings, and blank in the app switcher — the iOS side of what
/// `MainActivity.kt` does with FLAG_SECURE on Android.
///
/// Dart decides when (`core/screen_security.dart`: while the vault is open,
/// unless the setting is off, and while the unlock screen shows the
/// passphrase); this only applies it. Channel `z/screen`:
///   secure(Bool) -> null
///
/// Two things are done while it is on:
///  * The window's layer is hosted inside the secure canvas of a
///    `UITextField` with `isSecureTextEntry`. The system leaves anything drawn
///    there out of screenshots, screen recordings and mirroring. Only layers
///    move: views, touches and rotation are untouched.
///  * An opaque cover goes over the window as the app stops being active, so
///    the snapshot iOS keeps for the app switcher shows no chat.
final class ScreenGuard: NSObject {
  static let channelName = "z/screen"

  private var channel: FlutterMethodChannel?
  private var wanted = false
  private var field: UITextField?
  private var shieldedWindow: UIWindow?
  private var hostLayer: CALayer?
  private var shieldedCanvas: CALayer?
  private var frameKeeper: CADisplayLink?
  private var cover: UIView?

  func attach(messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: ScreenGuard.channelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call, result: result)
    }
    self.channel = channel
    let center = NotificationCenter.default
    center.addObserver(
      self, selector: #selector(appWillResignActive),
      name: UIApplication.willResignActiveNotification, object: nil)
    center.addObserver(
      self, selector: #selector(appDidBecomeActive),
      name: UIApplication.didBecomeActiveNotification, object: nil)
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard call.method == "secure" else {
      result(FlutterMethodNotImplemented)
      return
    }
    // As on Android: only `true` turns it on; anything else turns it off.
    wanted = (call.arguments as? Bool) == true
    if wanted {
      guard shield() else {
        // Dart forgets what it asked and asks again on the next change.
        result(
          FlutterError(
            code: "shield_unavailable",
            message: "no window to keep from capture", details: nil))
        return
      }
    } else {
      unshield()
      removeCover()
    }
    result(nil)
  }

  private func appWindow() -> UIWindow? {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    let scene = scenes.first { $0.activationState == .foregroundActive } ?? scenes.first
    return scene?.windows.first { $0.isKeyWindow } ?? scene?.windows.first
  }

  /// Hosts the window's layer in a secure text field's canvas. Returns false
  /// when there is no window or the system gave no canvas to host it in.
  private func shield() -> Bool {
    if field != nil { return true }
    guard let window = appWindow(), let host = window.layer.superlayer else {
      return false
    }
    let secure = UITextField()
    secure.isSecureTextEntry = true
    secure.isUserInteractionEnabled = false
    // The field must cover the whole window. With only centre constraints an
    // empty field keeps its small intrinsic size in the middle of the
    // screen, and the window's layer, hosted in the field's canvas, is then
    // drawn from the canvas's origin: shifted down and to the right, with
    // the rest of the screen blank.
    secure.translatesAutoresizingMaskIntoConstraints = true
    secure.frame = window.bounds
    secure.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    window.addSubview(secure)
    secure.layoutIfNeeded()
    // iOS 17 added a sublayer to the field; the canvas is the last one there
    // and the first before.
    let canvas: CALayer?
    if #available(iOS 17.0, *) {
      canvas = secure.layer.sublayers?.last
    } else {
      canvas = secure.layer.sublayers?.first
    }
    guard let canvas = canvas else {
      secure.removeFromSuperview()
      return false
    }
    host.addSublayer(secure.layer)
    secure.layer.frame = host.bounds
    canvas.frame = secure.layer.bounds
    canvas.addSublayer(window.layer)
    window.layer.frame = canvas.bounds
    shieldedCanvas = canvas
    startKeepingFrame()
    field = secure
    shieldedWindow = window
    hostLayer = host
    return true
  }

  /// Keeps the secure field, its canvas and the window's layer the size of
  /// the window after rotation or a size change.
  private func startKeepingFrame() {
    frameKeeper?.invalidate()
    let link = CADisplayLink(target: self, selector: #selector(keepFrame))
    link.preferredFrameRateRange = CAFrameRateRange(minimum: 1, maximum: 10, preferred: 5)
    link.add(to: .main, forMode: .common)
    frameKeeper = link
  }

  @objc private func keepFrame() {
    guard let window = shieldedWindow, let host = hostLayer, let secure = field,
      let canvas = shieldedCanvas
    else { return }
    if secure.frame != window.bounds { secure.frame = window.bounds }
    if secure.layer.frame != host.bounds { secure.layer.frame = host.bounds }
    if canvas.frame != secure.layer.bounds { canvas.frame = secure.layer.bounds }
    if window.layer.frame != canvas.bounds { window.layer.frame = canvas.bounds }
  }

  private func unshield() {
    guard let secure = field else { return }
    frameKeeper?.invalidate()
    frameKeeper = nil
    if let window = shieldedWindow, let host = hostLayer {
      host.addSublayer(window.layer)
    }
    secure.layer.removeFromSuperlayer()
    secure.removeFromSuperview()
    field = nil
    shieldedWindow = nil
    hostLayer = nil
    shieldedCanvas = nil
  }

  @objc private func appWillResignActive() {
    guard wanted, cover == nil, let window = appWindow() else { return }
    let view = UIView(frame: window.bounds)
    view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    view.backgroundColor = UIColor(red: 5 / 255, green: 8 / 255, blue: 16 / 255, alpha: 1)
    window.addSubview(view)
    window.bringSubviewToFront(view)
    cover = view
  }

  @objc private func appDidBecomeActive() {
    removeCover()
  }

  private func removeCover() {
    cover?.removeFromSuperview()
    cover = nil
  }
}
