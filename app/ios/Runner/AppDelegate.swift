import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private let screenGuard = ScreenGuard()
  private let deepLinks = DeepLinkBridge()
  private let bioKey = BioKey()
  private let push = PushBridge()
  private let shareText = ShareTextBridge()

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    // Z's own channels (`z/screen`, `z/deeplink`, `z/biokey`, `z/push`):
    // the iOS side of what MainActivity.kt and Firebase answer on Android.
    // `z/biokey` seals the vault pass key in the Secure Enclave.
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "ZRunner") {
      screenGuard.attach(messenger: registrar.messenger())
      deepLinks.attach(messenger: registrar.messenger())
      bioKey.attach(messenger: registrar.messenger())
      registrar.addSceneDelegate(deepLinks)
      push.attach(messenger: registrar.messenger())
      shareText.attach(messenger: registrar.messenger())
    }
  }

  // APNs (`z/push`, PushBridge.swift). Each still goes to super, which
  // hands it on to the plugins as before.

  override func application(
    _ application: UIApplication,
    didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
  ) {
    push.didRegister(deviceToken: deviceToken)
    super.application(application, didRegisterForRemoteNotificationsWithDeviceToken: deviceToken)
  }

  override func application(
    _ application: UIApplication,
    didFailToRegisterForRemoteNotificationsWithError error: Error
  ) {
    push.didFailToRegister()
    // Only where the engine's delegate implements it: an unimplemented
    // optional method reached through super would be an unrecognised selector.
    if FlutterAppDelegate.instancesRespond(
      to: #selector(
        UIApplicationDelegate.application(_:didFailToRegisterForRemoteNotificationsWithError:)))
    {
      super.application(application, didFailToRegisterForRemoteNotificationsWithError: error)
    }
  }

  override func application(
    _ application: UIApplication,
    didReceiveRemoteNotification userInfo: [AnyHashable: Any],
    fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
  ) {
    // Answered here, not by super: Firebase is linked but never started on
    // iOS, and the one completion handler must be called exactly once.
    push.didReceiveRemote(completion: completionHandler)
  }
}
