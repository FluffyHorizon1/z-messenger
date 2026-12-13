import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private let screenGuard = ScreenGuard()
  private let deepLinks = DeepLinkBridge()

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    // Z's own channels (`z/screen`, `z/deeplink`): the iOS side of what
    // MainActivity.kt answers on Android.
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "ZRunner") {
      screenGuard.attach(messenger: registrar.messenger())
      deepLinks.attach(messenger: registrar.messenger())
      registrar.addSceneDelegate(deepLinks)
    }
  }
}
