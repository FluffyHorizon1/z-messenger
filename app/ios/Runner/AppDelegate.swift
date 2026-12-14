import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private let screenGuard = ScreenGuard()
  private let deepLinks = DeepLinkBridge()
  private let bioKey = BioKey()

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    // Z's own channels (`z/screen`, `z/deeplink`, `z/biokey`): the iOS side
    // of what MainActivity.kt answers on Android. `z/biokey` seals the
    // vault pass key in the Secure Enclave.
    if let registrar = engineBridge.pluginRegistry.registrar(forPlugin: "ZRunner") {
      screenGuard.attach(messenger: registrar.messenger())
      deepLinks.attach(messenger: registrar.messenger())
      bioKey.attach(messenger: registrar.messenger())
      registrar.addSceneDelegate(deepLinks)
    }
  }
}
