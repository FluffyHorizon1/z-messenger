// Feature flag and build-time configuration for the WireGuard exit. Pure
// Dart (it reads dart.vm.product directly, as Flutter's kReleaseMode does).
//
// Two ways the tunnel can be on:
//
//  * **Managed** (the release path, Android): the build was given the exit's
//    public key and a provisioning URL with --dart-define (from CI secrets,
//    never from the repository). The tunnel is on by default, each device
//    asks the provisioning service for its own peer address, and the user
//    can switch it off in Settings. A build without those defines (pull
//    requests, forks, desktop, iOS) is not managed and stays Direct.
//  * **Prototype** (debug and profile builds): --dart-define=Z_WG_PROTOTYPE=true
//    or the developer-settings switch, with a pasted config.
//
// Whatever fails, the app dials the relay directly ("Direct"). Nothing here
// ever blocks messaging.

import 'wg_config.dart';

const bool kWgIsRelease = bool.fromEnvironment('dart.vm.product');

/// `--dart-define=Z_WG_PROTOTYPE=true` turns the prototype on for a debug
/// or profile build without touching dev settings.
const bool kWgCompileFlag = bool.fromEnvironment('Z_WG_PROTOTYPE');

/// Build-time values for the managed tunnel. All come from
/// `--dart-define`; the repository holds none of them.
///
/// The exit's public key: pinned, so a provisioning reply cannot swap the
/// exit.
const String kWgServerPublicKey = String.fromEnvironment('ZWG_SERVER_PUBKEY');

/// Where devices register their own public key (https, no trailing path).
const String kWgProvisionUrl = String.fromEnvironment('ZWG_PROVISION_URL');

/// Optional: the exit's `host:port`. When empty, the provisioning reply
/// names the endpoint.
const String kWgEndpoint = String.fromEnvironment('ZWG_ENDPOINT');

/// Present in the compiled app whenever this gate is. tool/check_wg_artifact.sh
/// looks for it in a built release artifact.
const String kWgGateMarker = 'zwg-gate-1';

/// True when the build carries what the managed tunnel needs: a valid pinned
/// server key, an https provisioning URL and, if given, a valid endpoint.
bool wgManagedConfigured({
  required String serverPublicKey,
  required String provisionUrl,
  String endpoint = '',
}) {
  if (!isWgKey(serverPublicKey)) return false;
  final u = Uri.tryParse(provisionUrl);
  if (u == null || u.scheme != 'https' || u.host.isEmpty) return false;
  if (endpoint.isNotEmpty && parseEndpoint(endpoint) == null) return false;
  return true;
}

/// Whether *this build* is managed.
final bool kWgManaged = wgManagedConfigured(
  serverPublicKey: kWgServerPublicKey,
  provisionUrl: kWgProvisionUrl,
  endpoint: kWgEndpoint,
);

/// The one gate. [devSetting] is the hidden developer-mode toggle.
/// [managed] is [kWgManaged] on a platform that ships the engine for it;
/// [userEnabled] is the Settings switch (on unless the user turned it off).
bool wgPrototypeEnabled({
  bool isRelease = kWgIsRelease,
  bool compileFlag = kWgCompileFlag,
  required bool devSetting,
  bool managed = false,
  bool userEnabled = true,
}) {
  if (managed) return userEnabled;
  if (isRelease) return false;
  return compileFlag || devSetting;
}

/// Platforms the in-app engine ships on: all of them. On iOS the engine is
/// the same in-process library, linked statically into Runner from
/// wgnet.xcframework (app/native/wgnet/build_ios.sh) and found with
/// DynamicLibrary.process(); no NetworkExtension is involved. A build
/// without it simply has no symbols, and the app dials the relay directly.
/// The managed (release) tunnel ships on Android and iOS: see
/// [wgManagedPlatform].
/// [operatingSystem] is Platform.operatingSystem.
bool wgPlatformSupported(String operatingSystem) => true;

/// Platforms where a release build may run the managed tunnel.
bool wgManagedPlatform(String operatingSystem) =>
    operatingSystem == 'android' || operatingSystem == 'ios';
