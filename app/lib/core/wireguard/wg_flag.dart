// Feature flag for the WireGuard exit prototype. Pure Dart.
//
// Release builds: always OFF, whatever the define or the dev setting say.
// `dart.vm.product` is exactly what Flutter's `kReleaseMode` reads; it is
// read directly so this file stays free of Flutter imports.

const bool kWgIsRelease = bool.fromEnvironment('dart.vm.product');

/// `--dart-define=Z_WG_PROTOTYPE=true` turns the prototype on for a debug
/// or profile build without touching dev settings.
const bool kWgCompileFlag = bool.fromEnvironment('Z_WG_PROTOTYPE');

/// The one gate. [devSetting] is the hidden developer-mode toggle.
bool wgPrototypeEnabled({
  bool isRelease = kWgIsRelease,
  bool compileFlag = kWgCompileFlag,
  required bool devSetting,
}) {
  if (isRelease) return false;
  return compileFlag || devSetting;
}

/// Platforms the in-app engine ships on: all of them. On iOS the engine is
/// the same in-process library, linked statically into Runner from
/// wgnet.xcframework (app/native/wgnet/build_ios.sh) and found with
/// DynamicLibrary.process(); no NetworkExtension is involved. A build
/// without it simply has no symbols, and the app dials the relay directly.
/// The release gate above still holds everywhere.
/// [operatingSystem] is Platform.operatingSystem.
bool wgPlatformSupported(String operatingSystem) => true;
