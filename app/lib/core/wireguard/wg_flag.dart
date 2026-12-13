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

/// Platforms the in-app engine ships on. iOS has no engine yet: a dlopen'd
/// libwgnet is not allowed there, and it needs its own XCFramework build, so
/// the prototype stays off on iOS whatever the flag or the dev setting say.
/// [operatingSystem] is Platform.operatingSystem.
bool wgPlatformSupported(String operatingSystem) => operatingSystem != 'ios';
