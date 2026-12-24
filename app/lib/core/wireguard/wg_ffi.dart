// dart:ffi binding to the in-app WireGuard engine (app/native/wgnet).
// No Flutter imports, so it also runs under plain `dart`.
//
// Library names: libwgnet.so (Android: jniLibs; Linux: the bundle's lib/,
// on the runner's RPATH), wgnet.dll (Windows, next to the .exe),
// libwgnet.dylib (macOS, Contents/Frameworks). Z_WGNET_LIB overrides the
// path in debug builds only; profile and release builds ignore it.
// iOS: no library file at all. An app may not dlopen its own code there, so
// app/native/wgnet/build_ios.sh builds wgnet.xcframework (a static archive)
// and Runner links it in; the wg_* symbols are then looked up in the process
// itself (DynamicLibrary.process()). No NetworkExtension is involved.
// A missing library is not an error: [load] returns false and the app
// dials the relay directly.

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:ffi/ffi.dart';

import 'wg_tunnel.dart';

typedef _StartN = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _FreeN = Void Function(Pointer<Utf8>);
typedef _FreeD = void Function(Pointer<Utf8>);
typedef _HandshakeN = LongLong Function(LongLong);
typedef _HandshakeD = int Function(int);
typedef _StopN = Int Function(LongLong);
typedef _StopD = int Function(int);

/// Whether Z_WGNET_LIB may choose the library: debug builds only. Read at
/// compile time (the same defines as Flutter's kDebugMode), so profile and
/// release builds never look at the variable.
const bool kWgLibOverrideAllowed = !bool.fromEnvironment('dart.vm.product') &&
    !bool.fromEnvironment('dart.vm.profile');

/// The library to open, or null for symbols linked into the process (iOS).
/// [environment] and [allowOverride] are for tests.
String? defaultWgnetLibrary({
  Map<String, String>? environment,
  bool allowOverride = kWgLibOverrideAllowed,
}) {
  if (allowOverride) {
    final override = (environment ?? Platform.environment)['Z_WGNET_LIB'];
    if (override != null && override.isNotEmpty) return override;
  }
  if (Platform.isIOS) return null;
  if (Platform.isWindows) return 'wgnet.dll';
  if (Platform.isMacOS) {
    // Bundled in Z.app/Contents/Frameworks; a bare name is not searched there.
    final exe = File(Platform.resolvedExecutable).parent.path;
    return '$exe/../Frameworks/libwgnet.dylib';
  }
  return 'libwgnet.so';
}

class _Lib {
  _Lib(String? path)
      : lib = path == null
            ? DynamicLibrary.process()
            : DynamicLibrary.open(path) {
    start = lib.lookupFunction<_StartN, _StartN>('wg_start');
    free = lib.lookupFunction<_FreeN, _FreeD>('wg_free');
    handshake =
        lib.lookupFunction<_HandshakeN, _HandshakeD>('wg_last_handshake');
    stop = lib.lookupFunction<_StopN, _StopD>('wg_stop');
  }
  final DynamicLibrary lib;
  late final _StartN start;
  late final _FreeD free;
  late final _HandshakeD handshake;
  late final _StopD stop;

  String call(String json) {
    final inp = json.toNativeUtf8();
    try {
      final out = start(inp);
      try {
        return out.toDartString();
      } finally {
        free(out);
      }
    } finally {
      // The buffer held the private key: zero it before freeing.
      inp.cast<Uint8>().asTypedList(inp.length).fillRange(0, inp.length, 0);
      malloc.free(inp);
    }
  }
}

class FfiWgEngine implements WgEngine {
  FfiWgEngine({String? libraryPath})
      : _path = libraryPath ?? defaultWgnetLibrary();

  final String? _path;
  _Lib? _lib;

  @override
  bool load() {
    if (_lib != null) return true;
    try {
      _lib = _Lib(_path);
      return true;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<WgSession> start(String engineConfigJson) async {
    if (!load()) throw WgEngineError('unavailable');
    final path = _path;
    // wg_start resolves the exit's name and brings the device up: run it
    // off the UI isolate. The library is process-wide, so the handle it
    // returns is valid here too.
    final text = await Isolate.run(() => _Lib(path).call(engineConfigJson));
    final Object? v = jsonDecode(text);
    if (v is! Map) throw WgEngineError('device');
    final err = v['error'];
    if (err is String) throw WgEngineError(err);
    final handle = v['handle'], port = v['port'], token = v['token'];
    if (handle is! int || port is! int || token is! String) {
      throw WgEngineError('device');
    }
    return WgSession(handle, port, token);
  }

  @override
  Future<int> lastHandshakeMs(WgSession session) async {
    final ms = _lib?.handshake(session.handle) ?? 0;
    return ms < 0 ? 0 : ms;
  }

  @override
  Future<void> stop(WgSession session) async {
    _lib?.stop(session.handle);
  }
}
