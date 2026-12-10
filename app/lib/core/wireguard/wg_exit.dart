// App wiring for the WireGuard exit prototype: the `z/wg` channel, the
// vault-backed key store and dev settings, and a ChangeNotifier the
// developer settings tile listens to.
//
// Off in release builds (wg_flag.dart). When on, the tunnel is tried in the
// background after the transport has started; Z keeps talking to the relay
// directly until (and unless) the tunnel is up, so messaging never waits.

import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../transport.dart';
import '../vault.dart';
import 'wg_flag.dart';
import 'wg_keys.dart';
import 'wg_tunnel.dart';

/// Developer-settings keys. Both sealed (not on `Vault.plainKeys`).
const String wgDevEnabledKey = 'wg_dev_enabled';
const String wgDevConfigKey = 'wg_dev_config_json';

class WgVaultStore implements WgSecretStore {
  WgVaultStore(this._vault);
  final Vault _vault;
  @override
  Future<String?> read(String key) => _vault.kvGet(key);
  @override
  Future<void> write(String key, String value) => _vault.kvPut(key, value);
  @override
  Future<void> delete(String key) => _vault.kvDelete(key);
}

/// Android: `WgTunnel.kt` behind channel `z/wg`.
///   supported() -> bool
///   prepare() -> bool            (may show the system VPN consent dialog)
///   up({config: String}) -> null (wg-quick text; never logged)
///   down() -> null
///   lastHandshake() -> int        (epoch ms, 0 if none)
class MethodChannelWgPlatform implements WgPlatform {
  MethodChannelWgPlatform([MethodChannel? channel])
      : _ch = channel ?? const MethodChannel('z/wg');
  final MethodChannel _ch;

  @override
  Future<bool> isSupported() async =>
      await _ch.invokeMethod<bool>('supported') ?? false;
  @override
  Future<bool> prepare() async =>
      await _ch.invokeMethod<bool>('prepare') ?? false;
  @override
  Future<void> up(String wgQuick) =>
      _ch.invokeMethod<void>('up', {'config': wgQuick});
  @override
  Future<void> down() => _ch.invokeMethod<void>('down');
  @override
  Future<int?> lastHandshakeMs() => _ch.invokeMethod<int>('lastHandshake');
}

/// Desktop (Windows, Linux, macOS) and anything else: unsupported, direct.
WgPlatform wgPlatformForThisDevice() =>
    Platform.isAndroid ? MethodChannelWgPlatform() : const UnsupportedWgPlatform();

class WgExit extends ChangeNotifier {
  WgExit._(this._vault, this._transport, WgPlatform platform) {
    controller = WgController(
      platform: platform,
      loadConfigJson: () => _vault.kvGet(wgDevConfigKey),
      keys: keys,
      enabled: () => wgPrototypeEnabled(devSetting: _devEnabled),
      onRouteChanged: (_) => unawaited(_reroute()),
    );
    _sub = controller.changes.listen((_) => notifyListeners());
  }

  /// The running instance, for the developer settings tile. Null in release
  /// builds and before the vault is open.
  static WgExit? current;

  final Vault _vault;
  final Transport _transport;
  late final WgController controller;
  late final WgKeyManager keys = WgKeyManager(WgVaultStore(_vault));
  StreamSubscription<WgStatus>? _sub;
  Timer? _health;
  bool _devEnabled = false;

  bool get devEnabled => _devEnabled;
  WgStatus get status => controller.status;

  /// Starts the prototype in the background. Returns null (and does
  /// nothing) in release builds.
  static Future<WgExit?> start(Vault vault, Transport transport) async {
    if (kWgIsRelease) return null;
    current?.dispose();
    final exit = WgExit._(vault, transport, wgPlatformForThisDevice());
    exit._devEnabled = await vault.kvGet(wgDevEnabledKey) == '1';
    current = exit;
    unawaited(exit.controller.start());
    exit._health = Timer.periodic(
      const Duration(seconds: 60),
      (_) => unawaited(exit.controller.checkHealth()),
    );
    return exit;
  }

  Future<void> setDevEnabled(bool on) async {
    _devEnabled = on;
    await _vault.kvPut(wgDevEnabledKey, on ? '1' : '0');
    notifyListeners();
    if (on) {
      await controller.start();
    } else {
      await controller.stop();
    }
  }

  /// Stores (or clears, with null) the provisioning JSON and retries.
  Future<void> setConfigJson(String? json) async {
    if (json == null || json.trim().isEmpty) {
      await _vault.kvDelete(wgDevConfigKey);
    } else {
      await _vault.kvPut(wgDevConfigKey, json.trim());
    }
    await controller.stop();
    await controller.start();
  }

  /// Sockets opened before a route change keep the old route (or die with
  /// it): re-dial the relay so it goes over the new one.
  Future<void> _reroute() => _transport.setServer(_transport.serverUrl);

  @override
  void dispose() {
    _health?.cancel();
    _sub?.cancel();
    unawaited(controller.dispose());
    if (identical(current, this)) current = null;
    super.dispose();
  }
}
