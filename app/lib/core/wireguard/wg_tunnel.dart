// State machine for the WireGuard exit prototype. Pure Dart.
//
// The contract: messaging is never blocked by the tunnel. Every way the
// tunnel can fail to come up (flag off, no config, unsupported platform,
// consent denied, timeout, no handshake, platform error) ends in
// [WgState.direct], where the app talks to the relay exactly as it does
// without this feature. [WgController.start] never throws.

import 'dart:async';

import 'wg_config.dart';
import 'wg_keys.dart';

enum WgState {
  /// Not started yet.
  idle,

  /// Working on it: consent, bring-up, waiting for a handshake.
  connecting,

  /// Z's traffic goes through the exit.
  up,

  /// Z talks to the relay directly ([WgStatus.reason] says why).
  direct,
}

enum WgDirectReason {
  disabled,
  unsupported,
  noConfig,
  badConfig,
  consentDenied,
  timeout,
  noHandshake,
  stale,
  platformError,
  stopped,
}

class WgStatus {
  const WgStatus(this.state, {this.reason, this.handshakeVerified = false});
  final WgState state;
  final WgDirectReason? reason;

  /// False when the config has keepalive 0: the tunnel came up, but the
  /// controller could not prove the exit answered.
  final bool handshakeVerified;

  bool get viaExit => state == WgState.up;

  /// A short, non-blocking status line for developer settings.
  String get summary => switch (state) {
        WgState.idle => 'Exit tunnel: not started',
        WgState.connecting => 'Exit tunnel: connecting…',
        WgState.up => handshakeVerified
            ? 'Exit tunnel: up (handshake seen)'
            : 'Exit tunnel: up (unverified, keepalive off)',
        WgState.direct => 'Direct to relay (${reason?.name ?? 'unknown'})',
      };

  @override
  String toString() => 'WgStatus(${state.name}, ${reason?.name})';
}

/// The platform half: Android implements it over the `z/wg` channel; every
/// other platform gets [UnsupportedWgPlatform].
abstract class WgPlatform {
  Future<bool> isSupported();

  /// Asks for VPN consent if the system needs it. True when granted.
  Future<bool> prepare();

  /// Brings the tunnel up with wg-quick text (contains the private key).
  Future<void> up(String wgQuick);
  Future<void> down();

  /// Latest handshake with the exit, epoch ms; null or 0 if none yet.
  Future<int?> lastHandshakeMs();
}

class UnsupportedWgPlatform implements WgPlatform {
  const UnsupportedWgPlatform();
  @override
  Future<bool> isSupported() async => false;
  @override
  Future<bool> prepare() async => false;
  @override
  Future<void> up(String wgQuick) async =>
      throw UnsupportedError('WireGuard exit is Android-only for now');
  @override
  Future<void> down() async {}
  @override
  Future<int?> lastHandshakeMs() async => null;
}

class WgController {
  WgController({
    required WgPlatform platform,
    required Future<String?> Function() loadConfigJson,
    required WgKeyManager keys,
    required bool Function() enabled,
    this.onRouteChanged,
    this.upTimeout = const Duration(seconds: 10),
    this.handshakeTimeout = const Duration(seconds: 8),
    this.pollInterval = const Duration(milliseconds: 500),
    this.staleAfter = const Duration(minutes: 3),
    int Function()? nowMs,
  })  : _platform = platform,
        _loadConfigJson = loadConfigJson,
        _keys = keys,
        _enabled = enabled,
        _nowMs = nowMs ?? (() => DateTime.now().millisecondsSinceEpoch);

  final WgPlatform _platform;
  final Future<String?> Function() _loadConfigJson;
  final WgKeyManager _keys;
  final bool Function() _enabled;
  final int Function() _nowMs;

  /// Called when Z's traffic switches between the exit and direct, so the
  /// transport can re-dial the relay over the new route.
  final void Function(WgStatus status)? onRouteChanged;

  final Duration upTimeout;
  final Duration handshakeTimeout;
  final Duration pollInterval;
  final Duration staleAfter;

  WgStatus _status = const WgStatus(WgState.idle);
  WgStatus get status => _status;

  final _changes = StreamController<WgStatus>.broadcast();
  Stream<WgStatus> get changes => _changes.stream;

  Future<WgStatus>? _running;

  /// Tries to bring the tunnel up; always completes, never throws.
  Future<WgStatus> start() => _running ??= _start().whenComplete(() {
        _running = null;
      });

  Future<WgStatus> _start() async {
    final wasUp = _status.viaExit;
    try {
      if (!_enabled()) return _direct(WgDirectReason.disabled, wasUp);
      if (!await _platform.isSupported()) {
        return _direct(WgDirectReason.unsupported, wasUp);
      }
      final json = await _loadConfigJson();
      if (json == null || json.trim().isEmpty) {
        return _direct(WgDirectReason.noConfig, wasUp);
      }
      final WgConfig config;
      try {
        config = WgConfig.parse(json);
      } on WgConfigError {
        return _direct(WgDirectReason.badConfig, wasUp);
      }
      _set(const WgStatus(WgState.connecting));
      if (!await _platform.prepare()) {
        return _direct(WgDirectReason.consentDenied, wasUp);
      }
      final kp = await _keys.loadOrCreate();
      final startedMs = _nowMs();
      try {
        await _platform
            .up(config.toWgQuick(clientPrivateKey: kp.privateKeyBase64))
            .timeout(upTimeout);
      } on TimeoutException {
        await _safeDown();
        return _direct(WgDirectReason.timeout, wasUp);
      }
      if (config.persistentKeepalive == 0) {
        // No keepalive: the exit is not contacted until Z sends something,
        // so there is no handshake to wait for. Up, but unverified; the
        // health check catches a dead exit later.
        return _upNow(verified: false);
      }
      final deadline = startedMs + handshakeTimeout.inMilliseconds;
      while (_nowMs() <= deadline) {
        final hs = await _platform.lastHandshakeMs();
        if (hs != null && hs > 0) return _upNow(verified: true);
        await Future<void>.delayed(pollInterval);
      }
      await _safeDown();
      return _direct(WgDirectReason.noHandshake, wasUp);
    } catch (_) {
      // Never block messaging, never surface details that might hold key
      // material: the reason is enough.
      await _safeDown();
      return _direct(WgDirectReason.platformError, wasUp);
    }
  }

  /// Call periodically (and on resume). If the exit stopped answering, go
  /// direct rather than leave Z's traffic in a dead tunnel.
  Future<WgStatus> checkHealth() async {
    if (!_status.viaExit || !_status.handshakeVerified) return _status;
    try {
      final hs = await _platform.lastHandshakeMs();
      if (hs != null && hs > 0 && _nowMs() - hs <= staleAfter.inMilliseconds) {
        return _status;
      }
    } catch (_) {/* treated as stale */}
    await _safeDown();
    return _direct(WgDirectReason.stale, true);
  }

  Future<void> stop() async {
    final wasUp = _status.viaExit;
    await _safeDown();
    _direct(WgDirectReason.stopped, wasUp);
  }

  Future<void> dispose() async {
    await stop();
    await _changes.close();
  }

  Future<void> _safeDown() async {
    try {
      await _platform.down();
    } catch (_) {}
  }

  WgStatus _upNow({required bool verified}) {
    final s = WgStatus(WgState.up, handshakeVerified: verified);
    _set(s);
    onRouteChanged?.call(s);
    return s;
  }

  WgStatus _direct(WgDirectReason reason, bool wasUp) {
    final s = WgStatus(WgState.direct, reason: reason);
    _set(s);
    if (wasUp) onRouteChanged?.call(s);
    return s;
  }

  void _set(WgStatus s) {
    _status = s;
    if (!_changes.isClosed) _changes.add(s);
  }
}
