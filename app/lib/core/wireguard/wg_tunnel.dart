// State machine for the in-app WireGuard exit. Pure Dart.
//
// The tunnel runs inside the app (userspace WireGuard, see
// app/native/wgnet): no VpnService, no consent dialog, nothing system-wide.
// The engine exposes a loopback proxy; while the tunnel is [WgState.up],
// the relay WebSocket is dialled through it.
//
// The contract: messaging is never blocked by the tunnel. Every way it can
// fail (flag off, no or bad config, engine library missing, start failure,
// timeout, no handshake, proxy errors, stale handshake) ends in
// [WgState.direct], where the app dials the relay exactly as it does
// without this feature. [WgController.start] never throws.

import 'dart:async';

import 'wg_config.dart';
import 'wg_keys.dart';

enum WgState {
  /// Not started yet.
  idle,

  /// Working on it: engine start, waiting for a handshake.
  connecting,

  /// The relay is dialled through the exit.
  up,

  /// The relay is dialled directly ([WgStatus.reason] says why).
  direct,
}

enum WgDirectReason {
  disabled,
  noConfig,
  badConfig,
  engineUnavailable,
  startFailed,
  timeout,
  noHandshake,
  proxyError,
  stale,
  stopped,
}

class WgStatus {
  const WgStatus(this.state, {this.reason, this.handshakeVerified = false});
  final WgState state;
  final WgDirectReason? reason;

  /// False when the config has keepalive 0: the engine started, but the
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

/// One running engine: its loopback proxy port and session token.
class WgSession {
  const WgSession(this.handle, this.port, this.token);
  final int handle;
  final int port;

  /// Secret for this session; never log it.
  final String token;

  /// The `HttpClient.findProxy` directive for this session.
  String get proxyDirective => 'PROXY z:$token@127.0.0.1:$port';

  @override
  String toString() => 'WgSession(port: $port, token: <redacted>)';
}

class WgEngineError implements Exception {
  WgEngineError(this.code);

  /// bad_config | endpoint | device | proxy | unavailable
  final String code;
  @override
  String toString() => 'WgEngineError($code)';
}

/// The engine: FFI over libwgnet on Android and desktop; [UnavailableWgEngine]
/// where the library is absent.
abstract class WgEngine {
  /// Loads the native library; false when it is not there.
  bool load();

  /// Starts a tunnel from the engine JSON (holds the private key).
  Future<WgSession> start(String engineConfigJson);

  /// Latest handshake with the exit, epoch ms; 0 if none.
  Future<int> lastHandshakeMs(WgSession session);
  Future<void> stop(WgSession session);
}

class UnavailableWgEngine implements WgEngine {
  const UnavailableWgEngine();
  @override
  bool load() => false;
  @override
  Future<WgSession> start(String engineConfigJson) async =>
      throw WgEngineError('unavailable');
  @override
  Future<int> lastHandshakeMs(WgSession session) async => 0;
  @override
  Future<void> stop(WgSession session) async {}
}

/// Where the relay is: the only destination the tunnel will carry.
typedef RelayTarget = ({String host, int port});

/// The relay the tunnel may carry: host and port of a `wss://` relay URL.
/// Plain `ws://` relays are not tunnelled (the engine only CONNECTs).
RelayTarget? relayTargetFor(String relayUrl) {
  final u = Uri.tryParse(relayUrl);
  if (u == null || u.scheme != 'wss' || u.host.isEmpty) return null;
  return (host: u.host, port: u.hasPort ? u.port : 443);
}

class WgController {
  WgController({
    required WgEngine engine,
    required Future<String?> Function() loadConfigJson,
    required WgKeyManager keys,
    required bool Function() enabled,
    required RelayTarget? Function() relayTarget,
    this.onRouteChanged,
    this.startTimeout = const Duration(seconds: 10),
    this.handshakeTimeout = const Duration(seconds: 8),
    this.pollInterval = const Duration(milliseconds: 500),
    this.staleAfter = const Duration(minutes: 3),
    this.proxyErrorLimit = 3,
    int Function()? nowMs,
  })  : _engine = engine,
        _loadConfigJson = loadConfigJson,
        _keys = keys,
        _enabled = enabled,
        _relayTarget = relayTarget,
        _nowMs = nowMs ?? (() => DateTime.now().millisecondsSinceEpoch);

  final WgEngine _engine;
  final Future<String?> Function() _loadConfigJson;
  final WgKeyManager _keys;
  final bool Function() _enabled;
  final RelayTarget? Function() _relayTarget;
  final int Function() _nowMs;

  /// Called when the relay route switches between the exit and direct, so
  /// the transport can re-dial over the new one.
  final void Function(WgStatus status)? onRouteChanged;

  final Duration startTimeout;
  final Duration handshakeTimeout;
  final Duration pollInterval;
  final Duration staleAfter;

  /// Consecutive relay connection failures through the proxy before the
  /// controller gives up on the exit and goes direct.
  final int proxyErrorLimit;

  WgStatus _status = const WgStatus(WgState.idle);
  WgStatus get status => _status;

  WgSession? _session;

  /// The live session while [status] is up, else null.
  WgSession? get session => _status.viaExit ? _session : null;

  /// The relay host the running session is limited to.
  String? get sessionHost => _sessionHost;
  String? _sessionHost;

  int _proxyErrors = 0;

  final _changes = StreamController<WgStatus>.broadcast();
  Stream<WgStatus> get changes => _changes.stream;

  Future<WgStatus>? _running;

  /// Tries to bring the tunnel up; always completes, never throws.
  Future<WgStatus> start() => _running ??= _start().whenComplete(() {
        _running = null;
      });

  Future<WgStatus> _start() async {
    final wasUp = _status.viaExit;
    await _stopSession();
    try {
      if (!_enabled()) return _direct(WgDirectReason.disabled, wasUp);
      final json = await _loadConfigJson();
      if (json == null || json.trim().isEmpty) {
        return _direct(WgDirectReason.noConfig, wasUp);
      }
      final target = _relayTarget();
      final WgConfig config;
      final String engineJson;
      final kp = await _keys.loadOrCreate();
      try {
        config = WgConfig.parse(json);
        if (target == null) throw WgConfigError('relay', 'no relay host');
        engineJson = config.toEngineJson(
          clientPrivateKey: kp.privateKeyBase64,
          allowHosts: [target.host],
          allowPorts: [target.port],
        );
      } on WgConfigError {
        return _direct(WgDirectReason.badConfig, wasUp);
      }
      if (!_engine.load()) {
        return _direct(WgDirectReason.engineUnavailable, wasUp);
      }
      _set(const WgStatus(WgState.connecting));
      final startedMs = _nowMs();
      final WgSession s;
      final starting = _engine.start(engineJson);
      try {
        s = await starting.timeout(startTimeout);
      } on TimeoutException {
        // A session that comes up after we gave up is stopped at once.
        unawaited(starting.then(_engine.stop, onError: (Object _) {}));
        return _direct(WgDirectReason.timeout, wasUp);
      } on WgEngineError {
        return _direct(WgDirectReason.startFailed, wasUp);
      }
      _session = s;
      _sessionHost = target.host;
      _proxyErrors = 0;
      if (config.persistentKeepalive == 0) {
        // No keepalive: the exit is not contacted until the relay is dialled,
        // so there is no handshake to wait for. Up, but unverified; proxy
        // errors and the health check catch a dead exit later.
        return _upNow(verified: false);
      }
      final deadline = startedMs + handshakeTimeout.inMilliseconds;
      while (_nowMs() <= deadline) {
        if (await _engine.lastHandshakeMs(s) > 0) {
          return _upNow(verified: true);
        }
        await Future<void>.delayed(pollInterval);
      }
      await _stopSession();
      return _direct(WgDirectReason.noHandshake, wasUp);
    } catch (_) {
      // Never block messaging, and never surface details that might hold
      // key material: the reason is enough.
      await _stopSession();
      return _direct(WgDirectReason.startFailed, wasUp);
    }
  }

  /// Call periodically (and on resume). If the exit stopped answering, go
  /// direct rather than leave the relay link in a dead tunnel.
  Future<WgStatus> checkHealth() async {
    final s = _session;
    if (!_status.viaExit || !_status.handshakeVerified || s == null) {
      return _status;
    }
    try {
      final hs = await _engine.lastHandshakeMs(s);
      if (hs > 0 && _nowMs() - hs <= staleAfter.inMilliseconds) return _status;
    } catch (_) {/* treated as stale */}
    await _stopSession();
    return _direct(WgDirectReason.stale, true);
  }

  /// The transport reports each relay connection attempt made through the
  /// proxy. [proxyErrorLimit] failures in a row: go direct.
  Future<void> reportRelayAttempt({required bool ok}) async {
    if (!_status.viaExit) return;
    if (ok) {
      _proxyErrors = 0;
      return;
    }
    if (++_proxyErrors < proxyErrorLimit) return;
    await _stopSession();
    _direct(WgDirectReason.proxyError, true);
  }

  Future<void> stop() async {
    final wasUp = _status.viaExit;
    await _stopSession();
    _direct(WgDirectReason.stopped, wasUp);
  }

  Future<void> dispose() async {
    await stop();
    await _changes.close();
  }

  Future<void> _stopSession() async {
    final s = _session;
    _session = null;
    _sessionHost = null;
    if (s == null) return;
    try {
      await _engine.stop(s);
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
