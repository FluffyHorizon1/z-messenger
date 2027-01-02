// State machine for the in-app WireGuard exit. Pure Dart.
//
// The tunnel runs inside the app (userspace WireGuard, see
// app/native/wgnet): no VpnService, no consent dialog, nothing system-wide.
// The engine exposes a loopback proxy; while the tunnel is [WgState.up],
// the relay WebSocket is dialled through it.
//
// The contract: messaging is never blocked by the tunnel. Every way it can
// fail (flag off, no or bad config, engine library missing, start failure,
// timeout, no handshake, no answer from the relay through it, proxy errors,
// stale handshake) ends in [WgState.direct], where the app dials the relay
// exactly as it does without this feature. [WgController.start] never throws.
//
// Direct is not final: after a fallback the controller tries the tunnel
// again on a capped, jittered backoff, and at once when asked to
// ([WgController.recover]: network change, app back in front). When the
// tunnel comes back, [WgController.onRouteChanged] moves the relay link
// over to it. It is back once the relay has answered through it
// ([WgController.relayAnswers]), not once the exit has: an exit can answer a
// handshake and carry nothing, and a relay link moved into such a tunnel is
// one that works closed for one that cannot be made. Until 2026-12-31 the
// handshake was enough, and each retry did that.

import 'dart:async';
import 'dart:math';

import 'wg_config.dart';
import 'wg_keys.dart';

enum WgState {
  /// Not started yet.
  idle,

  /// Working on it: engine start, waiting for a handshake, and for the relay
  /// to answer through the tunnel.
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

  /// The exit answered a handshake: true while up, and when direct because
  /// the relay did not answer after it. False with keepalive 0, where none is
  /// waited for.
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

/// How long the relay dial waits at start-up for the first tunnel attempt
/// before it goes ahead directly.
const Duration wgStartupWait = Duration(seconds: 5);

/// The same wait on a run that must first register this device with the
/// provisioning service (a first run, or an expired registration).
const Duration wgProvisionWait = Duration(seconds: 40);

/// How long the relay has to answer through a tunnel that has just come up:
/// as long as a relay connection may take to open.
const Duration wgAnswerWait = Duration(seconds: 15);

/// The start-up wait to use: longer when this device must register first.
Duration wgStartupLimitFor({required bool registering}) =>
    registering ? wgProvisionWait : wgStartupWait;

/// Waits for [attempt] for at most [limit], so the relay is not dialled
/// before the tunnel has had its chance. Never throws; null when [limit]
/// ran out first (the attempt itself carries on).
Future<WgStatus?> waitForTunnel(Future<WgStatus> attempt, Duration limit) =>
    attempt
        .then<WgStatus?>((s) => s)
        .timeout(limit, onTimeout: () => null)
        .catchError((Object _) => null);

class WgController {
  WgController({
    required WgEngine engine,
    required Future<String?> Function() loadConfigJson,
    required WgKeyManager keys,
    required bool Function() enabled,
    required RelayTarget? Function() relayTarget,
    this.onRouteChanged,
    this.relayAnswers,
    this.startTimeout = const Duration(seconds: 10),
    this.handshakeTimeout = const Duration(seconds: 8),
    this.answerTimeout = wgAnswerWait,
    this.pollInterval = const Duration(milliseconds: 100),
    this.staleAfter = const Duration(minutes: 3),
    this.proxyErrorLimit = 3,
    this.retryBase = const Duration(seconds: 5),
    this.retryCap = const Duration(minutes: 5),
    this.retryNoConfig = false,
    int Function()? nowMs,
    Random? random,
  })  : _engine = engine,
        _loadConfigJson = loadConfigJson,
        _keys = keys,
        _enabled = enabled,
        _relayTarget = relayTarget,
        _nowMs = nowMs ?? (() => DateTime.now().millisecondsSinceEpoch),
        _random = random ?? Random();

  final WgEngine _engine;
  final Future<String?> Function() _loadConfigJson;
  final WgKeyManager _keys;
  final bool Function() _enabled;
  final RelayTarget? Function() _relayTarget;
  final int Function() _nowMs;
  final Random _random;

  /// Called when the relay route switches between the exit and direct, so
  /// the transport can re-dial over the new one.
  final void Function(WgStatus status)? onRouteChanged;

  /// Whether the relay answers through a session that has come up. Asked
  /// before the tunnel counts as up, so before [onRouteChanged] moves the
  /// relay link into it. False, an error, or nothing within [answerTimeout]
  /// is direct ([WgDirectReason.proxyError]). Null: nothing is asked, and
  /// the exit's answer is enough.
  final Future<bool> Function(WgSession session)? relayAnswers;

  final Duration startTimeout;
  final Duration handshakeTimeout;
  final Duration answerTimeout;

  /// How often the handshake is looked for. The relay's first dial waits for
  /// it, and for the relay's answer after it.
  final Duration pollInterval;
  final Duration staleAfter;

  /// Consecutive relay connection failures through the proxy before the
  /// controller gives up on the exit and goes direct.
  final int proxyErrorLimit;

  /// First wait before trying the tunnel again after a fallback to direct;
  /// doubled on each further fallback, up to [retryCap].
  final Duration retryBase;
  final Duration retryCap;

  /// Also retry when there is no config yet: set where the config is
  /// fetched from a service that may be briefly unavailable (managed
  /// builds), not where it is typed in.
  final bool retryNoConfig;

  bool _shouldRetry(WgDirectReason? r) =>
      retryable(r) || (retryNoConfig && r == WgDirectReason.noConfig);

  WgStatus _status = const WgStatus(WgState.idle);
  WgStatus get status => _status;

  WgSession? _session;

  /// Handles of sessions already stopped, so a cancelled attempt does not
  /// stop a session that stop() has closed.
  final Set<int> _stoppedSessions = {};

  /// The live session while [status] is up, else null.
  WgSession? get session => _status.viaExit ? _session : null;

  /// The relay host the running session is limited to.
  String? get sessionHost => _sessionHost;
  String? _sessionHost;

  /// The relay link was last sent through the exit ([onRouteChanged]). Not
  /// the same as [status], which is connecting while a session that was up is
  /// replaced: stopped then, the link has still to be sent back.
  bool _routed = false;

  int _proxyErrors = 0;

  /// The session was already restarted once for relay dial failures while
  /// the exit itself still answered.
  bool _proxyRestarted = false;

  Timer? _retryTimer;
  int _retryAttempt = 0;
  bool _disposed = false;

  /// A retry of the tunnel is waiting on its timer.
  bool get retryScheduled => _retryTimer?.isActive ?? false;

  /// Reasons worth trying the tunnel again for: the exit or the network
  /// may come back. The others need a change of setting or config first.
  static bool retryable(WgDirectReason? r) => switch (r) {
        WgDirectReason.startFailed ||
        WgDirectReason.timeout ||
        WgDirectReason.noHandshake ||
        WgDirectReason.proxyError ||
        WgDirectReason.stale =>
          true,
        _ => false,
      };

  /// The wait before retry number [attempt] (0-based): [base] doubled per
  /// attempt, at most [cap], then scaled to between half and all of that by
  /// [jitter] (0..1) so devices do not all retry at the same moment.
  static Duration retryDelay(
    int attempt, {
    required Duration base,
    required Duration cap,
    required double jitter,
  }) {
    final step = base.inMilliseconds * pow(2, min(attempt, 20)).toInt();
    final capped = min(step, cap.inMilliseconds);
    return Duration(milliseconds: (capped * (0.5 + 0.5 * jitter)).round());
  }

  final _changes = StreamController<WgStatus>.broadcast();
  Stream<WgStatus> get changes => _changes.stream;

  Future<WgStatus>? _running;

  /// Bumped by [stop] and [dispose]. An attempt started under an older
  /// value was cancelled: it changes no state, calls no route callback,
  /// schedules no retry, and stops any session it created late.
  int _generation = 0;

  bool _cancelled(int gen) => gen != _generation || _disposed;

  /// Ends every attempt in flight, so its late result is ignored.
  void _cancelAttempts() {
    _generation++;
    _running = null;
  }

  /// Tries to bring the tunnel up; always completes, never throws.
  Future<WgStatus> start() {
    _retryTimer?.cancel();
    _retryTimer = null;
    final running = _running;
    if (running != null) return running;
    final gen = _generation;
    late final Future<WgStatus> f;
    f = _start(gen).whenComplete(() {
      if (identical(_running, f)) _running = null;
    });
    _running = f;
    return f;
  }

  /// The attempt in flight, if any.
  Future<WgStatus>? get attemptInFlight => _running;

  /// Try the tunnel again now, with a fresh backoff: the network changed,
  /// or the app came back to the front. While up, checks the exit instead.
  /// Does nothing when direct was chosen (flag off, no config, stopped).
  Future<WgStatus> recover() async {
    if (_disposed) return _status;
    if (_status.viaExit) return checkHealth();
    // A retry is already under way: wait for it, so a caller that holds the
    // relay's re-dial waits for this attempt rather than returning at once.
    if (_status.state == WgState.connecting) {
      final running = _running;
      // No attempt in flight while connecting means stop() is under way
      // (it cancelled the attempt and is still closing the session): do not
      // start a new one.
      if (running == null) return _status;
      return running;
    }
    if (_status.state != WgState.direct || !_shouldRetry(_status.reason)) {
      return _status;
    }
    _retryAttempt = 0;
    return start();
  }

  Future<WgStatus> _start(int gen) async {
    final wasUp = _status.viaExit;
    WgSession? started;
    await _stopSession();
    if (_cancelled(gen)) return _status;
    try {
      if (!_enabled()) return _direct(WgDirectReason.disabled, wasUp, gen);
      final json = await _loadConfigJson();
      if (_cancelled(gen)) return _status;
      if (json == null || json.trim().isEmpty) {
        // Managed builds fetch the config from a service, and skip that
        // when the engine library is missing: that is not a missing config.
        if (!_engine.load()) {
          return _direct(WgDirectReason.engineUnavailable, wasUp, gen);
        }
        return _direct(WgDirectReason.noConfig, wasUp, gen);
      }
      final target = _relayTarget();
      final WgConfig config;
      final String engineJson;
      final kp = await _keys.loadOrCreate();
      if (_cancelled(gen)) return _status;
      try {
        config = WgConfig.parse(json);
        if (target == null) throw WgConfigError('relay', 'no relay host');
        engineJson = config.toEngineJson(
          clientPrivateKey: kp.privateKeyBase64,
          allowHosts: [target.host],
          allowPorts: [target.port],
        );
      } on WgConfigError {
        return _direct(WgDirectReason.badConfig, wasUp, gen);
      }
      if (!_engine.load()) {
        return _direct(WgDirectReason.engineUnavailable, wasUp, gen);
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
        if (_cancelled(gen)) return _status;
        return _direct(WgDirectReason.timeout, wasUp, gen);
      } on WgEngineError {
        if (_cancelled(gen)) return _status;
        return _direct(WgDirectReason.startFailed, wasUp, gen);
      }
      if (_cancelled(gen)) {
        // Stopped or disposed while the engine was starting: the session
        // came up too late and is closed, not installed.
        try {
          await _engine.stop(s);
        } catch (_) {}
        return _status;
      }
      started = s;
      _session = s;
      _sessionHost = target.host;
      _proxyErrors = 0;
      if (config.persistentKeepalive == 0) {
        // No keepalive: the engine sends nothing by itself, so there is no
        // handshake to wait for. Up once the relay answers, but unverified;
        // proxy errors catch a dead exit later.
        return await _upIfRelayAnswers(s, gen, wasUp, verified: false);
      }
      final deadline = startedMs + handshakeTimeout.inMilliseconds;
      while (_nowMs() <= deadline) {
        final hs = await _engine.lastHandshakeMs(s);
        if (_cancelled(gen)) {
          // Stopped or disposed during the handshake wait. stop() closed the
          // session only if it was installed by then; close it here if it is
          // still this attempt's, and leave a newer attempt's alone.
          await _stopCancelledSession(s);
          return _status;
        }
        if (hs > 0) {
          return await _upIfRelayAnswers(s, gen, wasUp, verified: true);
        }
        await Future<void>.delayed(pollInterval);
      }
      if (_cancelled(gen)) {
        await _stopCancelledSession(s);
        return _status;
      }
      await _stopSession();
      return _direct(WgDirectReason.noHandshake, wasUp, gen);
    } catch (_) {
      // Never block messaging, and never surface details that might hold
      // key material: the reason is enough.
      if (_cancelled(gen)) {
        await _stopCancelledSession(started);
        return _status;
      }
      await _stopSession();
      return _direct(WgDirectReason.startFailed, wasUp, gen);
    }
  }

  /// The end of an attempt whose session [s] is running: up if the relay
  /// answers through it, else direct, with [s] closed.
  Future<WgStatus> _upIfRelayAnswers(
    WgSession s,
    int gen,
    bool wasUp, {
    required bool verified,
  }) async {
    final ask = relayAnswers;
    if (ask != null) {
      var answers = false;
      try {
        answers = await ask(s).timeout(answerTimeout);
      } catch (_) {/* no answer */}
      if (_cancelled(gen)) {
        await _stopCancelledSession(s);
        return _status;
      }
      if (!answers) {
        await _stopSession();
        return _direct(
          WgDirectReason.proxyError,
          wasUp,
          gen,
          verified,
        );
      }
    }
    return _upNow(verified: verified);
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
  /// If the exit still answers when that happens, the session (and with it
  /// the local proxy port and token) is restarted once before going direct.
  Future<void> reportRelayAttempt({required bool ok}) async {
    if (!_status.viaExit) return;
    if (ok) {
      _proxyErrors = 0;
      _proxyRestarted = false;
      return;
    }
    if (++_proxyErrors < proxyErrorLimit) return;
    _proxyErrors = 0;
    if (!_proxyRestarted && await _exitAnswering()) {
      _proxyRestarted = true;
      await start();
      return;
    }
    _proxyRestarted = false;
    await _stopSession();
    _direct(WgDirectReason.proxyError, true);
  }

  Future<bool> _exitAnswering() async {
    final s = _session;
    if (s == null) return false;
    try {
      final hs = await _engine.lastHandshakeMs(s);
      return hs > 0 && _nowMs() - hs <= staleAfter.inMilliseconds;
    } catch (_) {
      return false;
    }
  }

  Future<void> stop() async {
    _proxyRestarted = false;
    _cancelAttempts();
    _retryTimer?.cancel();
    _retryTimer = null;
    final wasUp = _routed;
    await _stopSession();
    _direct(WgDirectReason.stopped, wasUp);
  }

  Future<void> dispose() async {
    _disposed = true;
    _cancelAttempts();
    _retryTimer?.cancel();
    await stop();
    await _changes.close();
  }

  /// Closes [s], started by an attempt that was cancelled, unless a newer
  /// attempt has installed a session of its own since.
  Future<void> _stopCancelledSession(WgSession? s) async {
    if (s == null) return;
    final current = _session;
    if (current != null && !identical(current, s)) return;
    if (current == null) {
      if (!_stoppedSessions.add(s.handle)) return;
      try {
        await _engine.stop(s);
      } catch (_) {}
      return;
    }
    await _stopSession();
  }

  Future<void> _stopSession() async {
    final s = _session;
    _session = null;
    _sessionHost = null;
    if (s == null) return;
    _stoppedSessions.add(s.handle);
    try {
      await _engine.stop(s);
    } catch (_) {}
  }

  WgStatus _upNow({required bool verified}) {
    _retryAttempt = 0;
    final s = WgStatus(WgState.up, handshakeVerified: verified);
    _set(s);
    _routed = true;
    onRouteChanged?.call(s);
    return s;
  }

  WgStatus _direct(
    WgDirectReason reason,
    bool wasUp, [
    int? gen,
    bool handshake = false,
  ]) {
    if (gen != null && _cancelled(gen)) return _status;
    final s = WgStatus(
      WgState.direct,
      reason: reason,
      handshakeVerified: handshake,
    );
    _set(s);
    if (wasUp) {
      _routed = false;
      onRouteChanged?.call(s);
    }
    _scheduleRetry(reason);
    return s;
  }

  void _scheduleRetry(WgDirectReason reason) {
    _retryTimer?.cancel();
    _retryTimer = null;
    if (_disposed || !_shouldRetry(reason)) return;
    final delay = retryDelay(
      _retryAttempt++,
      base: retryBase,
      cap: retryCap,
      jitter: _random.nextDouble(),
    );
    _retryTimer = Timer(delay, () {
      _retryTimer = null;
      if (!_disposed) unawaited(start());
    });
  }

  void _set(WgStatus s) {
    _status = s;
    if (!_changes.isClosed) _changes.add(s);
  }
}
