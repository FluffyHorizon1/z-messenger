// Stopping or disposing the tunnel while an attempt is still waiting (for
// the config, or for the engine to start) ends that attempt: a late result
// changes nothing, a session that comes up late is closed, and no retry
// follows. Also: recover() while an attempt is connecting waits for it, and
// a missing engine library is not reported as a missing config.

import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:zapp/core/wireguard/wg_keys.dart';
import 'package:zapp/core/wireguard/wg_tunnel.dart';

final _pub = base64.encode(List<int>.generate(32, (i) => i + 1));
String _cfg() => jsonEncode({
      'endpoint': '192.168.1.10:51820',
      'serverPublicKey': _pub,
      'clientAddresses': ['10.66.0.2/32'],
      'dns': ['10.66.0.1'],
      'allowedIps': ['0.0.0.0/0', '::/0'],
      'persistentKeepalive': 25,
    });

class MemStore implements WgSecretStore {
  final Map<String, String> m = {};
  @override
  Future<String?> read(String key) async => m[key];
  @override
  Future<void> write(String key, String value) async => m[key] = value;
  @override
  Future<void> delete(String key) async => m.remove(key);
}

class GateEngine implements WgEngine {
  bool loads = true;
  bool gateStart = false;
  bool failStart = false;
  final started = Completer<void>();
  final release = Completer<void>();
  final calls = <String>[];
  int _next = 1;

  /// Holds every handshake poll until released; the poll then reports none.
  bool gateHandshake = false;
  final handshakeAsked = Completer<void>();
  final releaseHandshake = Completer<void>();

  /// Holds every engine stop until released.
  bool gateStop = false;
  final stopAsked = Completer<void>();
  final releaseStop = Completer<void>();

  @override
  bool load() => loads;

  @override
  Future<WgSession> start(String engineConfigJson) async {
    calls.add('start');
    if (gateStart) {
      if (!started.isCompleted) started.complete();
      await release.future;
    }
    if (failStart) throw WgEngineError('start');
    return WgSession(_next++, 40000, 'f' * 64);
  }

  @override
  Future<int> lastHandshakeMs(WgSession session) async {
    if (gateHandshake) {
      if (!handshakeAsked.isCompleted) handshakeAsked.complete();
      await releaseHandshake.future;
      return 0;
    }
    return DateTime.now().millisecondsSinceEpoch;
  }

  @override
  Future<void> stop(WgSession session) async {
    calls.add('stop');
    if (gateStop) {
      if (!stopAsked.isCompleted) stopAsked.complete();
      await releaseStop.future;
    }
  }
}

void main() {
  late GateEngine engine;
  late List<WgStatus> routes;
  Future<String?> Function() loader = () async => _cfg();

  WgController make({bool retryNoConfig = false}) => WgController(
        engine: engine,
        loadConfigJson: () => loader(),
        keys: WgKeyManager(MemStore()),
        enabled: () => true,
        relayTarget: () => (host: 'www.zmessengers.com', port: 443),
        onRouteChanged: routes.add,
        startTimeout: const Duration(seconds: 5),
        handshakeTimeout: const Duration(milliseconds: 50),
        pollInterval: const Duration(milliseconds: 1),
        retryBase: const Duration(milliseconds: 5),
        retryCap: const Duration(milliseconds: 20),
        retryNoConfig: retryNoConfig,
      );

  setUp(() {
    engine = GateEngine();
    routes = [];
    loader = () async => _cfg();
  });

  int starts() => engine.calls.where((c) => c == 'start').length;

  group('stop or dispose while the engine is starting', () {
    test(
        'stop, then a late success: the session is closed, state stays stopped',
        () async {
      engine.gateStart = true;
      final c = make();
      final attempt = c.start();
      await engine.started.future;
      expect(c.status.state, WgState.connecting);
      await c.stop();
      expect(c.status.reason, WgDirectReason.stopped);
      engine.release.complete();
      await attempt;
      expect(c.status.state, WgState.direct);
      expect(c.status.reason, WgDirectReason.stopped);
      expect(engine.calls, contains('stop'));
      expect(c.session, isNull);
      expect(routes.where((r) => r.state == WgState.up), isEmpty);
      expect(c.retryScheduled, isFalse);
      await c.dispose();
    });

    test('dispose, then a late failure: no state change and no retry',
        () async {
      engine.gateStart = true;
      engine.failStart = true;
      final c = make();
      final attempt = c.start();
      await engine.started.future;
      await c.dispose();
      engine.release.complete();
      await attempt;
      await Future<void>.delayed(const Duration(milliseconds: 60));
      expect(c.status.reason, WgDirectReason.stopped);
      expect(c.retryScheduled, isFalse);
      expect(starts(), 1);
    });

    test('stop, then start again: the new attempt is not disturbed', () async {
      engine.gateStart = true;
      final c = make();
      final first = c.start();
      await engine.started.future;
      await c.stop();
      engine.gateStart = false;
      final second = await c.start();
      expect(second.state, WgState.up);
      engine.release.complete();
      await first;
      expect(c.status.state, WgState.up);
      await c.dispose();
    });
  });

  group('stop or dispose while a retry is running', () {
    Future<WgController> failThenBlockOnConfig() async {
      engine.failStart = true;
      final c = make();
      expect((await c.start()).reason, WgDirectReason.startFailed);
      expect(c.retryScheduled, isTrue);
      final gate = Completer<String?>();
      var loads = 0;
      loader = () {
        loads++;
        return gate.future;
      };
      // The retry timer fires and the retry waits for the config.
      final deadline = DateTime.now().add(const Duration(seconds: 2));
      while (loads == 0 && DateTime.now().isBefore(deadline)) {
        await Future<void>.delayed(const Duration(milliseconds: 2));
      }
      expect(loads, greaterThan(0));
      pendingConfig = gate;
      return c;
    }

    test('stop while the retry waits for its config', () async {
      final c = await failThenBlockOnConfig();
      await c.stop();
      engine.failStart = false;
      pendingConfig!.complete(_cfg());
      await Future<void>.delayed(const Duration(milliseconds: 80));
      expect(c.status.reason, WgDirectReason.stopped);
      expect(c.retryScheduled, isFalse);
      expect(c.session, isNull);
      await c.dispose();
    });

    test('dispose while the retry waits for its config, which then fails',
        () async {
      final c = await failThenBlockOnConfig();
      await c.dispose();
      pendingConfig!.complete(null);
      await Future<void>.delayed(const Duration(milliseconds: 80));
      expect(c.status.reason, WgDirectReason.stopped);
      expect(c.retryScheduled, isFalse);
    });
  });

  test('recover() while connecting returns the attempt in flight', () async {
    engine.gateStart = true;
    final c = make();
    final attempt = c.start();
    await engine.started.future;
    expect(c.status.state, WgState.connecting);
    var done = false;
    final recovered = c.recover().then((s) {
      done = true;
      return s;
    });
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(done, isFalse);
    engine.release.complete();
    expect((await recovered).state, WgState.up);
    await attempt;
    expect(starts(), 1);
    await c.dispose();
  });

  test('no config because the engine library is missing is not retried',
      () async {
    engine.loads = false;
    loader = () async => null;
    final c = make(retryNoConfig: true);
    final s = await c.start();
    expect(s.reason, WgDirectReason.engineUnavailable);
    expect(c.retryScheduled, isFalse);
    await c.dispose();
  });

  test('no config while the engine loads is still retried', () async {
    loader = () async => null;
    final c = make(retryNoConfig: true);
    final s = await c.start();
    expect(s.reason, WgDirectReason.noConfig);
    expect(c.retryScheduled, isTrue);
    await c.dispose();
  });

  group('stop or dispose during the handshake wait', () {
    int stops() => engine.calls.where((c) => c == 'stop').length;

    Future<WgController> polling() async {
      engine.gateHandshake = true;
      final c = make();
      unawaited(c.start());
      await engine.handshakeAsked.future;
      expect(c.status.state, WgState.connecting);
      return c;
    }

    test('stop while waiting for the handshake closes the installed session',
        () async {
      final c = await polling();
      await c.stop();
      expect(stops(), 1); // stop() closed the installed session
      engine.releaseHandshake.complete();
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(stops(), 1); // the cancelled attempt did not close it again
      expect(c.status.reason, WgDirectReason.stopped);
      expect(c.session, isNull);
      expect(routes.where((r) => r.state == WgState.up), isEmpty);
      expect(c.retryScheduled, isFalse);
      await c.dispose();
    });

    test('dispose while waiting for the handshake closes the installed session',
        () async {
      final c = await polling();
      await c.dispose();
      expect(stops(), 1);
      engine.releaseHandshake.complete();
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(stops(), 1);
      expect(c.status.reason, WgDirectReason.stopped);
      expect(c.retryScheduled, isFalse);
    });

    test('stop, then start again during the old handshake wait: new kept',
        () async {
      final c = await polling();
      await c.stop();
      engine.gateHandshake = false;
      expect((await c.start()).state, WgState.up);
      engine.releaseHandshake.complete();
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(c.status.state, WgState.up);
      expect(c.session, isNotNull);
      expect(stops(), 1); // only the old session was closed
      await c.dispose();
      expect(stops(), 2);
    });
  });

  group('recover() while stop() is closing the session', () {
    test('recover() during stop() does not start the tunnel again', () async {
      engine.gateHandshake = true;
      final c = make();
      unawaited(c.start());
      await engine.handshakeAsked.future;
      expect(c.status.state, WgState.connecting);
      // stop() closes the installed session and waits for the engine.
      engine.gateStop = true;
      final stoppingFuture = c.stop();
      await engine.stopAsked.future;
      expect(c.status.state, WgState.connecting);
      final starts = engine.calls.where((x) => x == 'start').length;
      engine.gateHandshake = false;
      final r = await c.recover().timeout(const Duration(seconds: 1));
      expect(engine.calls.where((x) => x == 'start').length, starts);
      engine.releaseStop.complete();
      await stoppingFuture;
      engine.releaseHandshake.complete();
      await Future<void>.delayed(const Duration(milliseconds: 30));
      expect(c.status.reason, WgDirectReason.stopped);
      expect(r.state, isNot(WgState.up));
      expect(engine.calls.where((x) => x == 'start').length, starts);
      expect(c.session, isNull);
      expect(c.retryScheduled, isFalse);
      await c.dispose();
    });

    test('recover() while connecting with the attempt running still waits',
        () async {
      engine.gateStart = true;
      final c = make();
      final attempt = c.start();
      await engine.started.future;
      var done = false;
      final r = c.recover().then((st) {
        done = true;
        return st;
      });
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(done, isFalse);
      engine.release.complete();
      expect((await r).state, WgState.up);
      await attempt;
      await c.dispose();
    });
  });
}

Completer<String?>? pendingConfig;
