// WireGuard exit prototype: config parsing and validation, the feature
// flag, the bring-up state machine and its direct fallback, and the
// independence of the WG keypair from the Z identity.
//
// Uses lib/core/wireguard/{wg_config,wg_ffi,wg_flag,wg_keys,wg_tunnel}.dart,
// which are pure Dart, so the native engine is a fake; and the transport's
// start-up hold, which keeps the relay from being dialled before the
// tunnel attempt has finished. The engine itself
// is tested in Go (app/native/wgnet) and end to end by tool/wg_e2e.dart.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/models.dart' show LinkStatus;
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/wireguard/wg_config.dart';
import 'package:zapp/core/wireguard/wg_ffi.dart';
import 'package:zapp/core/wireguard/wg_flag.dart';
import 'package:zapp/core/wireguard/wg_keys.dart';
import 'package:zapp/core/wireguard/wg_provision.dart';
import 'package:zapp/core/wireguard/wg_tunnel.dart';

final _pub = base64.encode(List<int>.generate(32, (i) => i + 1));
final _priv = base64.encode(List<int>.generate(32, (i) => 200 - i));

Map<String, Object?> _json({Map<String, Object?> over = const {}}) => {
      'endpoint': '192.168.1.10:51820',
      'serverPublicKey': _pub,
      'clientAddresses': ['10.66.0.2/32'],
      'dns': ['10.66.0.1'],
      'allowedIps': ['0.0.0.0/0', '::/0'],
      'persistentKeepalive': 25,
      ...over,
    };

class MemStore implements WgSecretStore {
  final Map<String, String> m = {};
  @override
  Future<String?> read(String key) async => m[key];
  @override
  Future<void> write(String key, String value) async => m[key] = value;
  @override
  Future<void> delete(String key) async => m.remove(key);
}

class FakeEngine implements WgEngine {
  bool loads = true;
  Duration startDelay = Duration.zero;
  String? startError;
  Object? throwOther;
  int handshakeMs = 0;
  final calls = <String>[];
  String? lastJson;
  int _next = 1;

  @override
  bool load() {
    calls.add('load');
    return loads;
  }

  @override
  Future<WgSession> start(String engineConfigJson) async {
    calls.add('start');
    lastJson = engineConfigJson;
    await Future<void>.delayed(startDelay);
    if (throwOther != null) throw throwOther!;
    if (startError != null) throw WgEngineError(startError!);
    return WgSession(_next++, 40000, 'f' * 64);
  }

  @override
  Future<int> lastHandshakeMs(WgSession session) async => handshakeMs;

  @override
  Future<void> stop(WgSession session) async => calls.add('stop');
}

void main() {
  group('WgConfig', () {
    test('parses a full config and renders wg-quick', () {
      final c = WgConfig.parse(jsonEncode(_json()));
      expect(c.endpoint, '192.168.1.10:51820');
      final text = c.toWgQuick(clientPrivateKey: _priv);
      expect(text, contains('[Interface]'));
      expect(text, contains('PrivateKey = $_priv'));
      expect(text, contains('Address = 10.66.0.2/32'));
      expect(text, contains('DNS = 10.66.0.1'));
      expect(text, isNot(contains('IncludedApplications')));
      expect(text, contains('PublicKey = $_pub'));
      expect(text, contains('AllowedIPs = 0.0.0.0/0, ::/0'));
      expect(text, contains('Endpoint = 192.168.1.10:51820'));
      expect(text, contains('PersistentKeepalive = 25'));
    });

    test('defaults: allowed IPs everything, keepalive 25', () {
      final c = WgConfig.fromJson({
        'endpoint': 'exit.example.net:51820',
        'serverPublicKey': _pub,
        'clientAddresses': '10.66.0.2/32, fd00::2/128',
      });
      expect(c.allowedIps, ['0.0.0.0/0', '::/0']);
      expect(c.persistentKeepalive, 25);
      expect(c.clientAddresses, ['10.66.0.2/32', 'fd00::2/128']);
      expect(WgConfig.fromJson(c.toJson()).toJson(), c.toJson());
    });

    test('accepts bracketed IPv6 endpoints', () {
      expect(
        WgConfig.fromJson(_json(over: {'endpoint': '[fd00::1]:51820'}))
            .endpoint,
        '[fd00::1]:51820',
      );
    });

    final bad = <String, Map<String, Object?>>{
      'no port': {'endpoint': '192.168.1.10'},
      'port 0': {'endpoint': '192.168.1.10:0'},
      'port too big': {'endpoint': 'h:70000'},
      'bare v6': {'endpoint': 'fd00::1:51820'},
      'bad host': {'endpoint': 'bad host:51820'},
      'short key': {'serverPublicKey': 'AAAA'},
      'not base64': {'serverPublicKey': '!' * 43 + '='},
      'no address': {'clientAddresses': <String>[]},
      'address not cidr': {
        'clientAddresses': ['10.66.0.2']
      },
      'v4 prefix 33': {
        'clientAddresses': ['10.66.0.2/33']
      },
      'octet 256': {
        'allowedIps': ['256.0.0.0/8']
      },
      'dns name': {
        'dns': ['dns.example']
      },
      'negative keepalive': {'persistentKeepalive': -1},
      'string keepalive': {'persistentKeepalive': '25'},
      'mtu too small': {'mtu': 1000},
      'private key smuggled in': {'privateKey': _priv},
      'unknown field': {'relay': 'wss://x'},
    };
    bad.forEach((name, over) {
      test('rejects: $name', () {
        expect(
          () => WgConfig.fromJson(_json(over: over)),
          throwsA(isA<WgConfigError>()),
        );
      });
    });

    test('rejects non-JSON and non-objects', () {
      expect(() => WgConfig.parse('{'), throwsA(isA<WgConfigError>()));
      expect(() => WgConfig.parse('[]'), throwsA(isA<WgConfigError>()));
    });

    test('missing endpoint or key is an error', () {
      final j = _json()..remove('endpoint');
      expect(() => WgConfig.fromJson(j), throwsA(isA<WgConfigError>()));
      final k = _json()..remove('serverPublicKey');
      expect(() => WgConfig.fromJson(k), throwsA(isA<WgConfigError>()));
    });

    test('toWgQuick refuses a malformed private key', () {
      final c = WgConfig.fromJson(_json());
      expect(
        () => c.toWgQuick(clientPrivateKey: 'nope'),
        throwsA(isA<WgConfigError>()),
      );
    });

    test('keepalive 0 omits the line', () {
      final c = WgConfig.fromJson(_json(over: {'persistentKeepalive': 0}));
      final t = c.toWgQuick(clientPrivateKey: _priv);
      expect(t, isNot(contains('PersistentKeepalive')));
    });

    test('engine JSON carries the relay allowlist and the key', () {
      final c = WgConfig.fromJson(_json());
      final j = jsonDecode(c.toEngineJson(
        clientPrivateKey: _priv,
        allowHosts: ['www.zmessengers.com'],
        allowPorts: [443],
      )) as Map<String, Object?>;
      expect(j['privateKey'], _priv);
      expect(j['allowHosts'], ['www.zmessengers.com']);
      expect(j['allowPorts'], [443]);
      expect(j['allowPrivateTargets'], false);
      expect(j['dns'], ['10.66.0.1']);
      expect(j['endpoint'], '192.168.1.10:51820');
    });

    test('engine JSON refuses: no DNS, no relay host, bad port, bad key', () {
      final noDns = WgConfig.fromJson(_json(over: {'dns': <String>[]}));
      expect(
        () => noDns.toEngineJson(
            clientPrivateKey: _priv, allowHosts: ['h'], allowPorts: [443]),
        throwsA(isA<WgConfigError>()),
      );
      final c = WgConfig.fromJson(_json());
      for (final call in [
        () => c.toEngineJson(
            clientPrivateKey: _priv, allowHosts: [], allowPorts: [443]),
        () => c.toEngineJson(
            clientPrivateKey: _priv, allowHosts: [' '], allowPorts: [443]),
        () => c.toEngineJson(
            clientPrivateKey: _priv, allowHosts: ['h'], allowPorts: [0]),
        () => c.toEngineJson(
            clientPrivateKey: 'x', allowHosts: ['h'], allowPorts: [443]),
      ]) {
        expect(call, throwsA(isA<WgConfigError>()));
      }
    });

    test('allowPrivateTargets: bool only, round-trips', () {
      final c = WgConfig.fromJson(_json(over: {'allowPrivateTargets': true}));
      expect(c.allowPrivateTargets, isTrue);
      expect(WgConfig.fromJson(c.toJson()).allowPrivateTargets, isTrue);
      expect(
        () => WgConfig.fromJson(_json(over: {'allowPrivateTargets': 'yes'})),
        throwsA(isA<WgConfigError>()),
      );
    });

    test('relayVia: pinned forwarder, no DNS needed, validated', () {
      final c = WgConfig.fromJson(
          _json(over: {'dns': <String>[], 'relayVia': '10.77.0.1:443'}));
      final j = jsonDecode(c.toEngineJson(
        clientPrivateKey: _priv,
        allowHosts: ['www.zmessengers.com'],
        allowPorts: [443],
      )) as Map<String, Object?>;
      expect(j['relayVia'], '10.77.0.1:443');
      expect(WgConfig.fromJson(c.toJson()).relayVia, '10.77.0.1:443');
      for (final bad in ['10.77.0.1', 'fwd.example:443', '127.0.0.1:443', 5]) {
        expect(() => WgConfig.fromJson(_json(over: {'relayVia': bad})),
            throwsA(isA<WgConfigError>()),
            reason: '$bad');
      }
    });

    test('relay target: wss host and port only', () {
      expect(relayTargetFor('wss://www.zmessengers.com'),
          (host: 'www.zmessengers.com', port: 443));
      expect(relayTargetFor('wss://relay.example:8443'),
          (host: 'relay.example', port: 8443));
      expect(relayTargetFor('ws://192.168.1.5:8080'), isNull);
      expect(relayTargetFor('nonsense'), isNull);
    });
  });

  group('flag', () {
    test('release forces it off whatever else says on', () {
      expect(
        wgPrototypeEnabled(
            isRelease: true, compileFlag: true, devSetting: true),
        isFalse,
      );
    });
    test('debug: on by define or by dev setting, otherwise off', () {
      expect(
        wgPrototypeEnabled(
            isRelease: false, compileFlag: false, devSetting: false),
        isFalse,
      );
      expect(
        wgPrototypeEnabled(
            isRelease: false, compileFlag: true, devSetting: false),
        isTrue,
      );
      expect(
        wgPrototypeEnabled(
            isRelease: false, compileFlag: false, devSetting: true),
        isTrue,
      );
    });
    test('the engine is supported on every platform, iOS included', () {
      for (final os in ['android', 'ios', 'linux', 'macos', 'windows']) {
        expect(wgPlatformSupported(os), isTrue, reason: os);
      }
    });
    test('iOS is still off in a release build', () {
      expect(wgPlatformSupported('ios'), isTrue);
      expect(
        wgPrototypeEnabled(
            isRelease: true, compileFlag: true, devSetting: true),
        isFalse,
      );
    });
    test('this test build is not a release build', () {
      expect(kWgIsRelease, isFalse);
    });
  });

  group('keys', () {
    test('created once, stored sealed under its own name, reused', () async {
      final store = MemStore();
      final a = await WgKeyManager(store).loadOrCreate();
      expect(isWgKey(a.privateKeyBase64), isTrue);
      expect(isWgKey(a.publicKeyBase64), isTrue);
      expect(store.m.keys, [wgPrivateKeyName]);
      final b = await WgKeyManager(store).loadOrCreate();
      expect(b.publicKeyBase64, a.publicKeyBase64);
      expect(b.privateKeyBase64, a.privateKeyBase64);
    });

    test('toString never shows the private key', () async {
      final a = await WgKeyManager(MemStore()).loadOrCreate();
      expect(a.toString(), isNot(contains(a.privateKeyBase64)));
      expect(a.toString(), contains('redacted'));
    });

    test('rotate gives a new keypair', () async {
      final store = MemStore();
      final m = WgKeyManager(store);
      final a = await m.loadOrCreate();
      await m.rotate();
      final b = await m.loadOrCreate();
      expect(b.publicKeyBase64, isNot(a.publicKeyBase64));
    });

    test('independent of the Z identity', () async {
      final id = await ZIdentity.generate();
      final idBytes =
          [id.edSeed, id.xSeed, id.edPub, id.xPub].map(base64.encode).toSet();
      final idJson = jsonEncode(id.toJson());
      final seen = <String>{};
      for (var i = 0; i < 4; i++) {
        final kp = await WgKeyManager(MemStore()).loadOrCreate();
        expect(idBytes, isNot(contains(kp.privateKeyBase64)));
        expect(idBytes, isNot(contains(kp.publicKeyBase64)));
        expect(idJson, isNot(contains(kp.privateKeyBase64)));
        // Random per device: never repeats, so never a function of the id.
        expect(seen.add(kp.publicKeyBase64), isTrue);
      }
      // And a WG key made from the identity's own X25519 seed would be the
      // identity's key; ours never equals it.
      expect(seen, isNot(contains(base64.encode(id.xPub))));
    });
  });

  group('controller', () {
    late FakeEngine p;
    late List<WgStatus> routes;
    String? configJson;
    var enabled = true;
    var now = 0;
    RelayTarget? target;

    WgController make({
      Duration startTimeout = const Duration(milliseconds: 200),
      Duration handshakeTimeout = const Duration(milliseconds: 50),
      Duration retryBase = const Duration(hours: 1),
      Duration retryCap = const Duration(hours: 2),
      int Function()? nowMs,
    }) =>
        WgController(
          engine: p,
          loadConfigJson: () async => configJson,
          keys: WgKeyManager(MemStore()),
          enabled: () => enabled,
          relayTarget: () => target,
          onRouteChanged: routes.add,
          startTimeout: startTimeout,
          handshakeTimeout: handshakeTimeout,
          pollInterval: const Duration(milliseconds: 1),
          staleAfter: const Duration(minutes: 3),
          retryBase: retryBase,
          retryCap: retryCap,
          nowMs: nowMs ?? () => now,
        );

    setUp(() {
      p = FakeEngine();
      routes = [];
      configJson = jsonEncode(_json());
      enabled = true;
      now = 1000000;
      p.handshakeMs = now;
      target = (host: 'www.zmessengers.com', port: 443);
    });

    test('happy path: engine started for the relay only, handshake → up',
        () async {
      final c = make();
      final s = await c.start();
      expect(s.state, WgState.up);
      expect(s.handshakeVerified, isTrue);
      expect(p.calls, ['load', 'start']);
      final j = jsonDecode(p.lastJson!) as Map<String, Object?>;
      expect(j['allowHosts'], ['www.zmessengers.com']);
      expect(j['allowPorts'], [443]);
      expect(c.session!.proxyDirective, startsWith('PROXY z:'));
      expect(c.session!.proxyDirective, endsWith('@127.0.0.1:40000'));
      expect(c.session.toString(), isNot(contains('f' * 64)));
      expect(c.sessionHost, 'www.zmessengers.com');
      expect(routes.map((r) => r.state), [WgState.up]);
    });

    test('flag off → direct(disabled), engine never touched', () async {
      enabled = false;
      final s = await make().start();
      expect(s.state, WgState.direct);
      expect(s.reason, WgDirectReason.disabled);
      expect(p.calls, isEmpty);
      expect(routes, isEmpty);
    });

    test('engine library missing → direct(engineUnavailable)', () async {
      p.loads = false;
      final s = await make().start();
      expect(s.reason, WgDirectReason.engineUnavailable);
      expect(p.calls, ['load']);
    });

    test('UnavailableWgEngine (no library on this platform) → direct',
        () async {
      final c = WgController(
        engine: const UnavailableWgEngine(),
        loadConfigJson: () async => configJson,
        keys: WgKeyManager(MemStore()),
        enabled: () => true,
        relayTarget: () => target,
      );
      expect((await c.start()).reason, WgDirectReason.engineUnavailable);
    });

    test('no config → direct(noConfig)', () async {
      configJson = null;
      expect((await make().start()).reason, WgDirectReason.noConfig);
      configJson = '  ';
      expect((await make().start()).reason, WgDirectReason.noConfig);
    });

    test('bad config, no DNS, or a ws:// relay → direct(badConfig)', () async {
      configJson = '{"endpoint":"x"}';
      expect((await make().start()).reason, WgDirectReason.badConfig);
      configJson = jsonEncode(_json(over: {'dns': <String>[]}));
      expect((await make().start()).reason, WgDirectReason.badConfig);
      configJson = jsonEncode(_json());
      target = relayTargetFor('ws://192.168.1.5:8080');
      expect((await make().start()).reason, WgDirectReason.badConfig);
      expect(p.calls, isEmpty);
    });

    test('engine start error → direct(startFailed)', () async {
      p.startError = 'endpoint';
      final s = await make().start();
      expect(s.reason, WgDirectReason.startFailed);
    });

    test('unexpected engine exception → direct(startFailed), never throws',
        () async {
      p.throwOther = StateError('boom');
      expect((await make().start()).reason, WgDirectReason.startFailed);
    });

    test('start timeout → direct(timeout)', () async {
      p.startDelay = const Duration(milliseconds: 500);
      final s =
          await make(startTimeout: const Duration(milliseconds: 20)).start();
      expect(s.reason, WgDirectReason.timeout);
      await Future<void>.delayed(const Duration(milliseconds: 600));
      expect(p.calls.last, 'stop'); // the late session is not leaked
    });

    test('no handshake in time → engine stopped, direct(noHandshake)',
        () async {
      p.handshakeMs = 0;
      var t = now;
      final s = await make(nowMs: () => t += 5).start();
      expect(s.reason, WgDirectReason.noHandshake);
      expect(p.calls.last, 'stop');
    });

    test('keepalive 0 → up but unverified', () async {
      configJson = jsonEncode(_json(over: {'persistentKeepalive': 0}));
      final s = await make().start();
      expect(s.state, WgState.up);
      expect(s.handshakeVerified, isFalse);
    });

    test('stale handshake while up → direct(stale), route change reported',
        () async {
      final c = make();
      await c.start();
      now += const Duration(minutes: 4).inMilliseconds;
      final s = await c.checkHealth();
      expect(s.reason, WgDirectReason.stale);
      expect(c.session, isNull);
      expect(p.calls.last, 'stop');
      expect(routes.map((r) => r.state), [WgState.up, WgState.direct]);
    });

    test('fresh handshake while up → stays up', () async {
      final c = make();
      await c.start();
      now += 1000;
      p.handshakeMs = now;
      expect((await c.checkHealth()).state, WgState.up);
    });

    test('proxy errors: 3 failed relay dials in a row → direct(proxyError)',
        () async {
      final c = make();
      await c.start();
      p.handshakeMs = 0; // the exit does not answer either
      await c.reportRelayAttempt(ok: false);
      await c.reportRelayAttempt(ok: false);
      await c.reportRelayAttempt(ok: true); // resets the count
      await c.reportRelayAttempt(ok: false);
      await c.reportRelayAttempt(ok: false);
      expect(c.status.state, WgState.up);
      await c.reportRelayAttempt(ok: false);
      expect(c.status.reason, WgDirectReason.proxyError);
      expect(routes.last.state, WgState.direct);
      expect(p.calls.last, 'stop');
    });

    test('dial failures while the exit answers: new session once, then direct',
        () async {
      final c = make();
      await c.start();
      final first = c.session!.handle;
      for (var i = 0; i < 3; i++) {
        await c.reportRelayAttempt(ok: false);
      }
      expect(c.status.state, WgState.up);
      expect(c.session!.handle, isNot(first));
      expect(p.calls, ['load', 'start', 'stop', 'load', 'start']);
      expect(routes.map((r) => r.state), [WgState.up, WgState.up]);
      for (var i = 0; i < 3; i++) {
        await c.reportRelayAttempt(ok: false);
      }
      expect(c.status.reason, WgDirectReason.proxyError);
      expect(routes.last.state, WgState.direct);
    });

    test('a good dial after the new session allows another one later',
        () async {
      final c = make();
      await c.start();
      for (var i = 0; i < 3; i++) {
        await c.reportRelayAttempt(ok: false);
      }
      await c.reportRelayAttempt(ok: true);
      for (var i = 0; i < 3; i++) {
        await c.reportRelayAttempt(ok: false);
      }
      expect(c.status.state, WgState.up);
      expect(p.calls.where((x) => x == 'start'), hasLength(3));
    });

    test('relay attempts while direct are ignored', () async {
      enabled = false;
      final c = make();
      await c.start();
      for (var i = 0; i < 5; i++) {
        await c.reportRelayAttempt(ok: false);
      }
      expect(c.status.reason, WgDirectReason.disabled);
    });

    test('concurrent starts share one attempt', () async {
      final c = make();
      final a = c.start();
      final b = c.start();
      expect(identical(a, b), isTrue);
      await a;
      expect(p.calls.where((x) => x == 'start'), hasLength(1));
    });

    test('restart stops the old session first', () async {
      final c = make();
      await c.start();
      await c.start();
      expect(p.calls, ['load', 'start', 'stop', 'load', 'start']);
    });

    test('stop after up reports the route change back to direct', () async {
      final c = make();
      await c.start();
      await c.stop();
      expect(c.status.reason, WgDirectReason.stopped);
      expect(routes.last.state, WgState.direct);
    });

    test('status lines say what happened', () async {
      final c = make();
      final seen = <WgState>[];
      final sub = c.changes.listen((s) => seen.add(s.state));
      await c.start();
      await Future<void>.delayed(Duration.zero);
      expect(seen, [WgState.connecting, WgState.up]);
      expect(c.status.summary, contains('handshake'));
      await sub.cancel();
      p.loads = false;
      expect((await make().start()).summary, contains('engineUnavailable'));
    });

    group('retry after direct', () {
      test('backoff doubles, is capped, and is jittered', () {
        Duration d(int a, double j) => WgController.retryDelay(a,
            base: const Duration(seconds: 5),
            cap: const Duration(minutes: 5),
            jitter: j);
        expect(d(0, 1), const Duration(seconds: 5));
        expect(d(1, 1), const Duration(seconds: 10));
        expect(d(3, 1), const Duration(seconds: 40));
        expect(d(10, 1), const Duration(minutes: 5));
        expect(d(1000, 1), const Duration(minutes: 5));
        expect(d(0, 0), const Duration(milliseconds: 2500));
        expect(d(10, 0), const Duration(seconds: 150));
      });

      test('which reasons are retried', () {
        for (final r in [
          WgDirectReason.startFailed,
          WgDirectReason.timeout,
          WgDirectReason.noHandshake,
          WgDirectReason.proxyError,
          WgDirectReason.stale,
        ]) {
          expect(WgController.retryable(r), isTrue, reason: r.name);
        }
        for (final r in [
          WgDirectReason.disabled,
          WgDirectReason.noConfig,
          WgDirectReason.badConfig,
          WgDirectReason.engineUnavailable,
          WgDirectReason.stopped,
          null,
        ]) {
          expect(WgController.retryable(r), isFalse, reason: r?.name);
        }
      });

      test('a failed start is retried on its own and comes back up', () async {
        p.startError = 'endpoint';
        final c = make(
          retryBase: const Duration(milliseconds: 10),
          retryCap: const Duration(milliseconds: 40),
        );
        expect((await c.start()).reason, WgDirectReason.startFailed);
        expect(c.retryScheduled, isTrue);
        // A retry sets connecting, then direct again once the start fails.
        // A fixed wait can land in connecting when the runner is busy; wait
        // until one retry has finished and the tunnel is direct again.
        final until = DateTime.now().add(const Duration(seconds: 2));
        while (DateTime.now().isBefore(until)) {
          final starts = p.calls.where((x) => x == 'start').length;
          if (starts > 1 && c.status.state == WgState.direct) break;
          await Future<void>.delayed(const Duration(milliseconds: 5));
        }
        expect(c.status.state, WgState.direct); // still failing, still trying
        expect(p.calls.where((x) => x == 'start').length, greaterThan(1));
        p.startError = null;
        final up = await c.changes
            .firstWhere((s) => s.state == WgState.up)
            .timeout(const Duration(seconds: 2));
        expect(up.handshakeVerified, isTrue);
        expect(routes.last.state, WgState.up); // relay link moves over
        expect(c.retryScheduled, isFalse);
        await c.dispose();
      });

      test('stale exit → direct, then back up by itself', () async {
        final c = make(retryBase: const Duration(milliseconds: 10));
        await c.start();
        now += const Duration(minutes: 4).inMilliseconds;
        await c.checkHealth();
        expect(c.status.reason, WgDirectReason.stale);
        expect(c.retryScheduled, isTrue);
        p.handshakeMs = now;
        await c.changes
            .firstWhere((s) => s.state == WgState.up)
            .timeout(const Duration(seconds: 2));
        expect(routes.map((r) => r.state),
            [WgState.up, WgState.direct, WgState.up]);
        await c.dispose();
      });

      test('no retry when direct was chosen: flag off, no config, stop',
          () async {
        enabled = false;
        final a = make(retryBase: const Duration(milliseconds: 1));
        await a.start();
        expect(a.retryScheduled, isFalse);
        enabled = true;
        configJson = null;
        final b = make(retryBase: const Duration(milliseconds: 1));
        await b.start();
        expect(b.retryScheduled, isFalse);
        configJson = jsonEncode(_json());
        p.startError = 'endpoint';
        final c = make();
        await c.start();
        expect(c.retryScheduled, isTrue);
        await c.stop();
        expect(c.retryScheduled, isFalse);
      });

      test('dispose cancels a pending retry', () async {
        p.startError = 'endpoint';
        final c = make(retryBase: const Duration(milliseconds: 5));
        await c.start();
        await c.dispose();
        final n = p.calls.length;
        await Future<void>.delayed(const Duration(milliseconds: 30));
        expect(p.calls.length, n);
      });

      test('recover: tries again now (network change, resume)', () async {
        p.startError = 'endpoint';
        final c = make(); // the backoff timer would wait an hour
        await c.start();
        expect(c.retryScheduled, isTrue);
        p.startError = null;
        expect((await c.recover()).state, WgState.up);
        expect(c.retryScheduled, isFalse);
        expect(routes.last.state, WgState.up);
      });

      test('recover while up checks the exit; while disabled does nothing',
          () async {
        final c = make();
        await c.start();
        now += const Duration(minutes: 4).inMilliseconds;
        expect((await c.recover()).reason, WgDirectReason.stale);
        enabled = false;
        final d = make();
        await d.start();
        final n = p.calls.length;
        expect((await d.recover()).reason, WgDirectReason.disabled);
        expect(p.calls.length, n);
        await c.dispose();
      });
    });

    // An exit can answer a handshake and carry nothing. The relay is asked
    // through the tunnel before the tunnel counts as up, so before the relay
    // link is moved into it.
    group('up once the relay answers through it', () {
      late List<WgSession> asked;
      late Future<bool> Function() answer;

      WgController asking() => WgController(
            engine: p,
            loadConfigJson: () async => configJson,
            keys: WgKeyManager(MemStore()),
            enabled: () => enabled,
            relayTarget: () => target,
            onRouteChanged: routes.add,
            relayAnswers: (s) {
              asked.add(s);
              return answer();
            },
            handshakeTimeout: const Duration(milliseconds: 50),
            answerTimeout: const Duration(milliseconds: 50),
            pollInterval: const Duration(milliseconds: 1),
            retryBase: const Duration(hours: 1),
            retryCap: const Duration(hours: 2),
            nowMs: () => now,
          );

      setUp(() {
        asked = [];
        answer = () async => true;
      });

      Future<void> untilAsked() async {
        while (asked.isEmpty) {
          await Future<void>.delayed(const Duration(milliseconds: 1));
        }
      }

      test('connecting while it is asked, up when it answers', () async {
        final said = Completer<bool>();
        answer = () => said.future;
        final c = asking();
        final attempt = c.start();
        await untilAsked();
        expect(c.status.state, WgState.connecting);
        expect(c.session, isNull);
        expect(routes, isEmpty);
        said.complete(true);
        final s = await attempt;
        expect(s.viaExit, isTrue);
        expect(s.handshakeVerified, isTrue);
        expect(c.session, same(asked.single));
        expect(routes.map((r) => r.state), [WgState.up]);
        await c.dispose();
      });

      for (final (name, says) in <(String, Future<bool> Function())>[
        ('it does not', () async => false),
        ('asking fails', () async => throw const SocketException('x')),
        ('it never says', () => Completer<bool>().future),
      ]) {
        test('$name: direct, the session closed, the route left alone',
            () async {
          answer = says;
          final c = asking();
          final s = await c.start();
          expect(s.reason, WgDirectReason.proxyError);
          expect(s.handshakeVerified, isTrue, reason: 'the exit did answer');
          expect(routes, isEmpty);
          expect(c.session, isNull);
          expect(p.calls, ['load', 'start', 'stop']);
          expect(c.retryScheduled, isTrue);
          await c.dispose();
        });
      }

      test('not asked when the exit itself does not answer', () async {
        p.handshakeMs = 0;
        final c = WgController(
          engine: p,
          loadConfigJson: () async => configJson,
          keys: WgKeyManager(MemStore()),
          enabled: () => enabled,
          relayTarget: () => target,
          relayAnswers: (s) async {
            asked.add(s);
            return true;
          },
          handshakeTimeout: const Duration(milliseconds: 50),
          pollInterval: const Duration(milliseconds: 1),
          retryBase: const Duration(hours: 1),
          nowMs: () => now += 20,
        );
        expect((await c.start()).reason, WgDirectReason.noHandshake);
        expect(asked, isEmpty);
        await c.dispose();
      });

      test('keepalive 0: asked all the same', () async {
        configJson = jsonEncode(_json(over: {'persistentKeepalive': 0}));
        p.handshakeMs = 0;
        answer = () async => false;
        final c = asking();
        expect((await c.start()).reason, WgDirectReason.proxyError);
        answer = () async => true;
        expect((await c.start()).viaExit, isTrue);
        expect(asked, hasLength(2));
        await c.dispose();
      });

      test('turned off while it is asked: stays off, whatever it answers',
          () async {
        final said = Completer<bool>();
        answer = () => said.future;
        final c = asking();
        final attempt = c.start();
        await untilAsked();
        await c.stop();
        expect(c.status.reason, WgDirectReason.stopped);
        said.complete(true);
        await attempt;
        expect(c.status.reason, WgDirectReason.stopped);
        expect(c.session, isNull);
        expect(routes, isEmpty);
        expect(c.retryScheduled, isFalse);
        expect(p.calls, ['load', 'start', 'stop']);
        await c.dispose();
      });

      test(
          'turned off while a new session is asked about: the relay link is '
          'sent back', () async {
        final c = asking();
        await c.start();
        final said = Completer<bool>();
        answer = () => said.future;
        asked.clear();
        final attempt = c.start(); // the session is replaced
        await untilAsked();
        expect(c.status.state, WgState.connecting);
        await c.stop();
        expect(routes.map((r) => r.state), [WgState.up, WgState.direct]);
        said.complete(true);
        await attempt;
        expect(routes, hasLength(2));
        expect(c.status.reason, WgDirectReason.stopped);
        await c.dispose();
      });

      test('a new session after failed relay dials is asked for too', () async {
        final c = asking();
        await c.start();
        answer = () async => false;
        for (var i = 0; i < 3; i++) {
          await c.reportRelayAttempt(ok: false);
        }
        expect(asked, hasLength(2));
        expect(c.status.reason, WgDirectReason.proxyError);
        expect(routes.map((r) => r.state), [WgState.up, WgState.direct]);
        await c.dispose();
      });
    });

    group('start-up wait', () {
      test('returns the first attempt when it finishes in time', () async {
        final s =
            await waitForTunnel(make().start(), const Duration(seconds: 2));
        expect(s!.state, WgState.up);
      });

      test('gives up after the limit; the attempt carries on', () async {
        p.startDelay = const Duration(milliseconds: 100);
        final c = make(startTimeout: const Duration(seconds: 2));
        final sw = Stopwatch()..start();
        final s =
            await waitForTunnel(c.start(), const Duration(milliseconds: 10));
        expect(s, isNull);
        expect(sw.elapsed, lessThan(const Duration(milliseconds: 90)));
        await c.changes
            .firstWhere((s) => s.state == WgState.up)
            .timeout(const Duration(seconds: 2));
        expect(routes.last.state, WgState.up);
      });

      test('never throws', () async {
        expect(
          await waitForTunnel(
              Future<WgStatus>.error(StateError('x')), wgStartupWait),
          isNull,
        );
      });

      test('the default wait is short', () {
        expect(wgStartupWait, lessThanOrEqualTo(const Duration(seconds: 5)));
      });
    });
  });

  group('library override', () {
    const env = {'Z_WGNET_LIB': '/tmp/other/libwgnet.so'};

    test('honoured in debug builds', () {
      expect(defaultWgnetLibrary(environment: env, allowOverride: true),
          '/tmp/other/libwgnet.so');
    });

    test('ignored in release and profile builds', () {
      final lib = defaultWgnetLibrary(environment: env, allowOverride: false);
      expect(lib, isNot('/tmp/other/libwgnet.so'));
      expect(lib, defaultWgnetLibrary(environment: const {}));
    });

    test('this test build is a debug build, so the override is allowed', () {
      expect(kWgLibOverrideAllowed, isTrue);
    });
  });

  group('managed: provisioning and recovery', () {
    final serverKey = base64.encode(List<int>.generate(32, (i) => i + 1));
    late MemStore store;
    late WgKeyManager keys;
    late FakeEngine engine;
    var now = 1000000;
    var registerStatus = 200;
    Object? down;
    var registers = 0;

    Future<WgHttpResult> http(
      String method,
      Uri url, {
      String? body,
      required Duration timeout,
    }) async {
      if (down != null) throw down!;
      if (url.path == '/v1/wg/challenge') return const WgHttpResult(404, '');
      registers++;
      return WgHttpResult(
        registerStatus,
        jsonEncode({
          'address': '10.77.0.9/32',
          'serverPublicKey': serverKey,
          'endpoint': 'exit.example.test:51821',
          'allowedIPs': '10.77.0.1/32',
          'keepalive': 25,
        }),
      );
    }

    WgProvisioner prov() => WgProvisioner(
          keys: keys,
          store: store,
          serverPublicKey: serverKey,
          provisionUrl: 'https://provision.example.test',
          http: http,
          nowMs: () => now,
        );

    WgController controller(WgProvisioner p, {bool retryNoConfig = true}) =>
        WgController(
          engine: engine,
          loadConfigJson: p.loadConfigJson,
          keys: keys,
          enabled: () => true,
          relayTarget: () => (host: 'www.zmessengers.com', port: 443),
          startTimeout: const Duration(milliseconds: 200),
          handshakeTimeout: const Duration(milliseconds: 50),
          pollInterval: const Duration(milliseconds: 1),
          retryBase: const Duration(milliseconds: 10),
          retryCap: const Duration(milliseconds: 40),
          retryNoConfig: retryNoConfig,
          // Ticks forward on every read, so a handshake wait can time out.
          nowMs: () => now += 20,
        );

    setUp(() {
      store = MemStore();
      keys = WgKeyManager(store);
      engine = FakeEngine();
      now = 1000000;
      engine.handshakeMs = now;
      registerStatus = 200;
      down = null;
      registers = 0;
    });

    test('registration needed: first run, after expiry, after invalidate',
        () async {
      final p = prov();
      expect(await p.needsRegistration(), isTrue);
      expect(await p.loadConfigJson(), isNotNull);
      expect(await p.needsRegistration(), isFalse);
      now += const Duration(days: 8).inMilliseconds;
      expect(await p.needsRegistration(), isTrue);
      await p.loadConfigJson();
      expect(await p.needsRegistration(), isFalse);
      await p.invalidate();
      expect(await p.needsRegistration(), isTrue);
    });

    test('start-up waits longer while this device registers', () {
      expect(wgStartupLimitFor(registering: false), wgStartupWait);
      expect(wgStartupLimitFor(registering: true), wgProvisionWait);
      expect(wgProvisionWait, greaterThan(wgStartupWait));
      expect(wgProvisionWait, lessThanOrEqualTo(const Duration(minutes: 1)));
    });

    test('a refused registration drops the older one', () async {
      final p = prov();
      await p.loadConfigJson();
      now += const Duration(days: 8).inMilliseconds;
      registerStatus = 403;
      expect(await p.loadConfigJson(), isNull);
      expect(await p.needsRegistration(), isTrue);
      registerStatus = 200;
      expect(await p.loadConfigJson(), isNotNull);
    });

    test('403 on a stale proof of work: fresh challenge, retried, then ok',
        () async {
      var challenges = 0;
      var posts = 0;
      Future<WgHttpResult> h(
        String method,
        Uri url, {
        String? body,
        required Duration timeout,
      }) async {
        if (url.path == '/v1/wg/challenge') {
          challenges++;
          return WgHttpResult(
              200, jsonEncode({'challenge': 'c$challenges', 'difficulty': 0}));
        }
        posts++;
        if (posts < 3) return const WgHttpResult(403, '');
        return http(method, url, body: body, timeout: timeout);
      }

      final p = WgProvisioner(
        keys: keys,
        store: store,
        serverPublicKey: serverKey,
        provisionUrl: 'https://provision.example.test',
        http: h,
        nowMs: () => now,
      );
      expect(await p.loadConfigJson(), isNotNull);
      expect(challenges, 3);
      expect(posts, 3);
    });

    test('403 every time: gives up after the retries, as a refusal', () async {
      final p = prov();
      await p.loadConfigJson();
      now += const Duration(days: 8).inMilliseconds;
      var posts = 0;
      final q = WgProvisioner(
        keys: keys,
        store: store,
        serverPublicKey: serverKey,
        provisionUrl: 'https://provision.example.test',
        http: (m, u, {body, required timeout}) async {
          if (u.path == '/v1/wg/challenge') return const WgHttpResult(404, '');
          posts++;
          return const WgHttpResult(403, '');
        },
        nowMs: () => now,
      );
      expect(await q.loadConfigJson(), isNull);
      expect(posts, kWgRegisterRetries + 1);
      expect(await q.needsRegistration(), isTrue);
    });

    test('other 4xx: one attempt, key refused and cache dropped', () async {
      final p = prov();
      await p.loadConfigJson();
      now += const Duration(days: 8).inMilliseconds;
      registerStatus = 400;
      final before = registers;
      expect(await p.loadConfigJson(), isNull);
      expect(registers, before + 1);
      expect(await p.needsRegistration(), isTrue);
    });

    test('rate limited or unreachable: the older registration is kept',
        () async {
      final p = prov();
      await p.loadConfigJson();
      now += const Duration(days: 8).inMilliseconds;
      registerStatus = 429;
      expect(await p.loadConfigJson(), isNotNull);
      registerStatus = 200;
      down = const SocketException('down');
      expect(await p.loadConfigJson(), isNotNull);
    });

    test('first-run provisioning fails: retried while running, then up',
        () async {
      down = const SocketException('down');
      final c = controller(prov());
      expect((await c.start()).reason, WgDirectReason.noConfig);
      expect(c.retryScheduled, isTrue);
      down = null;
      await c.changes
          .firstWhere((s) => s.state == WgState.up)
          .timeout(const Duration(seconds: 2));
      expect(registers, greaterThanOrEqualTo(1));
      await c.dispose();
    });

    test('recover() also retries a missing config when allowed', () async {
      down = const SocketException('down');
      final c = controller(prov());
      await c.start();
      down = null;
      expect((await c.recover()).state, WgState.up);
      await c.dispose();
    });

    test('a typed-in (developer) config missing is not retried', () async {
      down = const SocketException('down');
      final c = controller(prov(), retryNoConfig: false);
      expect((await c.start()).reason, WgDirectReason.noConfig);
      expect(c.retryScheduled, isFalse);
      expect((await c.recover()).reason, WgDirectReason.noConfig);
    });

    test('stale config: no handshake twice, dropped, registers again',
        () async {
      final p = prov();
      final c = controller(p);
      expect((await c.start()).state, WgState.up);
      expect(registers, 1);
      engine.handshakeMs = 0;
      var misses = 0;
      final sub = c.changes.listen((s) {
        if (s.state == WgState.direct &&
            s.reason == WgDirectReason.noHandshake) {
          misses++;
          unawaited(p.noteHandshake(ok: false));
        }
      });
      await c.start(); // no handshake; the backoff retries by itself
      final deadline = DateTime.now().add(const Duration(seconds: 2));
      while (!await p.needsRegistration()) {
        if (DateTime.now().isAfter(deadline)) fail('never dropped');
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
      expect(misses, greaterThanOrEqualTo(WgProvisioner.missedHandshakeLimit));
      engine.handshakeMs = now;
      await c.changes
          .firstWhere((s) => s.state == WgState.up)
          .timeout(const Duration(seconds: 2));
      expect(registers, 2);
      await sub.cancel();
      await c.dispose();
    });
  });

  group('transport start-up hold', () {
    late Transport t;
    late List<LinkStatus> seen;

    setUp(() async {
      t = Transport(
        identity: await ZIdentity.generate(),
        serverUrl: 'ws://127.0.0.1:1',
      );
      seen = [];
      t.addListener(() => seen.add(t.status));
    });

    tearDown(() => t.stop());

    test('no dial while held, even when nudged; dials once released', () async {
      final gate = Completer<void>();
      t.holdUntil(gate.future);
      t.start();
      t.nudge();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(t.isHeld, isTrue);
      expect(seen, isNot(contains(LinkStatus.connecting)));
      gate.complete();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(t.isHeld, isFalse);
      expect(seen, contains(LinkStatus.connecting));
    });

    test('a hold that fails still lets the dial go ahead', () async {
      final gate = Completer<void>();
      t.holdUntil(gate.future);
      t.start();
      gate.completeError(StateError('tunnel'));
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(t.isHeld, isFalse);
      expect(seen, contains(LinkStatus.connecting));
    });

    test('released before start: nothing is dialled until start', () async {
      t.holdUntil(Future<void>.value());
      await Future<void>.delayed(const Duration(milliseconds: 20));
      expect(t.isRunning, isFalse);
      expect(seen, isEmpty);
      t.start();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(seen, contains(LinkStatus.connecting));
    });

    test('a newer hold replaces an older one', () async {
      final first = Completer<void>();
      final second = Completer<void>();
      t.holdUntil(first.future);
      t.holdUntil(second.future);
      t.start();
      first.complete();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(t.isHeld, isTrue);
      expect(seen, isNot(contains(LinkStatus.connecting)));
      second.complete();
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(seen, contains(LinkStatus.connecting));
    });
  });
}
