// WireGuard exit prototype: config parsing and validation, the feature
// flag, the bring-up state machine and its direct fallback, and the
// independence of the WG keypair from the Z identity.
//
// Uses only lib/core/wireguard/{wg_config,wg_flag,wg_keys,wg_tunnel}.dart,
// which are pure Dart, so the native engine is a fake. The engine itself
// is tested in Go (app/native/wgnet) and end to end by tool/wg_e2e.dart.

import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/wireguard/wg_config.dart';
import 'package:zapp/core/wireguard/wg_flag.dart';
import 'package:zapp/core/wireguard/wg_keys.dart';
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
  });
}
