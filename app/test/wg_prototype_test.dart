// WireGuard exit prototype: config parsing and validation, the feature
// flag, the bring-up state machine and its direct fallback, and the
// independence of the WG keypair from the Z identity.
//
// Uses only lib/core/wireguard/{wg_config,wg_flag,wg_keys,wg_tunnel}.dart,
// which are pure Dart, so the platform is a fake rather than a channel.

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

class FakePlatform implements WgPlatform {
  bool supported = true;
  bool consent = true;
  Duration upDelay = Duration.zero;
  Object? upError;
  int handshakeMs = 0;
  int handshakeAfterPolls = 1;
  int polls = 0;
  final calls = <String>[];
  String? lastConfig;

  @override
  Future<bool> isSupported() async {
    calls.add('supported');
    return supported;
  }

  @override
  Future<bool> prepare() async {
    calls.add('prepare');
    return consent;
  }

  @override
  Future<void> up(String wgQuick) async {
    calls.add('up');
    lastConfig = wgQuick;
    await Future<void>.delayed(upDelay);
    if (upError != null) throw upError!;
  }

  @override
  Future<void> down() async => calls.add('down');

  @override
  Future<int?> lastHandshakeMs() async {
    polls++;
    return polls >= handshakeAfterPolls ? handshakeMs : 0;
  }
}

void main() {
  group('WgConfig', () {
    test('parses a full config and renders wg-quick scoped to Z', () {
      final c = WgConfig.parse(jsonEncode(_json()));
      expect(c.endpoint, '192.168.1.10:51820');
      final text = c.toWgQuick(clientPrivateKey: _priv);
      expect(text, contains('[Interface]'));
      expect(text, contains('PrivateKey = $_priv'));
      expect(text, contains('Address = 10.66.0.2/32'));
      expect(text, contains('DNS = 10.66.0.1'));
      expect(text, contains('IncludedApplications = com.zmessenger.www'));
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
      'address not cidr': {'clientAddresses': ['10.66.0.2']},
      'v4 prefix 33': {'clientAddresses': ['10.66.0.2/33']},
      'octet 256': {'allowedIps': ['256.0.0.0/8']},
      'dns name': {'dns': ['dns.example']},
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

    test('keepalive 0 omits the line; no apps omits the scope', () {
      final c = WgConfig.fromJson(_json(over: {'persistentKeepalive': 0}));
      final t = c.toWgQuick(clientPrivateKey: _priv, includedApplications: []);
      expect(t, isNot(contains('PersistentKeepalive')));
      expect(t, isNot(contains('IncludedApplications')));
    });
  });

  group('flag', () {
    test('release forces it off whatever else says on', () {
      expect(
        wgPrototypeEnabled(isRelease: true, compileFlag: true, devSetting: true),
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
        wgPrototypeEnabled(isRelease: false, compileFlag: true, devSetting: false),
        isTrue,
      );
      expect(
        wgPrototypeEnabled(isRelease: false, compileFlag: false, devSetting: true),
        isTrue,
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
      final idBytes = [id.edSeed, id.xSeed, id.edPub, id.xPub]
          .map(base64.encode)
          .toSet();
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
    late FakePlatform p;
    late List<WgStatus> routes;
    String? configJson;
    var enabled = true;
    var now = 0;

    WgController make({
      Duration upTimeout = const Duration(milliseconds: 200),
      Duration handshakeTimeout = const Duration(milliseconds: 50),
    }) =>
        WgController(
          platform: p,
          loadConfigJson: () async => configJson,
          keys: WgKeyManager(MemStore()),
          enabled: () => enabled,
          onRouteChanged: routes.add,
          upTimeout: upTimeout,
          handshakeTimeout: handshakeTimeout,
          pollInterval: const Duration(milliseconds: 1),
          staleAfter: const Duration(minutes: 3),
          nowMs: () => now,
        );

    setUp(() {
      p = FakePlatform();
      routes = [];
      configJson = jsonEncode(_json());
      enabled = true;
      now = 1000000;
      p.handshakeMs = now;
    });

    test('happy path: consent, up with Z-only config, handshake → up',
        () async {
      final c = make();
      final s = await c.start();
      expect(s.state, WgState.up);
      expect(s.handshakeVerified, isTrue);
      expect(p.calls, ['supported', 'prepare', 'up']);
      expect(p.lastConfig, contains('IncludedApplications = com.zmessenger.www'));
      expect(routes.map((r) => r.state), [WgState.up]);
    });

    test('flag off → direct(disabled), platform never touched', () async {
      enabled = false;
      final s = await make().start();
      expect(s.state, WgState.direct);
      expect(s.reason, WgDirectReason.disabled);
      expect(p.calls, isEmpty);
      expect(routes, isEmpty);
    });

    test('desktop stub → direct(unsupported)', () async {
      final c = WgController(
        platform: const UnsupportedWgPlatform(),
        loadConfigJson: () async => configJson,
        keys: WgKeyManager(MemStore()),
        enabled: () => true,
      );
      final s = await c.start();
      expect(s.reason, WgDirectReason.unsupported);
    });

    test('no config → direct(noConfig)', () async {
      configJson = null;
      expect((await make().start()).reason, WgDirectReason.noConfig);
      configJson = '  ';
      expect((await make().start()).reason, WgDirectReason.noConfig);
    });

    test('bad config → direct(badConfig), no consent asked', () async {
      configJson = '{"endpoint":"x"}';
      final s = await make().start();
      expect(s.reason, WgDirectReason.badConfig);
      expect(p.calls, ['supported']);
    });

    test('consent denied → direct(consentDenied), never brought up',
        () async {
      p.consent = false;
      final s = await make().start();
      expect(s.reason, WgDirectReason.consentDenied);
      expect(p.calls, isNot(contains('up')));
    });

    test('bring-up timeout → down, direct(timeout)', () async {
      p.upDelay = const Duration(milliseconds: 500);
      final s = await make(upTimeout: const Duration(milliseconds: 20)).start();
      expect(s.reason, WgDirectReason.timeout);
      expect(p.calls.last, 'down');
    });

    test('no handshake in time → down, direct(noHandshake)', () async {
      p.handshakeMs = 0;
      var t = now;
      final c = WgController(
        platform: p,
        loadConfigJson: () async => configJson,
        keys: WgKeyManager(MemStore()),
        enabled: () => true,
        handshakeTimeout: const Duration(milliseconds: 50),
        pollInterval: const Duration(milliseconds: 1),
        nowMs: () => t += 5,
      );
      final s = await c.start();
      expect(s.reason, WgDirectReason.noHandshake);
      expect(p.calls.last, 'down');
    });

    test('platform error → down, direct(platformError), never throws',
        () async {
      p.upError = StateError('backend exploded');
      final s = await make().start();
      expect(s.reason, WgDirectReason.platformError);
      expect(p.calls.last, 'down');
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
      expect(routes.map((r) => r.state), [WgState.up, WgState.direct]);
    });

    test('fresh handshake while up → stays up', () async {
      final c = make();
      await c.start();
      now += 1000;
      p.handshakeMs = now;
      expect((await c.checkHealth()).state, WgState.up);
    });

    test('concurrent starts share one attempt', () async {
      final c = make();
      final a = c.start();
      final b = c.start();
      expect(identical(a, b), isTrue);
      await a;
      expect(p.calls.where((x) => x == 'up'), hasLength(1));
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
      p.consent = false;
      expect((await make().start()).summary, contains('consentDenied'));
    });
  });
}
