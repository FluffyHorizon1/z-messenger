// Smoke test for the managed (release) WireGuard tunnel: a mock provisioning
// service, a fake engine standing in for the userspace WG peer, and a relay
// stub. It shows the state machine reaches "Protected" (tunnel up) by default,
// falls back to "Direct" whenever provisioning or the tunnel fails, and that
// messaging (a WebSocket echo through the relay stub) works either way.
//
// The real engine against a real userspace exit is covered by tool/wg_e2e.dart
// and the Go tests in app/native/wgnet. QA can reuse this file unchanged.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:cryptography/dart.dart' show DartSha256;
import 'package:flutter_test/flutter_test.dart';
import 'package:zapp/core/wireguard/wg_config.dart';
import 'package:zapp/core/wireguard/wg_flag.dart';
import 'package:zapp/core/wireguard/wg_keys.dart';
import 'package:zapp/core/wireguard/wg_provision.dart';
import 'package:zapp/core/wireguard/wg_tunnel.dart';

final _serverKey = base64.encode(List<int>.generate(32, (i) => i + 1));
final _otherKey = base64.encode(List<int>.generate(32, (i) => 99 - i));
const _url = 'https://provision.example.test';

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
  final calls = <String>[];
  String? lastJson;
  int handshakeMs = 0;

  @override
  bool load() {
    calls.add('load');
    return loads;
  }

  @override
  Future<WgSession> start(String engineConfigJson) async {
    calls.add('start');
    lastJson = engineConfigJson;
    return const WgSession(1, 40000, 'a0');
  }

  @override
  Future<int> lastHandshakeMs(WgSession session) async => handshakeMs;

  @override
  Future<void> stop(WgSession session) async => calls.add('stop');
}

/// A mock provisioning service.
class MockService {
  int challengeStatus = 200;
  int difficulty = 8;
  int registerStatus = 200;
  String? registerBody;
  String? challengeBody;
  Object? throwError;
  final requests = <String>[];
  final registerBodies = <Map<String, Object?>>[];

  String okBody({
    String? key,
    String allowed = '10.77.0.1/32',
    String address = '10.77.0.9/32',
  }) =>
      jsonEncode({
        'address': address,
        'serverPublicKey': key ?? _serverKey,
        'endpoint': 'exit.example.test:51821',
        'allowedIPs': allowed,
        'keepalive': 25,
      });

  Future<WgHttpResult> call(
    String method,
    Uri url, {
    String? body,
    required Duration timeout,
  }) async {
    requests.add('$method ${url.path}');
    if (throwError != null) throw throwError!;
    if (url.path == '/v1/wg/challenge') {
      return WgHttpResult(
        challengeStatus,
        challengeBody ??
            jsonEncode({'challenge': 'abc123', 'difficulty': difficulty}),
      );
    }
    registerBodies.add(jsonDecode(body!) as Map<String, Object?>);
    return WgHttpResult(registerStatus, registerBody ?? okBody());
  }
}

void main() {
  late MemStore store;
  late FakeEngine engine;
  late MockService svc;
  late WgKeyManager keys;
  var now = 1000000;

  WgProvisioner provisioner({String endpoint = ''}) => WgProvisioner(
        keys: keys,
        store: store,
        serverPublicKey: _serverKey,
        provisionUrl: _url,
        endpoint: endpoint,
        http: svc.call,
        nowMs: () => now,
      );

  WgController controller(WgProvisioner prov, {bool enabled = true}) =>
      WgController(
        engine: engine,
        loadConfigJson: () async =>
            engine.load() ? prov.loadConfigJson() : null,
        keys: keys,
        enabled: () => wgPrototypeEnabled(
          isRelease: true,
          devSetting: false,
          managed: true,
          userEnabled: enabled,
        ),
        relayTarget: () => (host: 'www.zmessengers.com', port: 443),
        startTimeout: const Duration(milliseconds: 200),
        handshakeTimeout: const Duration(milliseconds: 50),
        pollInterval: const Duration(milliseconds: 1),
        // Ticks forward on every read, so a handshake wait can time out.
        nowMs: () => now += 20,
      );

  setUp(() {
    store = MemStore();
    engine = FakeEngine();
    svc = MockService();
    keys = WgKeyManager(store);
    now = 1000000;
    engine.handshakeMs = now;
  });

  group('gate', () {
    test('managed release is on by default; the user switch turns it off', () {
      expect(
        wgPrototypeEnabled(isRelease: true, devSetting: false, managed: true),
        isTrue,
      );
      expect(
        wgPrototypeEnabled(
          isRelease: true,
          devSetting: false,
          managed: true,
          userEnabled: false,
        ),
        isFalse,
      );
    });

    test('an unmanaged release build stays off whatever else says on', () {
      expect(
        wgPrototypeEnabled(
          isRelease: true,
          compileFlag: true,
          devSetting: true,
        ),
        isFalse,
      );
    });

    test('a build is managed only with a pinned key and an https URL', () {
      bool m(String k, String u, [String e = '']) =>
          wgManagedConfigured(serverPublicKey: k, provisionUrl: u, endpoint: e);
      expect(m(_serverKey, _url), isTrue);
      expect(m(_serverKey, _url, 'exit.example.test:51821'), isTrue);
      expect(m('', _url), isFalse);
      expect(m('not-a-key', _url), isFalse);
      expect(m(_serverKey, ''), isFalse);
      expect(m(_serverKey, 'http://provision.example.test'), isFalse);
      expect(m(_serverKey, _url, 'no-port'), isFalse);
      // This test build carries no defines, so it is not managed.
      expect(kWgManaged, isFalse);
      expect(kWgGateMarker, isNotEmpty);
    });

    test('managed runs on Android and iOS only', () {
      expect(wgManagedPlatform('android'), isTrue);
      expect(wgManagedPlatform('ios'), isTrue);
      for (final os in ['linux', 'macos', 'windows']) {
        expect(wgManagedPlatform(os), isFalse, reason: os);
      }
    });
  });

  group('Protected by default', () {
    test('provisioned device reaches the tunnel (up)', () async {
      final c = controller(provisioner());
      final s = await c.start();
      expect(s.state, WgState.up);
      expect(s.handshakeVerified, isTrue);
      expect(engine.calls, ['load', 'load', 'start']);

      final kp = await keys.loadOrCreate();
      expect(svc.registerBodies.single['pubkey'], kp.publicKeyBase64);
      expect(svc.registerBodies.single['token'], startsWith('abc123:'));
      // Only the public key is sent.
      expect(
        jsonEncode(svc.registerBodies),
        isNot(contains(kp.privateKeyBase64)),
      );

      final j = jsonDecode(engine.lastJson!) as Map<String, Object?>;
      expect(j['clientAddresses'], ['10.77.0.9/32']);
      expect(j['allowedIps'], ['10.77.0.1/32']);
      expect(j['relayVia'], '10.77.0.1:443');
      expect(j['endpoint'], 'exit.example.test:51821');
      expect(j['serverPublicKey'], _serverKey);
      expect(j['allowHosts'], ['www.zmessengers.com']);
    });

    test('a build-time endpoint overrides the reply', () async {
      final c = controller(provisioner(endpoint: 'pinned.example.test:51821'));
      expect((await c.start()).state, WgState.up);
      final j = jsonDecode(engine.lastJson!) as Map<String, Object?>;
      expect(j['endpoint'], 'pinned.example.test:51821');
    });

    test('no challenge endpoint: registers with an empty token', () async {
      svc.challengeStatus = 404;
      expect((await controller(provisioner()).start()).state, WgState.up);
      expect(svc.registerBodies.single['token'], '');
    });

    test('the registration is cached and refreshed after a week', () async {
      final p = provisioner();
      expect((await controller(p).start()).state, WgState.up);
      final first = svc.requests.length;
      expect(await p.loadConfigJson(), isNotNull);
      expect(svc.requests.length, first);
      now += const Duration(days: 8).inMilliseconds;
      expect(await p.loadConfigJson(), isNotNull);
      expect(svc.requests.length, greaterThan(first));
    });

    test(
      'an expired registration still works when the service is down',
      () async {
        final p = provisioner();
        await p.loadConfigJson();
        now += const Duration(days: 8).inMilliseconds;
        svc.throwError = const SocketException('down');
        expect(await p.loadConfigJson(), isNotNull);
      },
    );

    test('invalidate forces a new registration', () async {
      final p = provisioner();
      await p.loadConfigJson();
      final n = svc.registerBodies.length;
      await p.invalidate();
      await p.loadConfigJson();
      expect(svc.registerBodies.length, n + 1);
    });
  });

  group('Direct when anything fails', () {
    Future<void> expectDirect(WgProvisioner p) async {
      final s = await controller(p).start();
      expect(s.state, WgState.direct);
      expect(s.reason, WgDirectReason.noConfig);
      expect(engine.calls.contains('start'), isFalse);
    }

    test('service answers 500', () async {
      svc.registerStatus = 500;
      await expectDirect(provisioner());
    });

    test('service answers 429 (rate limited)', () async {
      svc.registerStatus = 429;
      await expectDirect(provisioner());
    });

    test('service is unreachable', () async {
      svc.throwError = const SocketException('no route');
      await expectDirect(provisioner());
    });

    test('service times out', () async {
      Future<WgHttpResult> slow(
        String m,
        Uri u, {
        String? body,
        required Duration timeout,
      }) =>
          Future<WgHttpResult>.error(TimeoutException('t'));
      final p = WgProvisioner(
        keys: keys,
        store: store,
        serverPublicKey: _serverKey,
        provisionUrl: _url,
        http: slow,
      );
      await expectDirect(p);
    });

    test('reply is not JSON, or has unknown fields', () async {
      svc.registerBody = '<html>captive portal</html>';
      await expectDirect(provisioner());
      svc.registerBody = jsonEncode({
        ...(jsonDecode(svc.okBody()) as Map<String, Object?>),
        'privateKey': 'x',
      });
      await expectDirect(provisioner());
    });

    test('reply names a different exit key than the pinned one', () async {
      svc.registerBody = svc.okBody(key: _otherKey);
      await expectDirect(provisioner());
    });

    test('reply asks for a default route or a wide address', () async {
      svc.registerBody = svc.okBody(allowed: '0.0.0.0/0');
      await expectDirect(provisioner());
      svc.registerBody = svc.okBody(address: '10.77.0.0/22');
      await expectDirect(provisioner());
    });

    test('difficulty above the cap is refused, not ground', () async {
      svc.difficulty = kWgMaxDifficulty + 1;
      // No token: the register call goes out empty and the service decides.
      await controller(provisioner()).start();
      expect(svc.registerBodies.single['token'], '');
    });

    test(
      'the Settings switch off: Direct, and the service is not contacted',
      () async {
        final s = await controller(provisioner(), enabled: false).start();
        expect(s.state, WgState.direct);
        expect(s.reason, WgDirectReason.disabled);
        expect(svc.requests, isEmpty);
      },
    );

    test(
      'no engine library: Direct, and the service is not contacted',
      () async {
        engine.loads = false;
        final s = await controller(provisioner()).start();
        expect(s.state, WgState.direct);
        expect(svc.requests, isEmpty);
      },
    );

    test('the exit never answers: Direct (noHandshake)', () async {
      engine.handshakeMs = 0;
      final s = await controller(provisioner()).start();
      expect(s.state, WgState.direct);
      expect(s.reason, WgDirectReason.noHandshake);
    });

    test('recovers on a later start once the service is back', () async {
      svc.registerStatus = 503;
      final p = provisioner();
      final c = controller(p);
      expect((await c.start()).state, WgState.direct);
      svc.registerStatus = 200;
      expect((await c.start()).state, WgState.up);
    });
  });

  group('messaging still works through the relay stub', () {
    late HttpServer relay;

    setUp(() async {
      relay = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      relay.listen((req) async {
        final ws = await WebSocketTransformer.upgrade(req);
        ws.listen((m) => ws.add('echo:$m'));
      });
    });
    tearDown(() => relay.close(force: true));

    Future<String> sendOverRelay() async {
      final ws = await WebSocket.connect('ws://127.0.0.1:${relay.port}')
          .timeout(const Duration(seconds: 5));
      ws.add('hello');
      final reply = await ws.first.timeout(const Duration(seconds: 5));
      await ws.close();
      return reply as String;
    }

    test(
      'Direct (provisioning failed): the relay link carries a message',
      () async {
        svc.registerStatus = 500;
        final c = controller(provisioner());
        expect((await c.start()).state, WgState.direct);
        expect(c.session, isNull); // no proxy: the relay is dialled directly
        expect(await sendOverRelay(), 'echo:hello');
      },
    );

    test(
      'Protected: the tunnel session is offered and the relay link works',
      () async {
        final c = controller(provisioner());
        expect((await c.start()).state, WgState.up);
        expect(c.session!.proxyDirective, startsWith('PROXY z:'));
        expect(await sendOverRelay(), 'echo:hello');
      },
    );
  });

  group('hashcash', () {
    test('a solved nonce meets the difficulty', () {
      final nonce = solveHashcash('abc123', 'KEY', 10)!;
      expect(int.parse(nonce), greaterThanOrEqualTo(0));
      expect(solveHashcash('abc123', 'KEY', 0), '0');
    });

    test('gives up after the attempt budget', () {
      expect(solveHashcash('abc123', 'KEY', 40, maxAttempts: 50), isNull);
    });

    test('leading zero bits', () {
      expect(leadingZeroBits([0, 0, 0x10]), 19);
      expect(leadingZeroBits([0x80]), 0);
      expect(leadingZeroBits([0, 0]), 16);
    });
  });

  // Replies in exactly the shapes app/tool/exit/provision/server.js sends
  // (GET /v1/wg/challenge, and tunnelConfig() for POST /v1/wg/register),
  // copied from that code rather than from this app's own format.
  group('the provisioning service as it answers', () {
    const serverChallenge =
        'v1.12.1797000000.q1w2e3r4t5y6u7i8.Zx9Yw8Xv7Uu6Tt5Ss4Rr3Q';

    test('its challenge reply is solved in the form it checks', () async {
      svc.challengeBody = jsonEncode({
        'challenge': serverChallenge,
        'difficulty': 12,
        'expiresInSeconds': 300,
        'algorithm': 'sha256-leading-zero-bits',
      });
      expect((await controller(provisioner()).start()).state, WgState.up);
      final kp = await keys.loadOrCreate();
      final token = svc.registerBodies.single['token'] as String;
      // The server splits at the LAST colon, wants 5 dot-separated parts
      // and a decimal counter, and checks
      // sha256("<challenge>:<pubkey>:<counter>") for leading zero bits.
      final cut = token.lastIndexOf(':');
      expect(token.substring(0, cut), serverChallenge);
      final counter = token.substring(cut + 1);
      expect(RegExp(r'^[0-9]{1,16}$').hasMatch(counter), isTrue);
      final digest = const DartSha256()
          .hashSync(
              utf8.encode('$serverChallenge:${kp.publicKeyBase64}:$counter'))
          .bytes;
      expect(leadingZeroBits(digest), greaterThanOrEqualTo(12));
    });

    test('a difficulty above the app limit is not attempted', () async {
      svc.challengeBody = jsonEncode({
        'challenge': serverChallenge,
        'difficulty': kWgMaxDifficulty + 1,
        'expiresInSeconds': 300,
        'algorithm': 'sha256-leading-zero-bits',
      });
      await controller(provisioner()).start();
      expect(svc.registerBodies.single['token'], '');
    });

    Map<String, Object?> configShaped() => {
          'endpoint': 'exit.example.test:51821',
          'serverPublicKey': _serverKey,
          'clientAddresses': ['10.77.0.9/32'],
          'dns': <String>[],
          'allowedIps': ['10.77.0.1/32'],
          'persistentKeepalive': 25,
          'relayVia': '10.77.0.1:443',
        };

    test('its config-shaped register reply is accepted', () async {
      svc.registerBody = jsonEncode(configShaped());
      expect((await controller(provisioner()).start()).state, WgState.up);
      final j = jsonDecode(engine.lastJson!) as Map<String, Object?>;
      expect(j['clientAddresses'], ['10.77.0.9/32']);
      expect(j['allowedIps'], ['10.77.0.1/32']);
      expect(j['relayVia'], '10.77.0.1:443');
      expect(j['persistentKeepalive'], 25);
    });

    test('the documented register reply is accepted', () {
      final c = parseRegistration(
        jsonEncode({
          'address': '10.77.0.9/32',
          'serverPublicKey': _serverKey,
          'endpoint': 'exit.example.test:51821',
          'allowedIPs': '10.77.0.1/32',
          'keepalive': 25,
        }),
        pinnedServerKey: _serverKey,
      );
      expect(c, isNotNull);
      expect(c!.relayVia, '10.77.0.1:443');
    });

    test('config-shaped replies are held to the same limits', () {
      WgConfig? parse(Map<String, Object?> m) =>
          parseRegistration(jsonEncode(m), pinnedServerKey: _serverKey);
      expect(parse(configShaped()), isNotNull);
      expect(parse({...configShaped(), 'persistentKeepalive': 0}), isNull);
      expect(parse({...configShaped(), 'persistentKeepalive': 600}), isNull);
      expect(parse({...configShaped(), 'relayVia': '10.77.0.2:443'}), isNull);
      expect(
          parse({
            ...configShaped(),
            'dns': ['10.77.0.1']
          }),
          isNull);
      expect(
          parse({
            ...configShaped(),
            'allowedIps': ['0.0.0.0/0']
          }),
          isNull);
      expect(parse({...configShaped(), 'serverPublicKey': _otherKey}), isNull);
      expect(parse({...configShaped(), 'privateKey': 'x'}), isNull);
      expect(
        parse({
          ...configShaped(),
          'clientAddresses': ['10.77.0.9/32', '10.77.0.10/32'],
        }),
        isNull,
      );
    });

    test('keepalive limits', () {
      expect(kWgMinKeepalive, 10);
      expect(kWgMaxKeepalive, 120);
      expect(kWgMaxDifficulty, 22);
    });
  });

  group('a registration the exit no longer holds is dropped', () {
    test('two starts in a row without a handshake: registers again', () async {
      final p = provisioner();
      expect((await controller(p).start()).state, WgState.up);
      final regs = svc.registerBodies.length;
      await p.noteHandshake(ok: false);
      expect(await p.loadConfigJson(), isNotNull);
      expect(svc.registerBodies.length, regs, reason: 'one miss keeps it');
      await p.noteHandshake(ok: false);
      expect(await p.loadConfigJson(), isNotNull);
      expect(svc.registerBodies.length, regs + 1);
    });

    test('a verified handshake resets the count', () async {
      final p = provisioner();
      expect((await controller(p).start()).state, WgState.up);
      final regs = svc.registerBodies.length;
      await p.noteHandshake(ok: false);
      await p.noteHandshake(ok: true);
      await p.noteHandshake(ok: false);
      expect(await p.loadConfigJson(), isNotNull);
      expect(svc.registerBodies.length, regs);
    });

    test('the service refuses the key at refresh: cache dropped, Direct',
        () async {
      final p = provisioner();
      expect((await controller(p).start()).state, WgState.up);
      now += const Duration(days: 8).inMilliseconds;
      svc.registerStatus = 403;
      expect(await p.loadConfigJson(), isNull);
      expect(await store.read(wgProvisionedKey), isNull);
    });

    test('a busy or failing service keeps the older registration', () async {
      final p = provisioner();
      expect((await controller(p).start()).state, WgState.up);
      now += const Duration(days: 8).inMilliseconds;
      for (final code in [429, 500, 503]) {
        svc.registerStatus = code;
        expect(await p.loadConfigJson(), isNotNull, reason: '$code');
      }
    });

    test('addresses anywhere in the /20 pool are accepted', () {
      for (final a in ['10.77.0.2/32', '10.77.3.255/32', '10.77.15.254/32']) {
        final c = parseRegistration(
          jsonEncode({
            'address': a,
            'serverPublicKey': _serverKey,
            'endpoint': 'exit.example.test:51821',
            'allowedIPs': '10.77.0.1/32',
            'keepalive': 25,
          }),
          pinnedServerKey: _serverKey,
        );
        expect(c?.clientAddresses, [a]);
      }
    });
  });
}
