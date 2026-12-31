// End-to-end check of the in-app WireGuard exit on a desktop host, with no
// root and no TUN. Pure Dart + the engine library. Steps (from app/):
//
//   dart run tool/wg_dev_peer.dart --out /tmp/zwg --endpoint 127.0.0.1:51830 \
//       --dns 10.66.0.1 --lan
//   (cd native/wgnet && ./build_host.sh /tmp/zwg/lib)
//   (cd native/wgnet && go run ./cmd/devexit \
//       -conf /tmp/zwg/server/wg_confs/wg0.conf -ca /tmp/zwg/relay-ca.pem) &
//   dart run tool/wg_e2e.dart --dir /tmp/zwg --lib /tmp/zwg/lib/libwgnet.so
//
// It drives the real WgController + FFI engine against the userspace test
// exit, opens a TLS WebSocket to the test relay (relay.test) through the
// engine's proxy, and checks that other destinations and a wrong proxy
// token are refused, that a dead exit falls back to direct, and that one
// which answers but carries nothing never counts as up.
// Private keys are read from files and never printed.

import 'dart:convert';
import 'dart:io';

import 'package:zapp/core/wireguard/wg_config.dart';
import 'package:zapp/core/wireguard/wg_ffi.dart';
import 'package:zapp/core/wireguard/wg_keys.dart';
import 'package:zapp/core/wireguard/wg_tunnel.dart';

class _Store implements WgSecretStore {
  final m = <String, String>{};
  @override
  Future<String?> read(String key) async => m[key];
  @override
  Future<void> write(String key, String value) async => m[key] = value;
  @override
  Future<void> delete(String key) async => m.remove(key);
}

var failures = 0;
void check(bool ok, String what) {
  stdout.writeln('${ok ? 'PASS' : 'FAIL'}: $what');
  if (!ok) failures++;
}

HttpClient viaProxy(SecurityContext ctx, String directive) =>
    HttpClient(context: ctx)
      ..connectionTimeout = const Duration(seconds: 10)
      ..findProxy = (_) => directive;

Future<String?> wsEcho(HttpClient c, String url) async {
  try {
    final ws = await WebSocket.connect(url, customClient: c)
        .timeout(const Duration(seconds: 15));
    ws.add('hello relay');
    final reply = await ws.first.timeout(const Duration(seconds: 10));
    await ws.close();
    return reply as String;
  } catch (e) {
    if (Platform.environment['WG_E2E_VERBOSE'] == '1') stderr.writeln('  ($e)');
    return null;
  }
}

Future<void> main(List<String> args) async {
  String arg(String n, String d) {
    final i = args.indexOf(n);
    return i >= 0 && i + 1 < args.length ? args[i + 1] : d;
  }

  final dir = arg('--dir', '/tmp/zwg');
  final lib = arg('--lib', '$dir/lib/libwgnet.so');
  final relay = arg('--relay', 'relay.test');

  final clientJson = File('$dir/client.json').readAsStringSync();
  final priv = File('$dir/client-test.conf')
      .readAsLinesSync()
      .firstWhere((l) => l.startsWith('PrivateKey'))
      .split('=')
      .skip(1)
      .join('=')
      .trim();
  final store = _Store()..m[wgPrivateKeyName] = priv;
  final ctx = SecurityContext(withTrustedRoots: false)
    ..setTrustedCertificates('$dir/relay-ca.pem');

  final engine = FfiWgEngine(libraryPath: lib);
  check(engine.load(), 'engine library loads over dart:ffi');

  final controller = WgController(
    engine: engine,
    loadConfigJson: () async => clientJson,
    keys: WgKeyManager(store),
    enabled: () => true,
    relayTarget: () => relayTargetFor('wss://$relay'),
  );
  final s = await controller.start();
  check(s.state == WgState.up && s.handshakeVerified,
      'tunnel up with a handshake (${s.summary})');
  final session = controller.session!;

  final echo =
      await wsEcho(viaProxy(ctx, session.proxyDirective), 'wss://$relay/');
  check(echo == 'hello relay',
      'TLS WebSocket to $relay through the in-app tunnel echoes');

  final direct = await wsEcho(HttpClient(context: ctx), 'wss://$relay/');
  check(direct == null, '$relay is unreachable without the tunnel');

  final other =
      await wsEcho(viaProxy(ctx, session.proxyDirective), 'wss://other.test/');
  check(other == null, 'non-relay destination (other.test) refused');

  final otherPort =
      await wsEcho(viaProxy(ctx, session.proxyDirective), 'wss://$relay:8443/');
  check(otherPort == null, 'relay host on another port refused');

  final badToken = await wsEcho(
      viaProxy(ctx, 'PROXY z:${'0' * 64}@127.0.0.1:${session.port}'),
      'wss://$relay/');
  check(badToken == null, 'wrong proxy token refused');

  final wrongName = await wsEcho(viaProxy(ctx, session.proxyDirective),
      'wss://$relay/'.replaceFirst(relay, relay.toUpperCase()));
  check(wrongName == 'hello relay',
      'host match is case-insensitive (same certificate name)');

  await controller.stop();
  check(controller.status.reason == WgDirectReason.stopped, 'stop → direct');

  // Pinned forwarder: no DNS in the tunnel, every allowed CONNECT goes to
  // relayVia (here the test exit's own relay), TLS still names the relay.
  final pinned = jsonDecode(clientJson) as Map<String, Object?>;
  pinned['dns'] = <String>[];
  pinned['relayVia'] = '10.66.0.1:443';
  final cp = WgController(
    engine: engine,
    loadConfigJson: () async => jsonEncode(pinned),
    keys: WgKeyManager(store),
    enabled: () => true,
    relayTarget: () => relayTargetFor('wss://$relay'),
  );
  final ps = await cp.start();
  check(ps.viaExit, 'relayVia session up (${ps.summary})');
  if (ps.viaExit) {
    final d = cp.session!.proxyDirective;
    check(await wsEcho(viaProxy(ctx, d), 'wss://$relay/') == 'hello relay',
        'relayVia: TLS WebSocket to $relay via the pinned forwarder');
    check(await wsEcho(viaProxy(ctx, d), 'wss://other.test/') == null,
        'relayVia: non-relay destination still refused');
  }
  await cp.stop();

  // An exit that answers a handshake and carries nothing: its forwarder is
  // not there. The relay is asked through the tunnel before the tunnel counts
  // as up, so it never does. With the forwarder back, it does.
  for (final (via, carries) in [
    ('10.66.0.1:444', false),
    ('10.66.0.1:443', true)
  ]) {
    final routes = <WgState>[];
    final c = WgController(
      engine: engine,
      loadConfigJson: () async => jsonEncode({...pinned, 'relayVia': via}),
      keys: WgKeyManager(store),
      enabled: () => true,
      relayTarget: () => relayTargetFor('wss://$relay'),
      onRouteChanged: (s) => routes.add(s.state),
      relayAnswers: (s) async =>
          await wsEcho(viaProxy(ctx, s.proxyDirective), 'wss://$relay/') !=
          null,
    );
    final s = await c.start();
    check(
        carries
            ? s.viaExit && routes.single == WgState.up
            : s.reason == WgDirectReason.proxyError && routes.isEmpty,
        carries
            ? 'the relay answers through the tunnel: up'
            : 'an exit that carries nothing: direct, and never up '
                '(${s.summary})');
    await c.stop();
  }

  // A dead exit: nothing listens on the endpoint → no handshake → direct.
  final dead = jsonDecode(clientJson) as Map<String, Object?>;
  dead['endpoint'] = '127.0.0.1:9';
  final c2 = WgController(
    engine: engine,
    loadConfigJson: () async => jsonEncode(dead),
    keys: WgKeyManager(store),
    enabled: () => true,
    relayTarget: () => relayTargetFor('wss://$relay'),
    handshakeTimeout: const Duration(seconds: 3),
    pollInterval: const Duration(milliseconds: 200),
  );
  final d = await c2.start();
  check(d.state == WgState.direct && d.reason == WgDirectReason.noHandshake,
      'dead exit falls back to direct (${d.summary})');

  // Sanity: the config used is the strict-parsed one.
  check(WgConfig.parse(clientJson).allowPrivateTargets, 'LAN test config');

  stdout.writeln(failures == 0 ? 'ALL PASSED' : '$failures FAILED');
  exit(failures == 0 ? 0 : 1);
}
