// The relay route shown in Settings is tracked apart from the tunnel
// attempt: once the relay has fallen back to a direct dial, Settings shows
// Direct while the tunnel keeps trying in the background. And a relay
// disconnect caused by the tunnel's own reroute is not treated as a lost
// network. And the relay link moves into the tunnel only once the relay has
// answered through it: an exit can answer a handshake and carry nothing.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/models.dart' show LinkStatus;
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';
import 'package:zapp/core/wireguard/wg_exit.dart';
import 'package:zapp/core/wireguard/wg_provision.dart';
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

class GateEngine implements WgEngine {
  /// The local proxy's port, where a session's connections are made.
  int port = 40000;
  bool gateStart = false;
  final started = Completer<void>();
  final release = Completer<void>();
  int handshakeMs = 0;
  int starts = 0;
  bool failStart = false;
  int _next = 1;

  @override
  bool load() => true;

  @override
  Future<WgSession> start(String engineConfigJson) async {
    starts++;
    if (gateStart) {
      if (!started.isCompleted) started.complete();
      await release.future;
    }
    if (failStart) throw WgEngineError('start');
    return WgSession(_next++, port, 'f' * 64);
  }

  @override
  Future<int> lastHandshakeMs(WgSession session) async => handshakeMs;

  @override
  Future<void> stop(WgSession session) async {}
}

/// Hands out a config, and writes down what it is told of the handshakes.
class NotingProvisioner extends WgProvisioner {
  NotingProvisioner({required super.keys, required super.store})
      : super(serverPublicKey: _pub, provisionUrl: 'https://none.example');
  final noted = <bool>[];

  @override
  Future<String?> loadConfigJson() async => _cfg();
  @override
  Future<bool> needsRegistration() async => false;
  @override
  Future<void> noteHandshake({required bool ok}) async => noted.add(ok);
}

/// A transport whose link state the test sets by hand; it never dials.
class FakeTransport extends Transport {
  FakeTransport({required super.identity})
      : super(serverUrl: 'wss://www.zmessengers.com');
  bool running = true;
  int setServers = 0;

  @override
  bool get isRunning => running;

  @override
  Future<void> setServer(String url) async {
    setServers++;
  }

  void link(LinkStatus s) {
    status = s;
    notifyListeners();
  }
}

/// Stands in for asking the relay whether it answers through the tunnel,
/// where the engine is a fake one and nothing is behind its port: it does.
Future<bool> answers(WgSession _) async => true;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  late GateEngine engine;
  late FakeTransport transport;
  late Vault vault;
  late Directory vaultDir;

  setUp(() async {
    engine = GateEngine()..handshakeMs = DateTime.now().millisecondsSinceEpoch;
    transport = FakeTransport(identity: await ZIdentity.generate());
    vaultDir = await Directory.systemTemp.createTemp('z_wg_route_');
    vault = await Vault.open(rootOverride: vaultDir);
    await vault.kvPut(wgDevEnabledKey, '1');
    await vault.kvPut(wgDevConfigKey, _cfg());
  });

  tearDown(() async {
    await vault.db.close();
    if (vaultDir.existsSync()) vaultDir.deleteSync(recursive: true);
  });

  /// [relayAnswers] null: the relay is asked as the app asks it.
  Future<WgExit> open({
    Future<bool> Function(WgSession)? relayAnswers = answers,
  }) async {
    final e = await WgExit.start(
      vault,
      transport,
      engine: engine,
      managed: false,
      relayAnswers: relayAnswers,
    );
    return e!;
  }

  test('startup hold runs out while connecting: relay route is Direct',
      () async {
    engine.gateStart = true;
    final e = await open();
    await engine.started.future;
    expect(e.status.state, WgState.connecting);
    expect(e.relayUsesDirect, isFalse);
    await e.startupWait(const Duration(milliseconds: 30));
    expect(e.status.state, WgState.connecting);
    expect(e.relayUsesDirect, isTrue);
    // The attempt is still running and can still come up.
    engine.release.complete();
    await e.controller.changes
        .firstWhere((s) => s.state == WgState.up)
        .timeout(const Duration(seconds: 2));
    expect(e.relayUsesDirect, isFalse);
    e.dispose();
  });

  test('a tunnel that was up falls back: background retries show Direct',
      () async {
    final e = await open();
    await e.startupWait(const Duration(seconds: 2));
    expect(e.status.state, WgState.up);
    expect(e.relayUsesDirect, isFalse);
    engine.gateStart = true;
    engine.handshakeMs = 0;
    await e.controller.checkHealth();
    await Future<void>.delayed(Duration.zero);
    expect(e.status.state, WgState.direct);
    expect(e.relayUsesDirect, isTrue);
    await engine.started.future.timeout(const Duration(seconds: 5));
    expect(e.status.state, WgState.connecting);
    expect(e.relayUsesDirect, isTrue);
    e.dispose();
    if (!engine.release.isCompleted) engine.release.complete();
  });

  test('reroute disconnect of a tunnelled relay link does not recover',
      () async {
    final e = await open();
    await e.startupWait(const Duration(seconds: 2));
    expect(e.status.state, WgState.up);
    transport.link(LinkStatus.connecting);
    transport.link(LinkStatus.connected);
    // The tunnel falls back to direct; the reroute disconnects the relay.
    engine.handshakeMs = 0;
    await e.controller.checkHealth();
    await Future<void>.delayed(Duration.zero);
    expect(e.status.state, WgState.direct);
    final starts = engine.starts;
    transport.link(LinkStatus.disconnected);
    await Future<void>.delayed(const Duration(milliseconds: 30));
    expect(engine.starts, starts);
    e.dispose();
  });

  test('a lost direct relay link still triggers a recovery', () async {
    engine.failStart = true;
    final e = await open();
    await e.startupWait(const Duration(seconds: 2));
    expect(e.status.reason, WgDirectReason.startFailed);
    transport.link(LinkStatus.connecting);
    transport.link(LinkStatus.connected);
    final starts = engine.starts;
    transport.link(LinkStatus.disconnected);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(engine.starts, greaterThan(starts));
    e.dispose();
  });

  test('a stopped transport does not recover on a disconnect', () async {
    engine.failStart = true;
    final e = await open();
    await e.startupWait(const Duration(seconds: 2));
    transport.link(LinkStatus.connecting);
    transport.link(LinkStatus.connected);
    transport.running = false;
    final starts = engine.starts;
    transport.link(LinkStatus.disconnected);
    await Future<void>.delayed(const Duration(milliseconds: 50));
    expect(engine.starts, starts);
    e.dispose();
  });

  test(
      'an exit that answers and carries nothing: a relay link that works is '
      'left alone', () async {
    // The engine's local proxy, as it answers a connection that nothing
    // inside the tunnel takes.
    final asked = <String>[];
    final proxy = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(proxy.close);
    proxy.listen((s) {
      utf8.decoder.bind(s).first.then((request) {
        asked.add(request.split('\r\n').first);
        s.write('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n');
        s.close();
      });
    });
    engine.port = proxy.port;
    engine.failStart = true;
    final e = await open(relayAnswers: null);
    await e.startupWait(const Duration(seconds: 2));
    expect(e.status.state, WgState.direct);
    transport.link(LinkStatus.connecting);
    transport.link(LinkStatus.connected);

    engine.failStart = false; // the exit answers handshakes from here on
    for (var i = 0; i < 3; i++) {
      await e.onResume(); // the tunnel is tried again, at once
    }
    expect(
      transport.setServers,
      0,
      reason: 'times the link that works was closed, to be made again',
    );
    expect(RelayClient.httpClientFactory, isNull);
    expect(e.status.reason, WgDirectReason.proxyError);
    expect(e.relayUsesDirect, isTrue);
    expect(asked, List.filled(3, 'CONNECT www.zmessengers.com:443 HTTP/1.1'));
    e.dispose();
  });

  test('the relay link moves into the tunnel when the relay answers through it',
      () async {
    final answer = Completer<bool>();
    final asked = <WgSession>[];
    engine.failStart = true;
    final e = await open(
      relayAnswers: (s) {
        asked.add(s);
        return answer.future;
      },
    );
    await e.startupWait(const Duration(seconds: 2));
    transport.link(LinkStatus.connecting);
    transport.link(LinkStatus.connected);

    engine.failStart = false;
    final attempt = e.onResume();
    while (asked.isEmpty) {
      await Future<void>.delayed(const Duration(milliseconds: 1));
    }
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(e.status.state, WgState.connecting);
    expect(e.relayUsesDirect, isTrue, reason: 'Settings says Direct till then');
    expect(transport.setServers, 0);
    expect(RelayClient.httpClientFactory, isNull);

    answer.complete(true);
    await attempt;
    expect(e.status.state, WgState.up);
    expect(e.controller.session, same(asked.single));
    expect(transport.setServers, 1);
    expect(RelayClient.httpClientFactory, isNotNull);
    e.dispose();
  });

  test(
      'an exit that answered holds this device\'s registration, whether or not '
      'the relay answered through it', () async {
    late final NotingProvisioner provisioner;
    var relay = false;
    final e = (await WgExit.start(
      vault,
      transport,
      engine: engine,
      managed: true,
      provisioner: (keys, store) =>
          provisioner = NotingProvisioner(keys: keys, store: store),
      relayAnswers: (_) async => relay,
    ))!;
    await e.startupWait(const Duration(seconds: 2));
    await Future<void>.delayed(Duration.zero);
    expect(e.status.reason, WgDirectReason.proxyError);
    expect(provisioner.noted, [true]);
    relay = true;
    await e.onResume();
    await Future<void>.delayed(Duration.zero);
    expect(e.status.state, WgState.up);
    expect(provisioner.noted, [true, true]);
    e.dispose();
  });
}
