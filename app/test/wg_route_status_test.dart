// The relay route shown in Settings is tracked apart from the tunnel
// attempt: once the relay has fallen back to a direct dial, Settings shows
// Direct while the tunnel keeps trying in the background. And a relay
// disconnect caused by the tunnel's own reroute is not treated as a lost
// network.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/models.dart' show LinkStatus;
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';
import 'package:zapp/core/wireguard/wg_exit.dart';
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
    return WgSession(_next++, 40000, 'f' * 64);
  }

  @override
  Future<int> lastHandshakeMs(WgSession session) async => handshakeMs;

  @override
  Future<void> stop(WgSession session) async {}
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

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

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

  Future<WgExit> open() async {
    final e =
        await WgExit.start(vault, transport, engine: engine, managed: false);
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
}
