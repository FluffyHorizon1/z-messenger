// The app's own link and the tries it makes: a try that is over, or that the
// link has let go of, is nobody's, whatever becomes of it later.
//
// When a connection closes before the relay's welcome (1, 2).
//
// A relay that is restarting, or something in front of it, can take a
// connection and close it before the relay has welcomed it. `Transport` was
// told of the close (`onClosed`) and scheduled its next try, but until
// 2026-12-24 the try that had failed went on waiting for its welcome: the
// next one ran beside it, and fifteen seconds in the first one's timeout
// arrived on a link that was up by then, said it was down, let go of the
// connection and scheduled another. `RelayClient.connect` ends now when the
// connection closes (`protocol/test/relay_connect_close_test.dart`), so a
// try is over before the next begins.
//
// The relay is scripted: it closes the first connection of each half of the
// link, the signed-in one and the anonymous one, with nothing sent, and
// challenges and welcomes those that come after.
//
// Criteria, each a test below:
//   1. a try whose connection the relay closes before its welcome is over
//      before the next one is made: when the next one signs in, the link
//      already has the first one's failure;
//   2. the next try waits out the back-off, a second at least, and is the
//      only one: the link it brings up is up, with no failure to show, and
//      no other connection signs in;
//   3. the route to the relay changed while the link dials, as `WgExit` does
//      when the WireGuard tunnel comes up (`RelayClient.httpClientFactory`,
//      then `setServer`): both halves of the link end up on the new route,
//      and none on the old, whether the relay had yet to answer the upgrade,
//      to send its challenge, or to welcome the sign-in; and unless its
//      answer had already gone up, no try on the old route signs in;
//   4. a try that ran out of time takes nothing down when its connection
//      closes at last, seconds after the next try has brought the link up;
//   5. a link stopped while it dials stays down, and keeps no connection;
//   6. the route changed twice at once, the link up: it has one connection of
//      each half, on the last route.
//   7. a relay this build will not sign in to stays said so after the try's
//      socket has closed. The close and the refusal are both heard, and the
//      close can be the later of the two; Settings shows the refusal.
//
// 3 to 6 are of 2026-12-24 too. Until then whatever a try came to was the
// link's: one dialled directly while the tunnel was coming up became the link
// when it was answered, and stayed direct with Settings saying Protected.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/models.dart' show LinkStatus;
import 'package:zapp/core/transport.dart';

/// A sign-in as it reached the relay: what the link's last failure was then,
/// and how long after the link was started it came.
typedef SignIn = ({Object? lastError, Duration at});

/// Starts a link to a relay that closes the first connection of each of its
/// halves, and returns it once it is up, with every sign-in the relay sees.
Future<(Transport, List<SignIn>)> linkClosedOnce() async {
  final signIns = <SignIn>[];
  final since = Stopwatch();
  late final Transport link;
  final relay = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  addTearDown(() => relay.close(force: true));
  var offered = 0;
  relay.listen((req) async {
    final early = offered++ < 2;
    final ws = await WebSocketTransformer.upgrade(req);
    ws.listen((d) {
      if ((jsonDecode(d as String) as Map)['t'] != 'auth') return;
      signIns.add((lastError: link.lastError, at: since.elapsed));
      ws.add(jsonEncode({'t': 'ready', 'id': 'me'}));
    });
    if (early) {
      await ws.close();
      return;
    }
    ws.add(
      jsonEncode({
        't': 'challenge',
        'nonce': base64Encode(List<int>.filled(32, 7)),
        'auth': 2,
      }),
    );
  });
  link = Transport(
    identity: await ZIdentity.generate(),
    serverUrl: 'ws://127.0.0.1:${relay.port}',
  );
  addTearDown(link.stop);
  since.start();
  link.start();
  while (!link.isConnected && since.elapsed < const Duration(seconds: 12)) {
    await Future<void>.delayed(const Duration(milliseconds: 20));
  }
  expect(link.isConnected, isTrue, reason: 'the link comes up');
  return (link, signIns);
}

/// Where a scripted relay keeps a connection waiting.
enum Stage { upgrade, challenge, welcome }

/// A relay that keeps every connection waiting at [stage], when it is given
/// one, until it is [release]d; that upgrades its first [leave] connections
/// and then neither says nor reads anything on them; and that counts what is
/// open and what signs in on the others.
class HeldRelay {
  HeldRelay._(this._server, this.stage, this.leave);
  final HttpServer _server;
  final Stage? stage;
  final int leave;
  final _left = <WebSocket>[];
  final _released = Completer<void>();
  final open = <WebSocket>{};
  int signIns = 0;

  /// How many connections wait at [stage], or did.
  int held = 0;

  int get port => _server.port;
  void release() => _released.complete();

  static Future<HeldRelay> bind({Stage? stage, int leave = 0}) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final relay = HeldRelay._(server, stage, leave);
    addTearDown(() async {
      for (final ws in relay._left) {
        unawaited(ws.close());
      }
      await server.close(force: true);
    });
    server.listen(relay._serve);
    return relay;
  }

  Future<void> _wait(Stage at) async {
    if (at != stage) return;
    held++;
    await _released.future;
  }

  Future<void> _serve(HttpRequest req) async {
    await _wait(Stage.upgrade);
    final ws = await WebSocketTransformer.upgrade(req);
    if (_left.length < leave) {
      _left.add(ws); // with no listener, the client's close is not read
      return;
    }
    open.add(ws);
    ws.listen(
      (d) async {
        if ((jsonDecode(d as String) as Map)['t'] != 'auth') return;
        signIns++;
        await _wait(Stage.welcome);
        ws.add(jsonEncode({'t': 'ready', 'id': 'me'}));
      },
      onDone: () => open.remove(ws),
    );
    await _wait(Stage.challenge);
    ws.add(
      jsonEncode({
        't': 'challenge',
        'nonce': base64Encode(List<int>.filled(32, 7)),
        'auth': 2,
      }),
    );
  }
}

/// Waits until [done], for [atMost]; whether it is.
Future<bool> within(Duration atMost, bool Function() done) async {
  final since = Stopwatch()..start();
  while (!done()) {
    if (since.elapsed > atMost) return false;
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
  return true;
}

bool bothUp(Transport link) => link.isConnected && link.isSenderConnected;

Future<Transport> linkTo(HeldRelay relay) async {
  final link = Transport(
    identity: await ZIdentity.generate(),
    serverUrl: 'ws://127.0.0.1:${relay.port}',
  );
  addTearDown(link.stop);
  return link;
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  test(
      '1. a try whose connection closes before the welcome is over before the '
      'next one is made', () async {
    final (_, signIns) = await linkClosedOnce();
    expect(signIns, hasLength(1));
    expect(
      signIns.single.lastError,
      isA<RelayException>().having(
        (e) => e.message,
        'message',
        'connection closed',
      ),
      reason: 'the first try had failed when the second signed in, and was '
          'not still waiting beside it',
    );
  });

  test(
      '2. the next try waits out the back-off, and the link it brings up is '
      'the one kept', () async {
    final (link, signIns) = await linkClosedOnce();
    expect(
      signIns.single.at,
      greaterThanOrEqualTo(const Duration(seconds: 1)),
      reason: 'the back-off, not at once',
    );
    // A check that nothing happens, over the time a next try would take.
    await Future<void>.delayed(const Duration(seconds: 2));
    expect(link.isConnected, isTrue, reason: 'and stays up');
    expect(link.lastError, isNull, reason: 'with no failure to show');
    expect(signIns, hasLength(1), reason: 'no other connection signs in');
  });

  test(
    '3. the route changed while the link dials: both halves end up on the new '
    'route, and none on the old',
    () async {
      addTearDown(() => RelayClient.httpClientFactory = null);
      const soon = Duration(seconds: 2);
      for (final stage in Stage.values) {
        RelayClient.httpClientFactory = null;
        final direct = await HeldRelay.bind(stage: stage);
        final tunnel = await HeldRelay.bind();
        final link = await linkTo(direct);
        link.start();
        // The anonymous half waits for no welcome: there it is up by then.
        final waiting = stage == Stage.welcome ? 1 : 2;
        expect(
          await within(
            const Duration(seconds: 10),
            () =>
                direct.held == waiting &&
                (stage != Stage.welcome || link.isSenderConnected),
          ),
          isTrue,
          reason: '$stage: the link dials',
        );

        final through = HttpClient()
          ..connectionFactory = (_, __, ___) =>
              Socket.startConnect(InternetAddress.loopbackIPv4, tunnel.port);
        RelayClient.httpClientFactory = () => through;
        await link.setServer(link.serverUrl);
        // On the new route by now, with nothing yet answered on the old one.
        // If it is not, the counts below say where the link is.
        await within(soon, () => bothUp(link));
        direct.release();
        await within(soon, () => bothUp(link));
        // And the old route's tries, answered now, are closed.
        await Future<void>.delayed(const Duration(milliseconds: 500));
        await within(soon, () => direct.open.isEmpty);

        expect(
          (direct: direct.open.length, tunnel: tunnel.open.length),
          (direct: 0, tunnel: 2),
          reason: '$stage: where the link has its connections open',
        );
        expect(bothUp(link), isTrue, reason: '$stage: the link is up');
        expect(tunnel.signIns, 1, reason: '$stage: signed in there, once');
        expect(
          direct.signIns,
          stage == Stage.welcome ? 1 : 0,
          reason: '$stage: sign-ins on the old route',
        );
        await link.stop();
      }
    },
  );

  test(
    '4. a try that ran out of time takes nothing down when its connection '
    'closes at last',
    () async {
      // The first connection of each half is upgraded and then left: no
      // challenge, and no answer to the client's close, which the client
      // waits five seconds for.
      final relay = await HeldRelay.bind(leave: 2);
      final link = await linkTo(relay);
      link.start();
      // Fifteen seconds for a welcome that does not come, and the back-off.
      expect(
        await within(const Duration(seconds: 25), () => bothUp(link)),
        isTrue,
        reason: 'the next try brings the link up',
      );
      final wentDown = <String>{};
      link.addListener(() {
        if (link.status == LinkStatus.disconnected) wentDown.add('signed-in');
      });
      // Past the close of the two that were left.
      final up = Stopwatch()..start();
      while (up.elapsed < const Duration(seconds: 7)) {
        await Future<void>.delayed(const Duration(milliseconds: 20));
        if (!link.isSenderConnected) wentDown.add('anonymous');
      }
      expect(wentDown, isEmpty, reason: 'the halves that went down again');
      expect(relay.signIns, 1, reason: 'signed in once');
    },
    timeout: const Timeout(Duration(seconds: 90)),
  );

  test('5. a link stopped while it dials stays down', () async {
    for (final stage in [Stage.upgrade, Stage.challenge]) {
      final relay = await HeldRelay.bind(stage: stage);
      final link = await linkTo(relay);
      link.start();
      expect(
        await within(const Duration(seconds: 10), () => relay.held == 2),
        isTrue,
        reason: '$stage: the link dials',
      );
      await link.stop();
      relay.release();
      await Future<void>.delayed(const Duration(milliseconds: 500));
      expect(
        (signedIn: link.isConnected, anonymous: link.isSenderConnected),
        (signedIn: false, anonymous: false),
        reason: '$stage: the halves of a stopped link that are up',
      );
      expect(relay.signIns, 0, reason: '$stage: it signs in nowhere');
      expect(relay.open, isEmpty, reason: '$stage: and leaves nothing open');
    }
  });

  test('6. the route changed twice at once leaves one link, on the last route',
      () async {
    addTearDown(() => RelayClient.httpClientFactory = null);
    final direct = await HeldRelay.bind();
    final first = await HeldRelay.bind();
    final last = await HeldRelay.bind();
    HttpClient through(HeldRelay relay) => HttpClient()
      ..connectionFactory = (_, __, ___) =>
          Socket.startConnect(InternetAddress.loopbackIPv4, relay.port);
    final link = await linkTo(direct);
    link.start();
    expect(
      await within(const Duration(seconds: 10), () => bothUp(link)),
      isTrue,
      reason: 'the link up, on the route it starts with',
    );

    final byFirst = through(first), byLast = through(last);
    RelayClient.httpClientFactory = () => byFirst;
    final one = link.setServer(link.serverUrl);
    RelayClient.httpClientFactory = () => byLast;
    final two = link.setServer(link.serverUrl);
    await Future.wait([one, two]);
    await within(const Duration(seconds: 5), () => bothUp(link));
    await Future<void>.delayed(const Duration(milliseconds: 500));

    expect(
      (
        direct: direct.open.length,
        first: first.open.length,
        last: last.open.length,
      ),
      (direct: 0, first: 0, last: 2),
      reason: 'where the link has its connections open',
    );
    expect(last.signIns, 1, reason: 'signed in there, once');
    expect(bothUp(link), isTrue);
  });

  test(
    '7. a relay this build will not sign in to is still said so once its '
    'socket has closed',
    () async {
      // auth 1: a relay too old to sign in to. The client refuses, then
      // closes. The close can be heard after the refusal and must not
      // become the failure Settings shows.
      final closed = Completer<void>();
      final relay = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      addTearDown(() => relay.close(force: true));
      relay.listen((req) async {
        final ws = await WebSocketTransformer.upgrade(req);
        ws.add(
          jsonEncode({
            't': 'challenge',
            'nonce': base64Encode(List<int>.filled(32, 7)),
            'auth': 1,
          }),
        );
        ws.listen(
          (_) {},
          onError: (Object _) {},
          onDone: () {
            if (!closed.isCompleted) closed.complete();
          },
        );
      });
      final link = Transport(
        identity: await ZIdentity.generate(),
        serverUrl: 'ws://127.0.0.1:${relay.port}',
      );
      addTearDown(link.stop);
      link.start();
      expect(
        await within(const Duration(seconds: 5), () {
          final e = link.lastError;
          return e is RelayException && e.message.startsWith('relay too old');
        }),
        isTrue,
        reason: 'the sign-in was refused',
      );
      await closed.future.timeout(const Duration(seconds: 5));
      // The client's own close can be delivered after the server sees it.
      await Future<void>.delayed(const Duration(milliseconds: 200));
      expect(
        link.lastError,
        isA<RelayException>().having(
          (e) => e.message,
          'message',
          startsWith('relay too old'),
        ),
        reason: 'the close did not replace the refusal',
      );
      expect(link.status, LinkStatus.disconnected);
    },
  );
}
