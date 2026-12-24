// The app's own link when a connection closes before the relay's welcome.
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
//      no other connection signs in.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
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

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  test(
    '1. a try whose connection closes before the welcome is over before the '
    'next one is made',
    () async {
      final (_, signIns) = await linkClosedOnce();
      expect(signIns, hasLength(1));
      expect(
        signIns.single.lastError,
        isA<RelayException>()
            .having((e) => e.message, 'message', 'connection closed'),
        reason: 'the first try had failed when the second signed in, and was '
            'not still waiting beside it',
      );
    },
  );

  test(
    '2. the next try waits out the back-off, and the link it brings up is '
    'the one kept',
    () async {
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
    },
  );
}
