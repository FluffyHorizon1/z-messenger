// The app's own link when a connection it has given up closes late.
//
// A try to connect that runs out of its fifteen seconds is over then, but its
// socket is not: `RelayClient.connect` closes it, and a socket whose other
// end does not answer the close is only really closed five seconds later. By
// then the next try may have connected. `Transport` was told of every close
// by the same callback and, until 2026-12-24, did not ask which connection
// had closed: the old socket's close let go of the connection the next try
// had made, said the link was down and scheduled another. Watched with the
// real relay behind a front that never answers the first connection of each
// half of the link: offline at 15.0 s, connected at 16.2 s, offline at
// 20.0 s, connected at 21.3 s.
//
// A close, and a failure, counts now only from the connection that half of
// the link holds or from the try it is making. The same then goes for what
// the link leaves behind when it is pointed at another relay, or at the same
// one by another route, as the tunnel does (`setServer`): connections whose
// close is not answered, and tries that had not ended.
//
// The relay is scripted, on loopback. `transport_early_close_test.dart` has
// the other case, a connection that closes before the relay's welcome.
//
// Criteria, each a test below:
//   1. the signed-in half: a try runs out of its time, the next one connects,
//      and the link is still up on that connection well after the first
//      one's socket has closed, with exactly one sign-in;
//   2. the anonymous half, the same: one connection welcomed, and still held;
//   3. nothing that goes with a new connection is done again when the old
//      sockets close: the link is announced up once, the push token is
//      registered once, and there is no failure to show;
//   4. a socket that closes once its try has failed, and before the next one
//      is made, does not put the next one off: the back-off counts that try
//      once;
//   5. a close of the connection a half holds still counts: the link says it
//      is down, waits out the back-off, comes back up, is announced again and
//      registers the push token again;
//   6. so does a close of the try being made, when it comes in the same
//      breath as the relay's welcome: the link does not take that connection
//      for one that is up, and makes the next;
//   7. connections left for another relay do not take down the ones made to
//      it when they close, five seconds on; and the push token goes to the
//      new relay as soon as the frame the old one never answered has failed,
//      not thirty seconds after that;
//   8. tries left for another relay count for nothing, whether they fail
//      afterwards or are welcomed: both halves are up on the new relay
//      without waiting for them, stay up, and hold nothing of the old one's;
//   9. a link stopped while it was connecting stays down when the relay
//      welcomes it afterwards, and holds nothing;
//  10. one started again before its stop has finished makes tries of its own,
//      once, and does not wait for the one it had been making.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/models.dart';
import 'package:zapp/core/transport.dart';

const pushToken = 'a push token';

/// A connection as the scripted relay has it. Until it is heard or welcomed
/// nothing is read from it, and so nothing is answered: not its close either.
class Caller {
  Caller(this._ws);

  final WebSocket _ws;
  StreamSubscription<Object?>? _frames;

  /// It was sent the relay's challenge, which is all that an anonymous
  /// connection waits for.
  bool welcomed = false;

  /// It answered the challenge and was let in: the signed-in half's.
  bool signedIn = false;

  /// It closed, and the relay saw it close.
  bool closed = false;

  /// The push tokens registered on it.
  final tokens = <Object?>[];

  /// Reads it, so that its close is answered, and says nothing to it.
  void hear() => _frames = _ws.listen(null, onDone: () => closed = true);

  /// Challenges it, and lets it in if it answers.
  void welcome({
    bool letIn = true,
    bool answerPush = true,
    bool thenClose = false,
  }) {
    hear();
    _frames!.onData((data) {
      final frame = jsonDecode(data as String) as Map;
      switch (frame['t']) {
        case 'auth' when letIn:
          signedIn = true;
          _say({'t': 'ready', 'id': 'me'});
          if (thenClose) close();
        case 'push-register':
          tokens.add(frame['token']);
          if (answerPush) _say({'t': 'push-ok'});
      }
    });
    welcomed = true;
    _say({
      't': 'challenge',
      'nonce': base64Encode(List<int>.filled(32, 7)),
      'auth': 2,
    });
  }

  /// Reads nothing more from it, so that its close is not answered.
  void ignore() => _frames!.pause();

  void close() => unawaited(_ws.close());

  void _say(Map<String, Object?> frame) => _ws.add(jsonEncode(frame));
}

class ScriptedRelay {
  ScriptedRelay._(this._server);

  final HttpServer _server;
  final callers = <Caller>[];

  String get url => 'ws://127.0.0.1:${_server.port}';

  List<Caller> get signedIn => [
        for (final c in callers)
          if (c.signedIn) c,
      ];
  List<Caller> get anonymous => [
        for (final c in callers)
          if (c.welcomed && !c.signedIn) c,
      ];

  /// Starts one that hands each connection to [take], with how many came
  /// before it. Both halves of a link dial when it starts, so the first two
  /// are one of each.
  static Future<ScriptedRelay> start(
    void Function(Caller caller, int before) take,
  ) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    final relay = ScriptedRelay._(server);
    server.listen((req) async {
      final caller = Caller(await WebSocketTransformer.upgrade(req));
      relay.callers.add(caller);
      take(caller, relay.callers.length - 1);
    });
    return relay;
  }
}

/// A link, with what it has said of itself and when.
class Watched {
  Watched._(this.link) {
    link.addListener(
      () => _said.add((status: link.status, at: _since.elapsed)),
    );
    link.onConnected = () => announced++;
  }

  static Future<Watched> on(ScriptedRelay relay) async {
    final link = Transport(
      identity: await ZIdentity.generate(),
      serverUrl: relay.url,
    );
    addTearDown(link.stop);
    return Watched._(link);
  }

  final Transport link;
  final _since = Stopwatch()..start();
  final _said = <({LinkStatus status, Duration at})>[];

  /// How often it was announced up, which takes both halves.
  int announced = 0;

  bool get isUp => link.isConnected && link.isSenderConnected;
  List<LinkStatus> get statuses => [for (final s in _said) s.status];

  @override
  String toString() => [
        for (final s in _said)
          '${s.status.name} at '
              '${(s.at.inMilliseconds / 1000).toStringAsFixed(1)} s',
      ].join(', ');
}

Future<void> until(bool Function() cond, {required String what}) async {
  const patience = Duration(seconds: 10);
  final since = Stopwatch()..start();
  while (!cond()) {
    if (since.elapsed > patience) fail('not in $patience: $what');
    await Future<void>.delayed(const Duration(milliseconds: 10));
  }
}

/// A check that nothing happens: over the time that a link which had been
/// taken down would need for its back-off and its next sign-in.
Future<void> settle() => Future<void>.delayed(const Duration(seconds: 3));

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  group('a try runs out of its time, and the next one connects:', () {
    late ScriptedRelay relay;
    late Watched watched;
    // For 4: another link, whose relay does answer the close of the first
    // two, and the waits that link asks for between its tries. The time a try
    // has and the time a socket has to close are longer than these.
    late ScriptedRelay hearing;
    late Watched heard;
    final waits = <Duration>[];

    setUpAll(() async {
      relay = await ScriptedRelay.start((caller, before) {
        if (before >= 2) caller.welcome();
      });
      watched = await Watched.on(relay);
      hearing = await ScriptedRelay.start((caller, before) {
        before < 2 ? caller.hear() : caller.welcome();
      });
      heard = await Watched.on(hearing);
      // A try of the test's own beside theirs, never answered either: it runs
      // out when theirs do, and once its socket has closed so have theirs.
      final closed = Completer<void>();
      final silent = await ScriptedRelay.start((_, __) {});
      final id = await ZIdentity.generate();
      unawaited(
        RelayClient.connectAnonymous(silent.url, id, onClosed: closed.complete)
            .then<void>((_) {}, onError: (Object _) {}),
      );
      watched.link
        ..setPushToken(pushToken)
        ..start();
      runZoned(
        heard.link.start,
        zoneSpecification: ZoneSpecification(
          createTimer: (_, parent, zone, wait, then) {
            if (wait.inSeconds >= 1 && wait.inSeconds < 5) waits.add(wait);
            return parent.createTimer(zone, wait, then);
          },
        ),
      );
      await closed.future;
      await settle();
    });

    test('1. the signed-in half stays up when the first socket closes', () {
      expect(
        watched.statuses,
        [
          LinkStatus.connecting,
          LinkStatus.disconnected,
          LinkStatus.connecting,
          LinkStatus.connected,
        ],
        reason: 'the link said: $watched',
      );
      expect(watched.link.isConnected, isTrue);
      expect(relay.signedIn.length, 1, reason: 'exactly one sign-in');
    });

    test('2. and so does the anonymous half', () {
      expect(watched.link.isSenderConnected, isTrue);
      expect(
        relay.anonymous.length,
        1,
        reason: 'the one connection it was welcomed on is the one it holds',
      );
    });

    test('3. and nothing that goes with a new connection is done again', () {
      expect(watched.announced, 1, reason: 'announced up once');
      expect(
        [for (final c in relay.callers) ...c.tokens],
        [pushToken],
        reason: 'the push token registered once',
      );
      expect(watched.link.lastError, isNull, reason: 'no failure to show');
    });

    test('4. a socket that closes before the next try does not put it off', () {
      expect(heard.isUp, isTrue);
      expect(hearing.callers.length, 4, reason: 'one more try for each half');
      expect(waits.length, 2, reason: 'one wait for each half, of $waits');
      expect(
        waits,
        everyElement(lessThan(const Duration(milliseconds: 1500))),
        reason: 'the first step of the back-off',
      );
    });
  });

  test('5. a close of the connection a half holds still counts', () async {
    final relay = await ScriptedRelay.start((caller, _) => caller.welcome());
    final watched = await Watched.on(relay);
    final link = watched.link
      ..setPushToken(pushToken)
      ..start();
    await until(() => watched.isUp, what: 'the link comes up');
    await until(
      () => relay.signedIn.single.tokens.isNotEmpty,
      what: 'the push token is registered',
    );

    final down = Stopwatch()..start();
    relay.signedIn.single.close();
    await until(() => !link.isConnected, what: 'the signed-in half goes down');
    expect(link.status, LinkStatus.disconnected);
    expect(link.isSenderConnected, isTrue, reason: 'the other half stays up');
    await until(() => link.isConnected, what: 'the signed-in half comes back');
    expect(
      down.elapsed,
      greaterThanOrEqualTo(const Duration(seconds: 1)),
      reason: 'after the back-off, not at once',
    );
    expect(relay.signedIn.length, 2);
    expect(watched.announced, 2, reason: 'announced again');
    await until(
      () => relay.signedIn.last.tokens.isNotEmpty,
      what: 'the push token is registered again',
    );

    down.reset();
    relay.anonymous.single.close();
    await until(
      () => !link.isSenderConnected,
      what: 'the anonymous half goes down',
    );
    expect(link.isConnected, isTrue, reason: 'the other half stays up');
    await until(
      () => link.isSenderConnected,
      what: 'the anonymous half comes back',
    );
    expect(
      down.elapsed,
      greaterThanOrEqualTo(const Duration(seconds: 1)),
      reason: 'after the back-off, not at once',
    );
    expect(relay.anonymous.length, 2);
    expect(watched.announced, 3, reason: 'announced again');
  });

  test('6. so does a close in the same breath as the welcome', () async {
    // Said together, the two are read together: the close is told before the
    // link has been handed the connection.
    Future<void> signedInHalf() async {
      final relay = await ScriptedRelay.start(
        (caller, before) => caller.welcome(thenClose: before < 2),
      );
      final watched = await Watched.on(relay);
      watched.link.start();
      await until(
        () => relay.signedIn.length == 2 && watched.isUp,
        what: 'the signed-in half makes the next try',
      );
    }

    Future<void> anonymousHalf() async {
      final relay = await ScriptedRelay.start((caller, before) {
        caller.welcome();
        if (before < 2) caller.close();
      });
      final watched = await Watched.on(relay);
      watched.link.start();
      await until(
        () => relay.callers.length == 4 && watched.isUp,
        what: 'the anonymous half makes the next try',
      );
    }

    await Future.wait([signedInHalf(), anonymousHalf()]);
  });

  test(
    '7. connections left for another relay do not take down the ones made to '
    'it',
    () async {
      final old = await ScriptedRelay.start(
        (caller, _) => caller.welcome(answerPush: false),
      );
      final next = await ScriptedRelay.start((caller, _) => caller.welcome());
      final watched = await Watched.on(old);
      final link = watched.link
        ..setPushToken(pushToken)
        ..start();
      await until(() => watched.isUp, what: 'the link comes up');
      await until(
        () => old.signedIn.single.tokens.isNotEmpty,
        what: 'the push token has gone to the old relay',
      );
      // One of the test's own, left with theirs: once it has closed, so have
      // they.
      final closed = Completer<void>();
      final own = await RelayClient.connectAnonymous(
        old.url,
        link.identity,
        onClosed: closed.complete,
      );
      for (final c in old.callers) {
        c.ignore();
      }

      unawaited(own.close());
      await link.setServer(next.url);
      await until(() => watched.isUp, what: 'the link is up on the new relay');
      expect(closed.isCompleted, isFalse, reason: 'before the old ones close');
      await closed.future;
      await settle();
      expect(
        watched.statuses,
        [
          LinkStatus.connecting,
          LinkStatus.connected,
          LinkStatus.disconnected,
          LinkStatus.connecting,
          LinkStatus.connected,
        ],
        reason: 'the link said: $watched',
      );
      expect(watched.isUp, isTrue);
      expect(next.signedIn.length, 1, reason: 'one sign-in');
      expect(next.anonymous.length, 1, reason: 'one anonymous connection');
      expect(watched.announced, 2, reason: 'once on each relay');
      expect(
        next.signedIn.single.tokens,
        [pushToken],
        reason: 'the push token is registered with the new relay',
      );
    },
  );

  for (final (how, end) in [
    ('fail', (Caller c) => c.close()),
    ('are welcomed', (Caller c) => c.welcome()),
  ]) {
    test(
      '8. tries left for another relay that $how afterwards count for nothing',
      () async {
        final old = await ScriptedRelay.start((_, __) {});
        final next = await ScriptedRelay.start((caller, _) => caller.welcome());
        final watched = await Watched.on(old);
        final link = watched.link..start();
        await until(() => old.callers.length == 2, what: 'both halves dial');

        await link.setServer(next.url);
        await until(
          () => watched.isUp,
          what: 'both halves are up on the new relay',
        );
        old.callers.forEach(end);
        await settle();
        expect(watched.isUp, isTrue, reason: 'the link said: $watched');
        expect(watched.statuses.last, LinkStatus.connected);
        expect(next.signedIn.length, 1, reason: 'one sign-in');
        expect(next.anonymous.length, 1, reason: 'one anonymous connection');
        expect(watched.announced, 1);
        expect(link.lastError, isNull, reason: 'no failure to show');
        expect(old.callers.length, 2, reason: 'the old relay is left alone');
        expect(
          old.callers.where((c) => c.welcomed && !c.closed),
          isEmpty,
          reason: 'and nothing of it is held',
        );
      },
    );
  }

  test('9. a link stopped while it was connecting stays down', () async {
    final relay = await ScriptedRelay.start((_, __) {});
    final watched = await Watched.on(relay);
    watched.link.start();
    await until(() => relay.callers.length == 2, what: 'both halves dial');
    await watched.link.stop();
    for (final c in relay.callers) {
      c.welcome();
    }
    await until(
      () => relay.callers.every((c) => c.closed),
      what: 'what is welcomed too late is closed',
    );
    expect(watched.link.status, LinkStatus.disconnected);
    expect(watched.link.isSenderConnected, isFalse);
    expect(watched.announced, 0);
  });

  test('10. a link started again before its stop has finished', () async {
    // The first two are challenged and no more: the anonymous half is up, and
    // has a connection to close, while the signed-in half is still connecting.
    final relay = await ScriptedRelay.start((caller, before) {
      caller.welcome(letIn: before >= 2);
    });
    final watched = await Watched.on(relay);
    final link = watched.link..start();
    await until(() => link.isSenderConnected, what: 'the anonymous half is up');
    expect(link.status, LinkStatus.connecting);

    final stopped = link.stop();
    link.start();
    await stopped;
    await until(() => watched.isUp, what: 'the link comes up');
    expect(relay.callers.length, 4, reason: 'one new try for each half');
  });
}
