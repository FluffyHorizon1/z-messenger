// A connection that closes before the relay has welcomed it ends
// `RelayClient.connect` there, not at the end of its time for the welcome.
//
// `connect` gives the relay `timeout` — fifteen seconds unless its caller
// says otherwise — to welcome a connection (`ready`), and `connectAnonymous`
// gives it the same for its challenge. Until 2026-12-24 nothing told that
// wait that the connection had gone. A socket the relay closed before the
// welcome — a relay at its connection cap, or one restarting — or one that
// dropped, left `connect` waiting out the whole time and then failing in a
// `TimeoutException`, though the client had seen the socket close when it
// did: it had failed every frame waiting on that connection and called
// `onClosed`. It fails now when the socket closes, in the `RelayException`
// the client says a lost link in.
//
// One wait is kept. With `abandon` given — pairing's stop — a connection
// whose answer to the relay's challenge has gone up is waited for to the end
// of its time for the welcome even once it has closed with no word from the
// relay, as it was. The relay logs a connection in when that answer reaches
// it, and a client whose socket has closed has not learnt whether it did:
// ended at the close, the connection could still be logged in after one its
// caller went on to make as the same identity, and the relay would close
// that one (PROTOCOL §10.2).
//
// This drives the Dart client against scripted WebSocket servers, so what is
// asserted is when `connect` ends and in what, not what a relay does.
//
// Criteria, each a test below:
//   1. a connection the relay closes before it has sent anything ends
//      `connect` at once — within a second, of the five it has for the
//      welcome — in a `RelayException` that says the connection closed and
//      carries no relay code;
//   2. the same for one that breaks with no closing handshake: the socket
//      dropped under it, or a frame arrived that no WebSocket sends;
//   3. the same once its answer to the challenge has gone up, for a relay
//      that takes the answer and closes with no word;
//   4. the same for an anonymous connection (`connectAnonymous`), which
//      waits for the relay's challenge;
//   5. with `abandon` given and not completed, a connection that closes
//      before it has answered the challenge — before the challenge has come,
//      or while the answer is being made — ends at once the same way;
//   6. with `abandon` given, a connection that closes with no word from the
//      relay once its answer has gone up is waited for to the end of its
//      time for the welcome, as before: not given up, it ends then in a
//      `TimeoutException`; given up, before it closed or after, in
//      `RelayAbandoned`, and no sooner;
//   7. what the relay said first stands: its refusal followed by its close
//      is the refusal, with the relay's code and at once, with `abandon`
//      given or not, and a connection welcomed and then closed was welcomed,
//      its `onClosed` called once;
//   8. a try that ends for another reason — its time run out, or given up
//      before its answer — ends in that reason, the close `connect` then
//      makes itself changing nothing; and neither that close nor anything
//      above leaves an error nobody caught.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' show sha1;
import 'package:test/test.dart';
import 'package:z_protocol/z_protocol.dart';

/// The time a connection has for its welcome where the test is that it does
/// not wait it out, and what "at once" is held to.
const patience = Duration(seconds: 5);
const atOnce = Duration(seconds: 1);

/// The time a connection has for its welcome where the test is that it does
/// wait it out.
const held = Duration(seconds: 2);

/// The relay's first frame.
String challenge() => jsonEncode({
      't': 'challenge',
      'nonce': base64Encode(List<int>.filled(32, 7)),
      'auth': 2,
    });

/// Whether [frame], from the client, is its answer to the challenge.
bool isAuth(Object? frame) {
  try {
    final f = jsonDecode(frame as String);
    return f is Map && f['t'] == 'auth';
  } catch (_) {
    return false;
  }
}

/// A WebSocket server standing in for a relay: [script] is handed each
/// connection once it has upgraded.
Future<HttpServer> scripted(void Function(WebSocket ws) script) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  server.listen(
    (req) async => script(await WebSocketTransformer.upgrade(req)),
  );
  addTearDown(() => server.close(force: true));
  return server;
}

/// A server that upgrades each connection by hand, to keep hold of the
/// socket under the WebSocket: [script] is handed that socket once the
/// upgrade has gone down it.
Future<HttpServer> upgradedByHand(void Function(Socket socket) script) async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final sockets = <Socket>[];
  server.listen((req) async {
    final key = req.headers.value('sec-websocket-key');
    final accept = base64Encode(
      sha1
          .convert(utf8.encode('${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11'))
          .bytes,
    );
    final socket = await req.response.detachSocket(writeHeaders: false);
    sockets.add(socket);
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      'Upgrade: websocket\r\n'
      'Connection: Upgrade\r\n'
      'Sec-WebSocket-Accept: $accept\r\n\r\n',
    );
    await socket.flush();
    script(socket);
  });
  addTearDown(() async {
    for (final s in sockets) {
      s.destroy();
    }
    await server.close(force: true);
  });
  return server;
}

/// What one try to connect came to.
class Tried {
  /// The connection, when the relay welcomed it.
  RelayClient? client;

  /// What the try threw, when it did not.
  Object? error;

  /// How long the try took, from the call.
  Duration took = Duration.zero;

  /// When `onClosed` was called, from the call, each time it was.
  final closedAt = <Duration>[];

  /// The errors nobody caught in the zone the try ran in, until [settle]
  /// after it ended.
  final uncaught = <String>[];

  /// The try in a line, for the record.
  String get line => '${error ?? 'welcomed as "${client?.routingId}"'} '
      'after ${took.inMilliseconds} ms; onClosed at '
      '${closedAt.map((d) => '${d.inMilliseconds} ms').toList()}; '
      'uncaught: $uncaught';
}

/// How long a try's zone is watched once the try is over: what the
/// connection still does then — its close, a frame it was signing — it does
/// there.
const settle = Duration(milliseconds: 300);

/// One try to connect to the server on [port], in a zone of its own that
/// keeps what nobody caught. [then] runs once the try is over, before the
/// zone's [settle].
Future<Tried> tryConnect(
  int port, {
  required Duration timeout,
  Future<void>? abandon,
  bool anonymous = false,
  void Function()? onClosed,
  Future<void> Function(Tried t)? then,
}) async {
  final me = await ZIdentity.generate();
  final t = Tried();
  final over = Completer<void>();
  final since = Stopwatch()..start();
  runZonedGuarded(
    () async {
      void closed() {
        t.closedAt.add(since.elapsed);
        onClosed?.call();
      }

      final url = 'ws://127.0.0.1:$port';
      try {
        t.client = anonymous
            ? await RelayClient.connectAnonymous(
                url,
                me,
                timeout: timeout,
                onClosed: closed,
              )
            : await RelayClient.connect(
                url,
                me,
                timeout: timeout,
                onClosed: closed,
                abandon: abandon,
              );
      } catch (e) {
        t.error = e;
      }
      t.took = since.elapsed;
      try {
        await then?.call(t);
        // A negative check over a window, not a sleep standing in for a
        // wait: nothing is awaited here but the absence of an error.
        await Future<void>.delayed(settle);
      } finally {
        over.complete();
      }
    },
    (e, _) => t.uncaught.add('$e'),
  );
  await over.future;
  return t;
}

/// [t] ended as a connection that closed before its welcome does: in the
/// client's word for a lost link, and at once.
void expectClosedAtOnce(Tried t, String what) {
  print('$what: ${t.line}');
  expect(
    t.error,
    isA<RelayException>()
        .having((e) => e.message, 'message', 'connection closed')
        .having((e) => e.code, 'code', isNull),
    reason: '$what: it says the connection closed',
  );
  expect(
    t.took,
    lessThan(atOnce),
    reason: '$what: at once, not at the end of its time for the welcome',
  );
  expect(t.uncaught, isEmpty, reason: '$what: nothing left uncaught');
}

void main() {
  test(
    '1. a connection the relay closes before sending anything ends connect '
    'at once, in a RelayException',
    () async {
      final relay = await scripted((ws) {
        ws.listen((_) {});
        ws.close();
      });
      expectClosedAtOnce(
        await tryConnect(relay.port, timeout: patience),
        'closed with nothing sent',
      );
    },
  );

  test(
    '2. a connection that breaks with no closing handshake ends connect at '
    'once the same way',
    () async {
      // The socket dropped under the WebSocket: no close frame, as when the
      // network goes or something in front of the relay drops the
      // connection.
      final dropped = await upgradedByHand((socket) => socket.destroy());
      // A frame with a reserved opcode (0x3), which no WebSocket sends: the
      // reading side fails on it.
      final garbled = await upgradedByHand((socket) {
        socket.listen((_) {}, onError: (Object _) {});
        socket.add([0x83, 0x00]);
      });
      final tried = await Future.wait([
        tryConnect(dropped.port, timeout: patience),
        tryConnect(garbled.port, timeout: patience),
      ]);
      expectClosedAtOnce(tried[0], 'the socket dropped');
      expectClosedAtOnce(tried[1], 'a frame no WebSocket sends');
    },
  );

  test(
    '3. a relay that takes the answer to its challenge and closes with no '
    'word ends connect at once the same way',
    () async {
      var answers = 0;
      final relay = await scripted((ws) {
        ws.add(challenge());
        ws.listen((d) {
          if (!isAuth(d)) return;
          answers++;
          ws.close();
        });
      });
      final t = await tryConnect(relay.port, timeout: patience);
      expect(answers, 1, reason: 'its answer had gone up');
      expectClosedAtOnce(t, 'closed once it had answered');
    },
  );

  test(
    '4. an anonymous connection the relay closes before its challenge ends '
    'connectAnonymous at once the same way',
    () async {
      final relay = await scripted((ws) {
        ws.listen((_) {});
        ws.close();
      });
      expectClosedAtOnce(
        await tryConnect(relay.port, timeout: patience, anonymous: true),
        'anonymous, closed before the challenge',
      );
    },
  );

  test(
    '5. with abandon given and not completed, a connection that closes '
    'before it has answered ends connect at once the same way',
    () async {
      final relay = await scripted((ws) {
        ws.listen((_) {});
        ws.close();
      });
      expectClosedAtOnce(
        await tryConnect(
          relay.port,
          timeout: patience,
          abandon: Completer<void>().future,
        ),
        'abandon given, closed with nothing sent',
      );
      // The challenge and a close in one write: the client takes the close as
      // it starts to make its answer, before any has gone up.
      final frame = utf8.encode(challenge());
      expect(frame.length, lessThan(126), reason: 'a length one byte holds');
      final answering = await upgradedByHand((socket) {
        socket.listen((_) {}, onError: (Object _) {});
        socket.add([0x81, frame.length, ...frame, 0x88, 0x02, 0x03, 0xe9]);
      });
      expectClosedAtOnce(
        await tryConnect(
          answering.port,
          timeout: patience,
          abandon: Completer<void>().future,
        ),
        'abandon given, closed while its answer was being made',
      );
    },
  );

  test(
    '6. with abandon given, a connection that closes with no word once its '
    'answer has gone up is waited for to the end of its time for the welcome',
    () async {
      // Never given up: the relay takes the answer and closes.
      final neverStopped = await scripted((ws) {
        ws.add(challenge());
        ws.listen((d) {
          if (isAuth(d)) ws.close();
        });
      });
      // Given up once the answer has gone up, and closed after that.
      final answered = Completer<WebSocket>();
      final stoppedFirst = await scripted((ws) {
        ws.add(challenge());
        ws.listen((d) {
          if (isAuth(d)) answered.complete(ws);
        });
      });
      // Closed once the answer has gone up, and given up after that: when
      // the client says the connection closed.
      final closedFirst = await scripted((ws) {
        ws.add(challenge());
        ws.listen((d) {
          if (isAuth(d)) ws.close();
        });
      });
      final stopSecond = Completer<void>(), stopThird = Completer<void>();
      final tries = [
        tryConnect(
          neverStopped.port,
          timeout: held,
          abandon: Completer<void>().future,
        ),
        tryConnect(stoppedFirst.port,
            timeout: held, abandon: stopSecond.future),
        tryConnect(
          closedFirst.port,
          timeout: held,
          abandon: stopThird.future,
          onClosed: stopThird.complete,
        ),
      ];
      final ws = await answered.future;
      stopSecond.complete();
      // The stop is taken in before the close is made: what `abandon`
      // completing sets off runs before this timer does.
      await Future<void>.delayed(Duration.zero);
      await ws.close();
      final tried = await Future.wait(tries);
      final cases = [
        (tried[0], 'never given up', isA<TimeoutException>()),
        (tried[1], 'given up, then closed', isA<RelayAbandoned>()),
        (tried[2], 'closed, then given up', isA<RelayAbandoned>()),
      ];
      for (final (t, what, _) in cases) {
        print('$what: ${t.line}');
      }
      for (final (t, what, ending) in cases) {
        expect(
          t.closedAt,
          hasLength(1),
          reason: '$what: the client saw the connection close, once',
        );
        expect(
          t.closedAt.single,
          lessThan(atOnce),
          reason: '$what: and saw it early in its time for the welcome',
        );
        expect(t.error, ending, reason: '$what: how it ends');
        expect(
          t.took,
          greaterThanOrEqualTo(held),
          reason: '$what: at the end of its time for the welcome, no sooner',
        );
        expect(t.uncaught, isEmpty, reason: '$what: nothing left uncaught');
      }
    },
  );

  test(
    '7. what the relay said first stands: a refusal and then a close is the '
    'refusal, and a welcome and then a close was a welcome',
    () async {
      final refusing = await scripted((ws) {
        ws.add(challenge());
        ws.listen((d) {
          if (!isAuth(d)) return;
          ws.add(jsonEncode({'t': 'error', 'code': 'bad_auth'}));
          ws.close(4001, 'bad auth');
        });
      });
      final refusals = [
        ('refused', await tryConnect(refusing.port, timeout: patience)),
        // With no word from the relay this one would wait its time out (6).
        (
          'abandon given, refused',
          await tryConnect(
            refusing.port,
            timeout: patience,
            abandon: Completer<void>().future,
          ),
        ),
      ];
      for (final (what, t) in refusals) {
        print('$what, then closed: ${t.line}');
      }
      final welcoming = await scripted((ws) {
        ws.add(challenge());
        ws.listen((d) {
          if (!isAuth(d)) return;
          ws.add(jsonEncode({'t': 'ready', 'id': 'x'}));
          ws.close(4002, 'replaced by new connection');
        });
      });
      late bool openAfter;
      int? codeAfter;
      final welcomed = await tryConnect(
        welcoming.port,
        timeout: patience,
        then: (t) async {
          // Until the client has taken the relay's close.
          final deadline = DateTime.now().add(const Duration(seconds: 5));
          while (t.closedAt.isEmpty && DateTime.now().isBefore(deadline)) {
            await Future<void>.delayed(const Duration(milliseconds: 10));
          }
          openAfter = t.client?.isOpen ?? true;
          codeAfter = t.client?.closeCode;
        },
      );
      print('welcomed, then closed: ${welcomed.line}');
      for (final (what, t) in refusals) {
        expect(
          t.error,
          isA<RelayException>()
              .having((e) => e.message, 'message', 'auth failed: bad_auth')
              .having((e) => e.code, 'code', 'bad_auth'),
          reason: '$what: the refusal, not the close that followed it',
        );
        expect(t.took, lessThan(atOnce), reason: '$what: at once');
        expect(
          t.closedAt,
          hasLength(1),
          reason: '$what: onClosed called for the close after it, once',
        );
        expect(t.uncaught, isEmpty, reason: '$what: nothing left uncaught');
      }
      expect(welcomed.error, isNull, reason: 'the relay welcomed it');
      expect(welcomed.client?.routingId, 'x');
      expect(
        welcomed.closedAt,
        hasLength(1),
        reason: 'onClosed called for the close, once',
      );
      expect(openAfter, isFalse);
      expect(codeAfter, relayCloseReplaced, reason: "the relay's close code");
      expect(welcomed.uncaught, isEmpty, reason: 'nothing left uncaught');
    },
  );

  test(
    '8. a try whose time runs out, or that is given up, ends in that, and '
    'the close connect then makes leaves nothing uncaught',
    () async {
      const short = Duration(milliseconds: 400);
      // A relay that challenges and then says nothing more, and one that
      // says nothing at all: each answers the client's close when it comes.
      final silentAfterChallenge = await scripted((ws) {
        ws.add(challenge());
        ws.listen((_) {});
      });
      final silent = await scripted((ws) => ws.listen((_) {}));
      // And one that sends a ping and nothing else: the pong it gets back
      // says the client has the socket open and is reading it, which is
      // when the try on it is given up.
      final reading = Completer<void>();
      final pinging = await upgradedByHand((socket) {
        socket.listen(
          (bytes) {
            if (bytes.isNotEmpty && bytes[0] == 0x8A && !reading.isCompleted) {
              reading.complete();
            }
          },
          onDone: socket.destroy,
          onError: (Object _) {},
        );
        socket.add([0x89, 0x00]);
      });
      final stop = Completer<void>();
      final tries = [
        tryConnect(silentAfterChallenge.port, timeout: short),
        tryConnect(silent.port, timeout: short),
        tryConnect(silent.port, timeout: short, anonymous: true),
        tryConnect(
          silentAfterChallenge.port,
          timeout: short,
          abandon: Completer<void>().future,
        ),
        tryConnect(
          silent.port,
          timeout: short,
          abandon: Completer<void>().future,
        ),
        tryConnect(pinging.port, timeout: patience, abandon: stop.future),
      ];
      await reading.future;
      stop.complete();
      final tried = await Future.wait(tries);
      final cases = [
        (tried[0], 'no welcome', isA<TimeoutException>()),
        (tried[1], 'no challenge', isA<TimeoutException>()),
        (tried[2], 'anonymous, no challenge', isA<TimeoutException>()),
        (tried[3], 'abandon given, no welcome', isA<TimeoutException>()),
        (tried[4], 'abandon given, no challenge', isA<TimeoutException>()),
        (tried[5], 'given up before any challenge', isA<RelayAbandoned>()),
      ];
      for (final (t, what, _) in cases) {
        print('$what: ${t.line}');
      }
      for (final (t, what, ending) in cases) {
        expect(t.error, ending, reason: '$what: how it ends');
        expect(
          t.closedAt,
          hasLength(1),
          reason: '$what: the close connect made was taken while its zone '
              'was watched',
        );
        expect(t.uncaught, isEmpty, reason: '$what: nothing left uncaught');
      }
      for (final t in tried.take(5)) {
        expect(
          t.closedAt.single,
          greaterThanOrEqualTo(short),
          reason: 'closed by connect, once its time had run out',
        );
      }
      expect(tried[5].took, lessThan(atOnce), reason: 'given up: at once');
    },
  );
}
