import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:z_protocol/z_protocol.dart';

import 'models.dart';

/// One try to bring up a half of the link. It is the link's while [Transport]
/// names it, and nobody's once the link is stopped, its route changes, or the
/// next try is made.
class _Dial {
  final _givenUp = Completer<void>();

  /// Its connection closed, or the try threw: said once.
  bool failed = false;

  Future<void> get givenUp => _givenUp.future;
  void giveUp() => _givenUp.complete();
}

/// Maintains this device's links to the relay with exponential-backoff
/// reconnection: the authenticated link, which owns this device's mailbox and
/// carries everything the relay may attribute to it (receiving, acks, push
/// registration, the few unsealed legacy sends); and the anonymous link,
/// which never authenticates and carries every sealed envelope this device
/// sends. The split is what makes sealed sender true against the relay
/// process and not only against its stored data: a sealed envelope names no
/// sender, but a connection that authenticated has an identity, and a relay
/// that logged (connection, destination) would have had the social graph
/// sealed sender exists to withhold (§12.1, THREAT_MODEL R21). A sealed
/// envelope is never sent on the authenticated link — when the anonymous
/// link is down the send fails and the outbox retries, rather than falling
/// back to the link that would attribute it.
///
/// All payloads passing through here are already end-to-end encrypted;
/// losing either link never loses data — unsent messages wait in the device
/// outbox, undelivered ones in relay RAM.
class Transport extends ChangeNotifier {
  final ZIdentity identity;
  String serverUrl;

  /// The authenticated link's state — what the UI shows.
  LinkStatus status = LinkStatus.disconnected;

  /// What the last try to connect failed with, null once one succeeds. The
  /// error itself, for the screen to say in its reader's words
  /// (`relayOfflineText`): until 2026-10-31 it was the error's text, and
  /// Settings showed it as it came.
  Object? lastError;

  RelayClient? _client;
  bool _shouldRun = false;
  int _attempt = 0;
  Timer? _retryTimer;

  /// The last try to sign in, until it is up; and the anonymous one under
  /// way. What a try comes to counts only while it is named here ([_Dial]).
  /// Until 2026-12-24 it always did: one made directly while the WireGuard
  /// tunnel was coming up became the link when it was answered, and stayed
  /// direct with Settings saying Protected; one that had run out of time
  /// took the next one's link down when its connection closed at last; and a
  /// link stopped while it dialled came up.
  _Dial? _dial;
  _Dial? _senderDial;

  /// The anonymous sender link.
  RelayClient? _sender;
  int _senderAttempt = 0;
  Timer? _senderRetry;
  bool _announcedUp = false;

  /// Opaque push token (FCM on Android, APNs on iOS), if push is enabled.
  /// Re-registered on every (re)connect because the relay holds tokens in RAM
  /// only.
  String? _pushToken;

  /// Which push service [_pushToken] belongs to, as the relay's
  /// `push-register` names it: 'android' (FCM), or 'apns-production' /
  /// 'apns-sandbox' (APNs, and which of Apple's environments).
  String _pushPlatform = 'android';

  /// The relay may hold a token for this device that it must forget: push
  /// was turned off, or notifications were taken away. Said on this
  /// connection or, offline, on the next one, and again until the relay
  /// answers. Until phase 41 a withdrawal made while the link was down was
  /// dropped on the floor — `unregisterPush` found no socket and returned —
  /// and the relay went on waking the device through Google for every
  /// message until the token aged out, thirty days later.
  bool _pushWithdrawDue = false;

  /// The token the relay acknowledged on THIS connection, if any.
  String? _pushConfirmed;

  /// A token the relay refused for good (`bad_push`, `push_refused`): not
  /// offered again on this run.
  String? _pushRefused;
  Future<void>? _pushOp;
  Timer? _pushRetry;

  /// How long a push frame that failed waits before it is tried again on a
  /// connection that stayed up.
  static const Duration pushRetryDelay = Duration(seconds: 30);

  /// Called once the relay has acknowledged a withdrawal ([unregisterPush]).
  void Function()? onPushWithdrawn;

  /// A withdrawal is waiting for the relay's answer.
  bool get pushWithdrawalPending => _pushWithdrawDue;

  /// Wired by ChatService.
  void Function(RelayInbound msg)? onMessage;
  void Function(DeliveredReceipt r)? onDelivered;
  void Function()? onConnected;

  Transport({required this.identity, required this.serverUrl});

  /// [start] was called and [stop] has not been since.
  bool get isRunning => _shouldRun;

  Future<void>? _hold;

  /// Holds every dial until [gate] completes (it may fail: the dial goes
  /// ahead all the same). Used at start-up so the relay is not dialled
  /// before the WireGuard tunnel attempt has finished; the caller bounds
  /// how long [gate] can take.
  void holdUntil(Future<void> gate) {
    late final Future<void> held;
    held = gate.catchError((Object _) {}).whenComplete(() {
      if (!identical(_hold, held)) return;
      _hold = null;
      if (_shouldRun) {
        _connect();
        _connectSender();
      }
    });
    _hold = held;
  }

  /// A dial is being held by [holdUntil].
  bool get isHeld => _hold != null;

  bool get isConnected =>
      status == LinkStatus.connected && (_client?.isOpen ?? false);

  /// The anonymous link is up: sealed envelopes can go.
  bool get isSenderConnected => _sender?.isOpen ?? false;

  void start() {
    _shouldRun = true;
    _connect();
    _connectSender();
  }

  Future<void> stop() async {
    _shouldRun = false;
    _retryTimer?.cancel();
    _senderRetry?.cancel();
    _pushRetry?.cancel();
    _announcedUp = false;
    // The tries under way go with it: one the relay has not had its answer
    // from yet is closed now, and signs in nowhere; one that comes up all the
    // same is closed as it does.
    _dial?.giveUp();
    _dial = null;
    _senderDial = null;
    final c = _client;
    _client = null;
    final sn = _sender;
    _sender = null;
    // Said before the closes are waited for: a [start] made meanwhile is
    // under way by then, and is not to be told that the link is down.
    _setStatus(LinkStatus.disconnected);
    if (c != null) await c.close();
    if (sn != null) await sn.close();
  }

  /// Change relay and reconnect.
  Future<void> setServer(String url) async {
    serverUrl = url;
    await stop();
    start();
  }

  /// Force an immediate reconnect attempt (e.g. app resumed).
  void nudge() {
    if (!_shouldRun) return;
    if (status == LinkStatus.disconnected) {
      _attempt = 0;
      _retryTimer?.cancel();
      _connect();
    }
    if (!isSenderConnected && _senderDial == null) {
      _senderAttempt = 0;
      _senderRetry?.cancel();
      _connectSender();
    }
  }

  /// `onConnected` fires once per outage, when BOTH links are up: the
  /// service flushes its outbox on it, and an outbox flushed while the
  /// anonymous link was still down would only fail every sealed row and
  /// wait for the next sweep.
  void _maybeAnnounceUp() {
    if (_announcedUp || !isConnected || !isSenderConnected) return;
    _announcedUp = true;
    onConnected?.call();
  }

  Future<void> _connectSender() async {
    if (!_shouldRun ||
        _hold != null ||
        _senderDial != null ||
        isSenderConnected) {
      return;
    }
    final dial = _senderDial = _Dial();
    RelayClient? mine;
    void failed() {
      if (!identical(_senderDial, dial)) return;
      _senderDial = null;
      _sender = null;
      _scheduleSenderRetry();
    }

    final RelayClient sender;
    try {
      sender = await RelayClient.connectAnonymous(
        serverUrl,
        identity,
        onClosed: () {
          if (mine == null) {
            failed();
          } else if (identical(_sender, mine)) {
            _handleSenderClosed();
          }
        },
      );
    } catch (_) {
      failed();
      return;
    }
    if (!identical(_senderDial, dial)) {
      unawaited(sender.close());
      return;
    }
    _senderDial = null;
    _sender = mine = sender;
    _senderAttempt = 0;
    _maybeAnnounceUp();
  }

  void _handleSenderClosed() {
    _sender = null;
    _announcedUp = false;
    if (_shouldRun) _scheduleSenderRetry();
  }

  void _scheduleSenderRetry() {
    if (!_shouldRun) return;
    _senderRetry?.cancel();
    final delay = Duration(
      milliseconds: (1000 * pow(2, min(_senderAttempt, 5))).toInt() +
          Random().nextInt(500),
    );
    _senderAttempt++;
    _senderRetry = Timer(delay, _connectSender);
  }

  Future<void> _connect() async {
    if (!_shouldRun ||
        _hold != null ||
        status == LinkStatus.connecting ||
        isConnected) {
      return;
    }
    _setStatus(LinkStatus.connecting);
    final dial = _dial = _Dial();
    RelayClient? mine;
    final RelayClient client;
    try {
      client = await RelayClient.connect(
        serverUrl,
        identity,
        abandon: dial.givenUp,
        onClosed: () {
          if (mine == null) {
            // Before it was up. [RelayClient.connect] may wait on, for a
            // connection that closed once it had answered: the link does not.
            _dialFailed(dial, RelayException('connection closed'));
          } else if (identical(_client, mine)) {
            _handleClosed();
          }
        },
      );
    } catch (e) {
      _dialFailed(dial, e);
      return;
    }
    if (!identical(_dial, dial) || dial.failed) {
      unawaited(client.close());
      return;
    }
    _dial = null;
    _client = mine = client;
    _attempt = 0;
    lastError = null;
    client.messages.listen((m) => onMessage?.call(m));
    client.delivered.listen((r) => onDelivered?.call(r));
    _setStatus(LinkStatus.connected);
    _maybeAnnounceUp();
    // A new connection: whatever the relay acknowledged on the last one is
    // said again — a registration because the relay keeps tokens in RAM,
    // a withdrawal that never got its answer because that is the point.
    _pushConfirmed = null;
    _syncPush();
  }

  /// [dial] did not bring the link up. A connection the relay closes over a
  /// refusal says so twice, the close and then why. The why is what Settings
  /// shows, whichever of the two is heard last: [RelayClient.connect] closes
  /// the socket after the refusal, and that close can be heard after the
  /// refusal. The next try is scheduled once.
  void _dialFailed(_Dial dial, Object e) {
    if (!identical(_dial, dial)) return;
    // A close with nothing else said does not replace a reason this try
    // already has. The reason does replace that close.
    if (dial.failed && _connectionClosed(e) && !_connectionClosed(lastError)) {
      return;
    }
    lastError = e;
    if (dial.failed) {
      notifyListeners();
      return;
    }
    dial.failed = true;
    _client = null;
    _setStatus(LinkStatus.disconnected);
    _scheduleRetry();
  }

  /// The socket closed before the link was up, and nothing said why: what
  /// [onClosed] reports, and what [RelayClient.connect] throws when a
  /// connection closes with no refusal.
  bool _connectionClosed(Object? e) => switch (e) {
        RelayException(code: null, message: 'connection closed') => true,
        _ => false,
      };

  void _handleClosed() {
    _client = null;
    _announcedUp = false;
    _pushRetry?.cancel();
    if (_shouldRun) {
      _setStatus(LinkStatus.disconnected);
      _scheduleRetry();
    }
  }

  void _scheduleRetry() {
    if (!_shouldRun) return;
    _retryTimer?.cancel();
    final delay = Duration(
      milliseconds:
          (1000 * pow(2, min(_attempt, 5))).toInt() + Random().nextInt(500),
    );
    _attempt++;
    _retryTimer = Timer(delay, _connect);
  }

  /// Sends one envelope. Resolves once the relay holds it (it stays held
  /// until the recipient acknowledges it). Throws if the link it must use is
  /// not connected or the relay rejected it. It used to say whether the
  /// recipient was online at that moment; the relay no longer tells any
  /// sender, and nothing here read it.
  ///
  /// A sealed envelope goes on the anonymous link and nowhere else. The
  /// unsealed legacy form carries the sender inside the frame already, so
  /// it goes on the authenticated link, which the relay stamps.
  Future<void> send({
    required String to,
    required String id,
    required String payload,
  }) {
    final c = SealedEnvelope.looksSealed(payload) ? _sender : _client;
    if (c == null || !c.isOpen) {
      throw RelayException('not connected');
    }
    return c.send(to: to, id: id, payload: payload);
  }

  /// A request to an introduction mailbox (PROTOCOL §21.7, §21.8): a sealed
  /// envelope with its proof-of-work stamp [pow], on an anonymous connection
  /// opened for it alone and closed after — never the authenticated link,
  /// which would put this account's routing id beside the handle's mailbox,
  /// and not the long-lived anonymous one either: once the request is
  /// accepted, that link carries this account's envelopes to the account the
  /// handle introduced, and one connection sending to both the handle's
  /// mailbox and that account would tell the relay which account holds the
  /// handle. Throws a [RelayPowRequired] when the relay wants another stamp,
  /// and `RelayException('not connected')` when the relay cannot be reached.
  Future<void> sendStamped({
    required String to,
    required String id,
    required String payload,
    required String pow,
  }) async {
    if (!SealedEnvelope.looksSealed(payload)) {
      throw ArgumentError('a stamped send is a sealed envelope');
    }
    final RelayClient c;
    try {
      c = await RelayClient.connectAnonymous(serverUrl, identity);
    } catch (_) {
      throw RelayException('not connected');
    }
    try {
      await c.send(to: to, id: id, payload: payload, pow: pow);
    } finally {
      await c.close();
    }
  }

  void ackReceived({required String id, required String from}) {
    try {
      _client?.ackReceived(id: id, from: from);
    } catch (_) {}
  }

  /// Store this device's push token and register it now if connected. It is
  /// re-registered automatically on every future reconnect. Null forgets it
  /// here and says nothing to the relay — [unregisterPush] does that.
  void setPushToken(String? token, {String platform = 'android'}) {
    _pushToken = token;
    _pushPlatform = platform;
    if (token != null) _pushWithdrawDue = false;
    _syncPush();
  }

  /// Turn push off for this identity and tell the relay to forget the token —
  /// now if the link is up, otherwise as soon as it is, and again on every
  /// connection until the relay answers ([pushWithdrawalPending],
  /// [onPushWithdrawn]).
  void unregisterPush() {
    _pushToken = null;
    _pushWithdrawDue = true;
    _syncPush();
  }

  /// Bring what the relay holds for this device in line with what it should,
  /// one push frame at a time, on the authenticated link — which is the
  /// identity the relay keys a token by. Re-run when a frame is answered or
  /// fails, on every connection, and when the wanted state changes.
  void _syncPush() {
    if (_pushOp != null) return; // re-run when the frame in flight settles
    final c = _client;
    if (c == null || !c.isOpen || status != LinkStatus.connected) return;
    final token = _pushToken;
    final Future<void> op;
    if (token != null) {
      if (token == _pushConfirmed || token == _pushRefused) return;
      op = c.registerPushAcked(token: token, platform: _pushPlatform);
    } else if (_pushWithdrawDue) {
      op = c.unregisterPushAcked();
    } else {
      return;
    }
    _pushRetry?.cancel();
    var retry = false;
    _pushOp = op.then(
      (_) {
        if (token != null) {
          _pushConfirmed = token;
        } else {
          _withdrawn();
        }
      },
      onError: (Object e) {
        // The relay's code ([RelayException.code], PROTOCOL §12.2), and the
        // message only for what the client says itself, which names none.
        // Until 2026-11-01 the message alone was read, which held the code.
        final code = e is RelayException ? (e.code ?? e.message) : '';
        if (token == null && code == 'unknown_frame') {
          // A relay with no push at all: it holds no token to forget.
          _withdrawn();
        } else if (token != null &&
            (code == 'bad_push' ||
                code == 'push_refused' ||
                code == 'unknown_frame')) {
          // Refused for good — or a relay with no push at all: asking again
          // would be answered the same way.
          _pushRefused = token;
        } else {
          retry = true; // a timeout, a refusal of the moment, a closed link
        }
      },
    ).whenComplete(() {
      _pushOp = null;
      if (retry && identical(c, _client)) {
        // Not at once: a refusal of the moment (`rate_limited`, `internal`)
        // comes straight back, and answering it straight back is a loop.
        // A new connection, or a change in what is wanted, tries sooner.
        if (isConnected && _shouldRun) {
          _pushRetry = Timer(pushRetryDelay, _syncPush);
        }
        return;
      }
      // The wanted state may have moved while this was out, and so may the
      // link: a connection made since has had no frame of its own yet.
      _syncPush();
    });
  }

  void _withdrawn() {
    _pushConfirmed = null;
    if (_pushToken != null || !_pushWithdrawDue) return; // superseded
    _pushWithdrawDue = false;
    try {
      onPushWithdrawn?.call();
    } catch (_) {}
  }

  void _setStatus(LinkStatus s) {
    if (status != s) {
      status = s;
      notifyListeners();
    }
  }
}
