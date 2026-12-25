// Writes the screens start and do not wait for (issue #84).
//
// markChatOpened is awaited by the chat screen, and refresh and pump are
// not: each is a round trip the screen does not block on. All three return
// when the vault has already closed, and a write that meets a closed vault
// mid-way is the screen going away rather than an error.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/connect_invites.dart';
import 'package:zapp/core/handles.dart';
import 'package:zapp/core/key_transparency.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  final temps = <Directory>[];
  final services = <ChatService>[];

  tearDown(() async {
    for (final s in services) {
      try {
        s.dispose();
      } catch (_) {}
      await s.transport.stop();
      if (s.vault.db.isOpen) await s.vault.db.close();
    }
    services.clear();
    for (final d in temps) {
      if (d.existsSync()) d.deleteSync(recursive: true);
    }
    temps.clear();
  });

  Future<ChatService> open() async {
    final dir = await Directory.systemTemp.createTemp('z_closed_');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final me = await ZIdentity.generate();
    await vault.kvPut('identity', jsonEncode(me.toJson()));
    final svc = await ChatService.init(
      vault: vault,
      identity: me,
      displayName: 'Finn',
      transport: Transport(identity: me, serverUrl: 'ws://127.0.0.1:1'),
    );
    services.add(svc);
    return svc;
  }

  test('a closed vault: markChatOpened and pump return', () async {
    final svc = await open();
    await svc.vault.db.close();
    await svc.markChatOpened('someone');
    final invites = ConnectInvites(svc);
    await invites.pump();
    invites.dispose();
  });

  test('refresh returns when the vault closes under its write', () async {
    final dir = await Directory.systemTemp.createTemp('z_refresh_');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final id = await ZIdentity.generate();
    final fetch = _CloseOnGet(vault);
    final handles = HandleService(
      vault: vault,
      host: _Host(id),
      fetcher: fetch,
      config: HandleConfig(
        logUrl: 'http://127.0.0.1:9',
        logPubB64: b64(Uint8List(32)),
      ),
    );
    handles.own = OwnHandle(
      handle: Handle.parse('alice.42'),
      label: Uint8List(32),
      ownerSeed: Uint8List(32),
      introSeed: Uint8List(32),
      pow: 20,
      rc: Uint8List(32),
      version: 1,
      phase: HandlePhase.live,
    );
    await handles.refresh();
    expect(fetch.closed, isTrue, reason: 'the lookup met a closing vault');
    handles.dispose();
  });
}

class _CloseOnGet implements KtFetcher {
  _CloseOnGet(this.vault);
  final Vault vault;
  bool closed = false;

  @override
  Future<KtResponse> get(Uri url) async {
    await vault.db.close();
    closed = true;
    return KtResponse(500, '{}');
  }

  @override
  Future<KtResponse> post(Uri url, String jsonBody) async =>
      KtResponse(500, '{}');
}

class _Host implements HandleHost {
  _Host(this.identity);

  @override
  final ZIdentity identity;

  @override
  String get myRid => 'me';

  @override
  String get displayName => 'Ada';

  @override
  String get relayUrl => 'ws://127.0.0.1:1';

  @override
  bool get holdsRoot => true;

  @override
  Future<void> sendStamped({
    required String to,
    required String id,
    required String payload,
    required String pow,
  }) async {}

  @override
  Future<bool> addHandleRequest(
    ContactRequest request, {
    required String requesterRid,
    required String handle,
    bool viaLink = false,
  }) async =>
      false;

  @override
  bool isTransientFailure(Object e) => false;

  @override
  void handlesChanged() {}
}
