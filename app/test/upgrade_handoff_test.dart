// Cross-version upgrade handoff, 4.11.1 -> 5.0.0 (QA, release-candidate
// sign-off). One file, run twice by .github/workflows/qa-upgrade.yml: first
// copied into a 4.11.1 checkout (Z_UPGRADE_PHASE=seed), then in this
// checkout (Z_UPGRADE_PHASE=verify), both pointed at the same Z_UPGRADE_DIR.
// The vaults the 4.11.1 code wrote are opened by the 5.0.0 code exactly as
// the app opens them at launch. The handle log keeps its data on disk
// between the two runs (KT_DATA, same seed), as the deployed log does; the
// relay is RAM-only and starts empty, as it does after a deploy. Outside
// that workflow every test here is skipped.
//
// Criteria, each a test below:
//   1. seed (4.11.1): two accounts, one with a published handle, linked
//      through that handle, with a chat in both directions; what each
//      holds is written to a manifest;
//   2. verify (5.0.0): each account opens with the same identity (routing
//      id), the handle is still owned and live, both contacts and every
//      pre-upgrade message are still there, the contact found by handle
//      still records the handle, the two can still talk, and a fresh
//      account still finds the handle in the log.
@Tags(['integration'])
@Timeout(Duration(minutes: 8))
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' show Ed25519;
import 'package:flutter_test/flutter_test.dart';
import 'package:zapp/core/chat_service.dart';
import 'package:zapp/core/handles.dart';
import 'package:zapp/core/key_transparency.dart';
import 'package:zapp/core/models.dart';
import 'package:zapp/core/transport.dart';
import 'package:zapp/core/vault.dart';
import 'package:z_protocol/z_protocol.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  HttpOverrides.global = null;

  final phase = Platform.environment['Z_UPGRADE_PHASE'];
  final upDir = Platform.environment['Z_UPGRADE_DIR'];
  final skip = (phase == null || upDir == null)
      ? 'cross-version upgrade test: run by .github/workflows/qa-upgrade.yml'
      : null;

  final root = Directory.current.parent.path;
  Process? relay;
  late int relayPort;
  Process? log;
  late int logPort;
  late Uint8List logPub;
  final logSeed = Uint8List.fromList(
    List<int>.generate(32, (i) => (i * 13 + 7) & 0xff),
  );
  final services = <ChatService>[];

  Future<int> freePort() async {
    final probe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final port = probe.port;
    await probe.close();
    return port;
  }

  Future<void> healthy(int port, String what) async {
    for (var i = 0; i < 150; i++) {
      try {
        final res = await (await HttpClient().getUrl(
          Uri.parse('http://127.0.0.1:$port/health'),
        ))
            .close();
        await res.drain<void>();
        if (res.statusCode == 200) return;
      } catch (_) {}
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    fail('$what did not start');
  }

  setUpAll(() async {
    if (skip != null) return;
    relayPort = await freePort();
    relay = await Process.start(
      'node',
      ['server.js'],
      workingDirectory: '$root${Platform.pathSeparator}server',
      environment: {
        'PORT': '$relayPort',
        'LOG_LEVEL': 'silent',
        'INTRO_NEW_PER_IP_PER_MIN': '100000',
        'INTRO_PER_RID_PER_MIN': '100000',
      },
    );
    relay!.stdout.drain<void>();
    relay!.stderr.drain<void>();
    await healthy(relayPort, 'the relay');
    final ktData = Directory('$upDir/kt-data')..createSync(recursive: true);
    logPort = await freePort();
    log = await Process.start(
      'node',
      ['server.js'],
      workingDirectory: '$root${Platform.pathSeparator}kt',
      environment: {
        'KT_MODE': 'handles',
        'KT_SEED': [
          for (final b in logSeed) b.toRadixString(16).padLeft(2, '0'),
        ].join(),
        'KT_DATA': ktData.path,
        'KT_PORT': '$logPort',
        'PUBLISH_PER_MIN': '1000000',
        'PUBLISH_PER_MIN_TOTAL': '1000000',
        'PUBLISH_PER_ACCT_PER_DAY': '1000000',
        'PUBLISH_NEW_ACCOUNTS_PER_MIN': '1000000',
        'PUBLISH_NEW_ACCOUNTS_PER_ADDR_PER_MIN': '1000000',
      },
    );
    log!.stdout.transform(utf8.decoder).listen((l) => stdout.write('[kt] $l'));
    log!.stderr.transform(utf8.decoder).listen((l) => stderr.write('[kt] $l'));
    await healthy(logPort, 'the handle log');
    logPub = Uint8List.fromList(
      (await (await Ed25519().newKeyPairFromSeed(logSeed)).extractPublicKey())
          .bytes,
    );
  });

  tearDownAll(() async {
    for (final s in services) {
      s.dispose();
      await s.transport.stop().timeout(
            const Duration(seconds: 10),
            onTimeout: () {},
          );
    }
    relay?.kill();
    log?.kill();
  });

  HandleConfig handleCfg() =>
      HandleConfig(logUrl: 'http://127.0.0.1:$logPort', logPubB64: b64(logPub));

  Future<void> waitUntil(
    FutureOr<bool> Function() cond, {
    Duration timeout = const Duration(seconds: 60),
    required String what,
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!await cond()) {
      if (DateTime.now().isAfter(deadline)) {
        throw TimeoutException('condition not met: $what');
      }
      await Future<void>.delayed(const Duration(milliseconds: 40));
    }
  }

  void fast(ChatService s) {
    final h = s.handles;
    h.claimDelayMin = const Duration(milliseconds: 150);
    h.claimDelayMax = const Duration(milliseconds: 400);
    h.startDelayMin = const Duration(milliseconds: 50);
    h.startDelayMax = const Duration(milliseconds: 100);
    h.foregroundDelayMin = const Duration(milliseconds: 50);
    h.foregroundDelayMax = const Duration(milliseconds: 150);
    h.drainQuiet = const Duration(milliseconds: 400);
    h.drainEvery = const Duration(minutes: 30);
  }

  /// Opens (or creates) the account kept in Z_UPGRADE_DIR/[name] the way
  /// the app does at launch: the vault, then the identity it holds.
  Future<ChatService> boot(String name, {bool fresh = false}) async {
    final dir = Directory('$upDir/$name')..createSync(recursive: true);
    final v = await Vault.open(rootOverride: dir);
    final stored = await v.kvGet('identity');
    final ZIdentity identity;
    if (stored == null) {
      expect(fresh, isTrue, reason: '$name has no identity in its vault');
      identity = await ZIdentity.generate();
      await v.kvPut('identity', jsonEncode(identity.toJson()));
    } else {
      identity = await ZIdentity.fromJson(
        (jsonDecode(stored) as Map).cast<String, Object?>(),
      );
    }
    final svc = await ChatService.init(
      vault: v,
      identity: identity,
      displayName: name,
      transport: Transport(
        identity: identity,
        serverUrl: 'ws://127.0.0.1:$relayPort',
      ),
      ktConfig: KtConfig.off,
      handleConfig: handleCfg(),
    );
    fast(svc);
    services.add(svc);
    return svc;
  }

  bool up(ChatService s) =>
      s.transport.isConnected && s.transport.isSenderConnected;

  Future<void> connected(List<ChatService> ss) => waitUntil(
        () => ss.every(up),
        what: '${ss.map((s) => s.displayName).join(', ')} connected',
      );

  List<String> texts(ChatService s, String rid) => [
        for (final m in s.messagesByChat[rid] ?? const <ChatMessage>[])
          if (m.kind == 'text') m.body,
      ];

  File manifestFile() => File('$upDir/manifest.json');

  test('seed (4.11.1): two accounts, a handle, a chat', () async {
    expect(phase, 'seed', reason: 'this test only seeds');
    final olga = await boot('Olga', fresh: true);
    final rick = await boot('Rick', fresh: true);
    await connected([olga, rick]);

    final draft =
        await olga.handles.prepareClaim(Handle.parse('olga.22'), pow: 16);
    await olga.handles.commitClaim(draft);
    await waitUntil(
      () => olga.handles.own?.phase == HandlePhase.live,
      what: 'olga.22 published',
    );
    await waitUntil(() => olga.handles.drains >= 1, what: 'mailbox drained');

    final found = await rick.handles.find('olga.22');
    await rick.handles.request(found);
    await waitUntil(() async {
      await olga.handles.drain();
      return olga.requestsByRid.containsKey(rick.myRid);
    }, what: 'Olga filing the request');
    await olga.acceptRequest(rick.myRid);
    await waitUntil(
      () =>
          rick.contacts.containsKey(olga.myRid) &&
          rick.handles.outgoing.every((o) => o.handle != 'olga.22'),
      what: 'Rick linked to Olga through olga.22',
    );

    const fromRick = 'before the upgrade, from Rick';
    const fromOlga = 'before the upgrade, from Olga';
    await rick.sendText(olga.myRid, fromRick);
    await waitUntil(
      () => texts(olga, rick.myRid).contains(fromRick),
      what: 'Olga received the pre-upgrade message',
    );
    await olga.sendText(rick.myRid, fromOlga);
    await waitUntil(
      () => texts(rick, olga.myRid).contains(fromOlga),
      what: 'Rick received the pre-upgrade message',
    );

    final manifest = {
      'Olga': {
        'rid': olga.myRid,
        'handle': olga.handles.own!.handle.canonical,
        'introRid': olga.handles.own!.introRid,
        'contacts': olga.contacts.keys.toList(),
        'texts': texts(olga, rick.myRid),
      },
      'Rick': {
        'rid': rick.myRid,
        'contacts': rick.contacts.keys.toList(),
        'texts': texts(rick, olga.myRid),
        'via': await rick.handleViaOf(olga.myRid),
      },
    };
    manifestFile().writeAsStringSync(jsonEncode(manifest));
    print('UPGRADE-SEED ${jsonEncode(manifest)}');
  }, skip: skip ?? (phase == 'seed' ? null : 'seed phase only'));

  test('verify (5.0.0): identities, chats and the handle survive', () async {
    expect(phase, 'verify', reason: 'this test only verifies');
    final m = (jsonDecode(manifestFile().readAsStringSync()) as Map)
        .cast<String, Object?>();
    final mo = (m['Olga'] as Map).cast<String, Object?>();
    final mr = (m['Rick'] as Map).cast<String, Object?>();

    final olga = await boot('Olga');
    final rick = await boot('Rick');
    // Identities: the same routing ids the 4.11.1 build had.
    expect(olga.myRid, mo['rid']);
    expect(rick.myRid, mr['rid']);
    // Chats load the way main.dart preloads them at launch.
    for (final s in [olga, rick]) {
      for (final rid in [...s.contacts.keys, ...s.groups.keys]) {
        await s.loadMessages(rid);
      }
    }
    expect(olga.contacts.keys.toSet(),
        (mo['contacts'] as List).cast<String>().toSet());
    expect(rick.contacts.keys.toSet(),
        (mr['contacts'] as List).cast<String>().toSet());
    expect(texts(olga, rick.myRid),
        containsAll((mo['texts'] as List).cast<String>()));
    expect(texts(rick, olga.myRid),
        containsAll((mr['texts'] as List).cast<String>()));
    // Handle: still owned, still live, same introduction mailbox.
    expect(olga.handles.own, isNotNull, reason: 'handle lost in upgrade');
    expect(olga.handles.own!.handle.canonical, mo['handle']);
    expect(olga.handles.own!.introRid, mo['introRid']);
    expect(olga.handles.own!.phase, HandlePhase.live);
    expect(await rick.handleViaOf(olga.myRid), mr['via']);

    // Still talk after the upgrade.
    await connected([olga, rick]);
    const afterR = 'after the upgrade, from Rick';
    const afterO = 'after the upgrade, from Olga';
    await rick.sendText(olga.myRid, afterR);
    await waitUntil(
      () => texts(olga, rick.myRid).contains(afterR),
      what: 'Olga received the post-upgrade message',
    );
    await olga.sendText(rick.myRid, afterO);
    await waitUntil(
      () => texts(rick, olga.myRid).contains(afterO),
      what: 'Rick received the post-upgrade message',
    );

    // A new account still finds the handle in the log the old build wrote.
    final cara = await boot('Cara', fresh: true);
    await connected([cara]);
    final found = await cara.handles.find('olga.22');
    expect(found.handle.canonical, 'olga.22');
    expect(found.introRid, olga.handles.own!.introRid);
    print('UPGRADE-VERIFY ok rid(Olga)=${olga.myRid} handle=olga.22');
  }, skip: skip ?? (phase == 'verify' ? null : 'verify phase only'));
}
