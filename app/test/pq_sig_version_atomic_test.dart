// The held post-quantum list signature (`cdev_pq_`) and its version
// (`cdev_pq_ver_`) are written in one transaction, at both places that hold
// one: an inbound signature that is held, and one kept beside it for a list
// still on its way, promoted when that list installs. As two writes, a crash
// or a refused write between them left one signature beside another one's
// version.
//
// No relay: envelopes are carried from each sender's outbox to the other.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart' show DatabaseException;
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/chat_service.dart';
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

  Future<ChatService> makeClient(String name) async {
    final dir = await Directory.systemTemp.createTemp('z_pqatomic_${name}_');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final identity = await ZIdentity.generate();
    await vault.kvPut('identity', jsonEncode(identity.toJson()));
    final svc = await ChatService.init(
      vault: vault,
      identity: identity,
      displayName: name,
      transport: Transport(identity: identity, serverUrl: 'ws://127.0.0.1:1'),
    );
    // The list signature goes out with the list, not two hours later.
    svc.pqListDelay = Duration.zero;
    services.add(svc);
    return svc;
  }

  Future<int> carry(ChatService from, ChatService to) async {
    final rows = await from.vault.db.query(
      'outbox',
      where: 'rid = ?',
      whereArgs: [to.myRid],
      orderBy: 'seq',
    );
    for (final r in rows) {
      await from.vault.db.delete(
        'outbox',
        where: 'seq = ?',
        whereArgs: [r['seq']],
      );
    }
    for (final r in rows) {
      await to.debugInbound(
        RelayInbound(
          id: r['id'] as String,
          from: '',
          payload: r['payload'] as String,
          serverTs: DateTime.now().millisecondsSinceEpoch,
        ),
      );
    }
    return rows.length;
  }

  Future<void> settle(ChatService x, ChatService y) async {
    for (var i = 0; i < 8; i++) {
      await x.drainGroupFanoutForTest();
      await y.drainGroupFanoutForTest();
      if (await carry(x, y) + await carry(y, x) == 0) return;
    }
  }

  /// The held signature and its version, read together.
  Future<Map<String, String?>> heldPair(ChatService x, String rid) async {
    final kv = await x.vault.kvGetMany(['cdev_pq_$rid', 'cdev_pq_ver_$rid']);
    return {'sig': kv['cdev_pq_$rid'], 'ver': kv['cdev_pq_ver_$rid']};
  }

  /// Refuses every write of a held list-signature version, as a store that
  /// fails between the two writes would.
  Future<void> refuseVersionWrites(ChatService x) => x.vault.db.execute(
        "CREATE TRIGGER refuse_pq_ver BEFORE INSERT ON kv "
        "WHEN NEW.k LIKE 'p:cdev_pq_ver_%' "
        "BEGIN SELECT RAISE(ABORT, 'refused'); END",
      );

  Future<void> allowVersionWrites(ChatService x) =>
      x.vault.db.execute('DROP TRIGGER refuse_pq_ver');

  Future<void> linkDevice(ChatService y, String id) async {
    final acct = await y.accountIdentity();
    final d = await ZIdentity.generate();
    await y.addMyDevice(
      await acct.signDeviceCert(
        deviceEdPub: d.edPub,
        deviceXPub: d.xPub,
        deviceId: id,
      ),
    );
  }

  /// Alice and Ben, talking, Ben with a linked device, so Alice holds Ben's
  /// list (version 2) and its signature.
  Future<(ChatService, ChatService)> paired(String tag) async {
    final alice = await makeClient('alice$tag');
    final ben = await makeClient('ben$tag');
    await alice.addContactFromCode(await ben.myContactCode());
    await ben.addContactFromCode(await alice.myContactCode());
    await settle(alice, ben);
    await alice.sendText(ben.myRid, 'hi');
    await ben.sendText(alice.myRid, 'hi back');
    await settle(alice, ben);
    await linkDevice(ben, 'laptop');
    await settle(alice, ben);
    return (alice, ben);
  }

  /// Ben's next list and its signature, with the list kept from Alice: what
  /// is in Ben's outbox for her is taken out and returned, to be carried
  /// later. The signature reaches Alice first, as a device of Ben's sends it,
  /// after Ben claims the new version so it counts as one his list can be at.
  Future<(List<Map<String, Object?>>, String, int)> nextListHeldBack(
    ChatService alice,
    ChatService ben,
  ) async {
    final rid = ben.myRid;
    await linkDevice(ben, 'tablet');
    final held = await ben.vault.db.query(
      'outbox',
      where: 'rid = ?',
      whereArgs: [alice.myRid],
      orderBy: 'seq',
    );
    await ben.vault.db.delete(
      'outbox',
      where: 'rid = ?',
      whereArgs: [alice.myRid],
    );
    final next = (await ben.vault.kvGet('own_list_mlsig'))!;
    final nextVersion = (jsonDecode(next) as Map)['ver'] as int;
    await alice.debugRecordClaim(rid, rid, nextVersion);
    await alice.debugReceivePqListSignature(rid, next);
    expect(alice.debugNextPqListVersion(rid), nextVersion,
        reason: 'kept beside the held one, for the list on its way');
    return (held, next, nextVersion);
  }

  /// [rows], held back by [nextListHeldBack], delivered to [to].
  Future<void> deliver(List<Map<String, Object?>> rows, ChatService to) async {
    for (final r in rows) {
      await to.debugInbound(
        RelayInbound(
          id: r['id'] as String,
          from: '',
          payload: r['payload'] as String,
          serverTs: DateTime.now().millisecondsSinceEpoch,
        ),
      );
    }
  }

  test('an inbound signature and its version are held together', () async {
    final (alice, ben) = await paired('a');
    final rid = ben.myRid;
    final genuine = await heldPair(alice, rid);
    expect(genuine['sig'], isNotNull, reason: 'the premise: a signature held');
    expect(genuine['ver'], '2');
    expect(alice.deviceAssuranceWith(rid), DeviceAssurance.hybrid);

    // With none held, the next one is held whatever it is.
    await alice.vault.kvDelete('cdev_pq_$rid');
    await alice.vault.kvDelete('cdev_pq_ver_$rid');
    final acct = base64Encode(alice.contacts[rid]!.accountEd);
    final forged = jsonEncode({
      'acct': acct,
      'ver': 2,
      'mlsig': base64Encode(List<int>.filled(mlDsaSignatureBytes, 7)),
    });
    await alice.debugReceivePqListSignature(rid, forged);
    expect(await heldPair(alice, rid), {'sig': forged, 'ver': '2'});

    // A refused write of the version leaves the pair as it was: the
    // signature is not replaced on its own.
    await alice.vault.kvDelete('cdev_pq_$rid');
    await alice.vault.kvDelete('cdev_pq_ver_$rid');
    final before = await heldPair(alice, rid);
    expect(before, {'sig': null, 'ver': null});
    await refuseVersionWrites(alice);
    await expectLater(
      alice.debugReceivePqListSignature(rid, forged),
      throwsA(isA<DatabaseException>()),
    );
    expect(await heldPair(alice, rid), before,
        reason: 'neither value landed when the version could not be written');

    // And over a pair already held, a refused replacement keeps both old
    // values.
    await allowVersionWrites(alice);
    await alice.debugReceivePqListSignature(rid, forged);
    final kept = await heldPair(alice, rid);
    expect(kept, {'sig': forged, 'ver': '2'});
    await refuseVersionWrites(alice);
    final other = jsonEncode({
      'acct': acct,
      'ver': 2,
      'mlsig': base64Encode(List<int>.filled(mlDsaSignatureBytes, 8)),
    });
    await expectLater(
      alice.debugReceivePqListSignature(rid, other),
      throwsA(isA<DatabaseException>()),
    );
    expect(await heldPair(alice, rid), kept, reason: 'the old pair, whole');
    await allowVersionWrites(alice);

    // A pair an earlier build wrote, one key at a time, reads as before.
    await alice.vault.kvPut('cdev_pq_$rid', genuine['sig']!, sensitive: false);
    await alice.vault.kvPut(
      'cdev_pq_ver_$rid',
      genuine['ver']!,
      sensitive: false,
    );
    expect(await heldPair(alice, rid), genuine);
  });

  test('a promoted signature and its version are held together', () async {
    final (alice, ben) = await paired('b');
    final rid = ben.myRid;
    final held = await heldPair(alice, rid);
    expect(held['sig'], isNotNull, reason: 'the premise: a signature held');

    final (rows, next, nextVersion) = await nextListHeldBack(alice, ben);
    expect(nextVersion, int.parse(held['ver']!) + 1);
    expect(await heldPair(alice, rid), held);

    await deliver(rows, alice);
    expect(await alice.heldContactListVersion(rid), nextVersion);
    expect(await heldPair(alice, rid), {'sig': next, 'ver': '$nextVersion'},
        reason: 'the kept signature took the held one\'s place, with its '
            'version');
    expect(alice.debugNextPqListVersion(rid), isNull);
  });

  test('a refused promotion leaves the held pair as it was', () async {
    final (alice, ben) = await paired('c');
    final rid = ben.myRid;
    final held = await heldPair(alice, rid);
    expect(held['sig'], isNotNull, reason: 'the premise: a signature held');

    final (rows, _, nextVersion) = await nextListHeldBack(alice, ben);
    expect(nextVersion, int.parse(held['ver']!) + 1);

    await refuseVersionWrites(alice);
    await deliver(rows, alice);
    expect(await heldPair(alice, rid), held,
        reason: 'neither value moved when the version could not be written');
    await allowVersionWrites(alice);
  });
}
