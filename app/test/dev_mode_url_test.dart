// Developer-mode log and witness addresses (issue #94).
//
// A remote address has to be https. http is only loopback, which is what a
// test and a local log use. setConfig is the door the settings screen uses,
// and a restore runs the same check: a half witness is not written back
// beside a log that is itself acceptable.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:z_protocol/z_protocol.dart';
import 'package:zapp/core/handles.dart';
import 'package:zapp/core/key_transparency.dart';
import 'package:zapp/core/vault.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  final temps = <Directory>[];

  tearDown(() async {
    for (final d in temps) {
      if (d.existsSync()) d.deleteSync(recursive: true);
    }
    temps.clear();
  });

  String key() => b64(Uint8List(32));

  test('a remote log or witness address has to be https', () {
    expect(serviceUrlSchemeProblem(''), isNull);
    expect(serviceUrlSchemeProblem('https://handles.example'), isNull);
    expect(serviceUrlSchemeProblem('http://127.0.0.1:9'), isNull);
    expect(serviceUrlSchemeProblem('http://localhost:9/sth.json'), isNull);
    expect(serviceUrlSchemeProblem('http://[::1]:9/sth.json'), isNull);
    expect(serviceUrlSchemeProblem('http://handles.example'), 'urlNotHttps');
    expect(serviceUrlSchemeProblem('ftp://handles.example'), 'urlNotHttps');
    expect(serviceUrlSchemeProblem('https://'), 'urlNotHttps');
    expect(serviceUrlSchemeProblem('not a url'), 'urlNotHttps');

    final remote = HandleConfig(
      logUrl: 'http://handles.example',
      logPubB64: key(),
    );
    expect(remote.urlProblem, 'urlNotHttps');
    final witness = HandleConfig(
      logUrl: 'https://handles.example',
      logPubB64: key(),
      witnessUrl: 'http://witness.example/sth.json',
      witnessPubB64: key(),
    );
    expect(witness.urlProblem, 'urlNotHttps');
    expect(witness.witnessProblem, isNull, reason: 'the pair is whole');
    expect(
      KtConfig(logUrl: 'http://kt.example', logPubB64: key()).urlProblem,
      'urlNotHttps',
    );
    expect(
      KtConfig(logUrl: 'http://127.0.0.1:9', logPubB64: key()).urlProblem,
      isNull,
    );
  });

  test('setConfig refuses a cleartext remote address and keeps loopback',
      () async {
    final dir = await Directory.systemTemp.createTemp('z_devurl_');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final id = await ZIdentity.generate();
    final handles = HandleService(
      vault: vault,
      host: _HandleHost(id),
      fetcher: _Fetch(),
      config: HandleConfig.off,
    );
    final pub = key();
    await expectLater(
      handles.setConfig(
        HandleConfig(logUrl: 'http://handles.example', logPubB64: pub),
      ),
      throwsA(
        isA<HandleConfigInvalid>()
            .having((e) => e.reason, 'reason', 'urlNotHttps'),
      ),
    );
    expect(await vault.kvGet('handle_config'), isNull);

    // A half witness on loopback is still the pair's refusal, not the scheme.
    await expectLater(
      handles.setConfig(
        HandleConfig(
          logUrl: 'http://127.0.0.1:9',
          logPubB64: pub,
          witnessUrl: 'http://127.0.0.1:9/sth.json',
        ),
      ),
      throwsA(
        isA<HandleConfigInvalid>()
            .having((e) => e.reason, 'reason', 'urlWithoutKey'),
      ),
    );

    await handles.setConfig(
      HandleConfig(logUrl: 'http://127.0.0.1:9', logPubB64: pub),
    );
    expect(handles.config.logUrl, 'http://127.0.0.1:9');
    await handles.setConfig(
      HandleConfig(
        logUrl: 'https://handles.example',
        logPubB64: pub,
        witnessUrl: 'https://witness.example/sth.json',
        witnessPubB64: pub,
      ),
    );
    expect(handles.config.hasWitness, isTrue);

    final kt = KeyTransparency(
      vault: vault,
      host: _KtHost(),
      fetcher: _Fetch(),
      config: KtConfig.off,
    );
    await expectLater(
      kt.setConfig(KtConfig(logUrl: 'http://kt.example', logPubB64: pub)),
      throwsA(
        isA<KtConfigInvalid>().having((e) => e.reason, 'reason', 'urlNotHttps'),
      ),
    );
    await kt.setConfig(
      KtConfig(logUrl: 'https://kt.example', logPubB64: pub),
    );
    expect(kt.config.logUrl, 'https://kt.example');
    handles.dispose();
    kt.dispose();
    await vault.db.close();
  });

  test('a restore applies the witness check to handle_config', () {
    final pub = key();
    Map<String, Object?>? configOf(Map<String, Object?> kv) {
      final out = HandleBackup.restore({'kv': kv}, const {});
      final raw = out['handle_config'];
      if (raw == null) return null;
      return (jsonDecode(raw) as Map).cast<String, Object?>();
    }

    expect(
      configOf({
        'handle_config': {
          'url': 'https://handles.example',
          'pub': pub,
          'wurl': 'https://witness.example/sth.json',
          'wpub': pub,
        },
      }),
      {
        'url': 'https://handles.example',
        'pub': pub,
        'wurl': 'https://witness.example/sth.json',
        'wpub': pub,
      },
    );

    // A cleartext witness is not kept. The log, which is https, is.
    expect(
      configOf({
        'handle_config': {
          'url': 'https://handles.example',
          'pub': pub,
          'wurl': 'http://witness.example/sth.json',
          'wpub': pub,
        },
      }),
      {'url': 'https://handles.example', 'pub': pub},
    );

    // Half a witness is the same: the log comes back, the half does not.
    expect(
      configOf({
        'handle_config': {
          'url': 'http://127.0.0.1:9',
          'pub': pub,
          'wurl': 'http://127.0.0.1:9/sth.json',
        },
      }),
      {'url': 'http://127.0.0.1:9', 'pub': pub},
    );

    // A cleartext remote log is not a configuration this build will use.
    expect(
      configOf({
        'handle_config': {'url': 'http://handles.example', 'pub': pub},
      }),
      isNull,
    );

    // Loopback http is the local log a test and a developer run.
    expect(
      configOf({
        'handle_config': {'url': 'http://127.0.0.1:9', 'pub': pub},
      }),
      {'url': 'http://127.0.0.1:9', 'pub': pub},
    );
  });
}

class _Fetch implements KtFetcher {
  @override
  Future<KtResponse> get(Uri url) async => KtResponse(500, '{}');

  @override
  Future<KtResponse> post(Uri url, String jsonBody) async =>
      KtResponse(500, '{}');
}

class _HandleHost implements HandleHost {
  _HandleHost(this.identity);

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

class _KtHost implements KtHost {
  @override
  Future<List<KtContactInput>> ktContacts() async => const [];

  @override
  Future<KtOwnInput?> ktOwn() async => null;

  @override
  Future<bool> ktInstallFromLog(String rid, SignedDeviceList list) async =>
      false;

  @override
  void ktChanged() {}
}
