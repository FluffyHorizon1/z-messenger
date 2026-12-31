// Developer-mode log and witness addresses (issue #94).
//
// A remote address has to be https. http is only loopback, which is what a
// test and a local log use. setConfig is the door the settings screen uses,
// and a restore runs the same check: a half witness is not written back
// beside a log that is itself acceptable. Loading a stored configuration
// runs that address check too, so a vault saved before it does not keep
// contacting a cleartext remote log. An unrelated save keeps a refused
// stored address, and a later load of that vault still refuses it.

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

  test('loading a stored handle config refuses a cleartext remote address',
      () async {
    final dir = await Directory.systemTemp.createTemp('z_devurl_hload_');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final id = await ZIdentity.generate();
    final pub = key();
    final fetch = _RecordingFetch();

    Future<HandleService> loaded(Map<String, Object?> stored) async {
      await vault.kvPut('handle_config', jsonEncode(stored));
      final handles = HandleService(
        vault: vault,
        host: _HandleHost(id),
        fetcher: fetch,
        config: HandleConfig.defaults,
      );
      await handles.load();
      return handles;
    }

    // ftp on loopback fails the scheme rule and is not covered by the
    // test guard that refuses a non-loopback host, so a fetch here would
    // mean the stored address was still in use.
    var handles = await loaded({
      'url': 'ftp://127.0.0.1:9',
      'pub': pub,
    });
    expect(handles.config.enabled, isFalse);
    expect(handles.config.logUrl, isEmpty);
    expect(handles.storedUrlRejected, isTrue);
    expect(handles.config.logUrl, isNot(HandleConfig.defaults.logUrl));
    await expectLater(
      handles.find('@halle.91'),
      throwsA(isA<HandleException>()),
    );
    expect(fetch.urls, isEmpty);
    handles.dispose();

    handles = await loaded({
      'url': 'http://handles.example',
      'pub': pub,
    });
    expect(handles.config.enabled, isFalse);
    expect(handles.storedUrlRejected, isTrue);
    expect(fetch.urls, isEmpty);
    handles.dispose();

    // Restore keeps an acceptable log and drops a witness address that
    // is not. Load does the same, and the witness is never asked.
    fetch.urls.clear();
    handles = await loaded({
      'url': 'http://127.0.0.1:9',
      'pub': pub,
      'wurl': 'ftp://127.0.0.1:9/sth.json',
      'wpub': pub,
    });
    expect(handles.config.logUrl, 'http://127.0.0.1:9');
    expect(handles.config.hasWitness, isFalse);
    expect(handles.config.witnessUrl, isEmpty);
    expect(handles.storedUrlRejected, isTrue);
    await expectLater(
      handles.find('@halle.91'),
      throwsA(isA<HandleException>()),
    );
    expect(
      fetch.urls.every((u) => u.host == '127.0.0.1' && u.scheme == 'http'),
      isTrue,
    );
    expect(fetch.urls.any((u) => u.scheme == 'ftp'), isFalse);
    handles.dispose();

    fetch.urls.clear();
    handles = await loaded({
      'url': 'https://handles.example',
      'pub': pub,
      'wurl': 'https://witness.example/sth.json',
      'wpub': pub,
    });
    expect(handles.config.logUrl, 'https://handles.example');
    expect(handles.config.hasWitness, isTrue);
    expect(handles.storedUrlRejected, isFalse);
    handles.dispose();

    fetch.urls.clear();
    handles = await loaded({
      'url': 'http://127.0.0.1:9',
      'pub': pub,
    });
    expect(handles.config.logUrl, 'http://127.0.0.1:9');
    expect(handles.storedUrlRejected, isFalse);
    await expectLater(
      handles.find('@halle.91'),
      throwsA(isA<HandleException>()),
    );
    expect(fetch.urls, isNotEmpty);
    expect(fetch.urls.every((u) => u.host == '127.0.0.1'), isTrue);
    handles.dispose();

    handles = await loaded({'url': '', 'pub': ''});
    expect(handles.config.enabled, isFalse);
    expect(handles.config.logUrl, isEmpty);
    expect(handles.storedUrlRejected, isFalse);
    expect(handles.config.logUrl, isNot(HandleConfig.defaults.logUrl));
    handles.dispose();

    await vault.db.close();
  });

  test(
      'loading a stored transparency config refuses a cleartext remote address',
      () async {
    final dir = await Directory.systemTemp.createTemp('z_devurl_ktload_');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final pub = key();
    final fetch = _RecordingFetch();

    Future<KeyTransparency> loaded(Map<String, Object?> stored) async {
      await vault.kvPut('kt_config', jsonEncode(stored), sensitive: false);
      final kt = KeyTransparency(
        vault: vault,
        host: _KtHost(),
        fetcher: fetch,
        config: KtConfig.defaults,
      );
      await kt.load();
      return kt;
    }

    var kt = await loaded({
      'url': 'ftp://127.0.0.1:9',
      'pub': pub,
      'wurl': '',
      'wpub': '',
    });
    expect(kt.config.enabled, isFalse);
    expect(kt.config.logUrl, isEmpty);
    expect(kt.storedUrlRejected, isTrue);
    expect(kt.config.logUrl, isNot(KtConfig.defaults.logUrl));
    await kt.check();
    expect(fetch.urls, isEmpty);
    kt.dispose();

    kt = await loaded({
      'url': 'http://kt.example',
      'pub': pub,
      'wurl': '',
      'wpub': '',
    });
    expect(kt.config.enabled, isFalse);
    expect(kt.storedUrlRejected, isTrue);
    await kt.check();
    expect(fetch.urls, isEmpty);
    kt.dispose();

    // Restore refuses the whole configuration when either address fails,
    // so load does not leave the log active with the witness dropped.
    fetch.urls.clear();
    kt = await loaded({
      'url': 'http://127.0.0.1:9',
      'pub': pub,
      'wurl': 'ftp://127.0.0.1:9/sth.json',
      'wpub': pub,
    });
    expect(kt.config.enabled, isFalse);
    expect(kt.config.hasWitness, isFalse);
    expect(kt.storedUrlRejected, isTrue);
    await kt.check();
    expect(fetch.urls, isEmpty);
    kt.dispose();

    kt = await loaded({
      'url': 'https://kt.example',
      'pub': pub,
      'wurl': 'https://witness.example/sth.json',
      'wpub': pub,
    });
    expect(kt.config.logUrl, 'https://kt.example');
    expect(kt.config.hasWitness, isTrue);
    expect(kt.storedUrlRejected, isFalse);
    kt.dispose();

    fetch.urls.clear();
    kt = await loaded({
      'url': 'http://127.0.0.1:9',
      'pub': pub,
      'wurl': '',
      'wpub': '',
    });
    expect(kt.config.logUrl, 'http://127.0.0.1:9');
    expect(kt.storedUrlRejected, isFalse);
    await kt.check();
    expect(fetch.urls, isNotEmpty);
    expect(fetch.urls.every((u) => u.host == '127.0.0.1'), isTrue);
    kt.dispose();

    fetch.urls.clear();
    kt = await loaded({'url': '', 'pub': '', 'wurl': '', 'wpub': ''});
    expect(kt.config.enabled, isFalse);
    expect(kt.config.logUrl, isEmpty);
    expect(kt.storedUrlRejected, isFalse);
    expect(kt.config.logUrl, isNot(KtConfig.defaults.logUrl));
    await kt.check();
    expect(fetch.urls, isEmpty);
    kt.dispose();

    await vault.db.close();
  });

  test('an unrelated save keeps a refused stored witness and the notice',
      () async {
    final dir = await Directory.systemTemp.createTemp('z_devurl_keep_');
    temps.add(dir);
    final vault = await Vault.open(rootOverride: dir);
    final id = await ZIdentity.generate();
    final pub = key();
    final next = b64(Uint8List(32)..[0] = 1);
    await vault.kvPut(
      'handle_config',
      jsonEncode({
        'url': 'http://127.0.0.1:9',
        'pub': pub,
        'wurl': 'http://witness.example/sth.json',
        'wpub': pub,
      }),
    );
    final handles = HandleService(
      vault: vault,
      host: _HandleHost(id),
      fetcher: _Fetch(),
      config: HandleConfig.defaults,
    );
    await handles.load();
    expect(handles.storedWitnessUrlRejected, isTrue);
    expect(handles.config.hasWitness, isFalse);

    // The log-key editor writes the live config, which no longer holds the
    // refused witness. That save must not erase it.
    await handles.setConfig(
      HandleConfig(
        logUrl: handles.config.logUrl,
        logPubB64: next,
        witnessUrl: handles.config.witnessUrl,
        witnessPubB64: handles.config.witnessPubB64,
      ),
      replaceWitness: false,
    );
    final kept = HandleConfig.fromJson(
      (jsonDecode((await vault.kvGet('handle_config'))!) as Map)
          .cast<String, Object?>(),
    );
    expect(kept.logPubB64, next);
    expect(kept.witnessUrl, 'http://witness.example/sth.json');
    expect(kept.witnessPubB64, pub);
    expect(handles.storedUrlRejected, isTrue);
    expect(handles.config.hasWitness, isFalse);

    await handles.setConfig(
      HandleConfig(logUrl: 'http://127.0.0.1:9', logPubB64: next),
      replaceWitness: true,
    );
    expect(handles.storedUrlRejected, isFalse);
    expect(
      HandleConfig.fromJson(
        (jsonDecode((await vault.kvGet('handle_config'))!) as Map)
            .cast<String, Object?>(),
      ).witnessUrl,
      isEmpty,
    );
    handles.dispose();

    await vault.kvPut(
      'kt_config',
      jsonEncode({
        'url': 'http://kt.example',
        'pub': pub,
        'wurl': 'https://witness.example/sth.json',
        'wpub': pub,
      }),
      sensitive: false,
    );
    final kt = KeyTransparency(
      vault: vault,
      host: _KtHost(),
      fetcher: _Fetch(),
      config: KtConfig.defaults,
    );
    await kt.load();
    expect(kt.storedUrlRejected, isTrue);
    expect(kt.config.enabled, isFalse);
    await kt.setConfig(
      KtConfig(
        logUrl: kt.storedRejected!.logUrl,
        logPubB64: next,
        witnessUrl: kt.storedRejected!.witnessUrl,
        witnessPubB64: kt.storedRejected!.witnessPubB64,
      ),
      replaceWitness: false,
    );
    final ktKept = KtConfig.fromJson(
      (jsonDecode((await vault.kvGet('kt_config'))!) as Map)
          .cast<String, Object?>(),
    );
    expect(ktKept.logUrl, 'http://kt.example');
    expect(ktKept.logPubB64, next);
    expect(ktKept.witnessUrl, 'https://witness.example/sth.json');
    expect(kt.storedUrlRejected, isTrue);
    expect(kt.config.enabled, isFalse);
    kt.dispose();
    await vault.db.close();
  });

  test('reloading after an unrelated save keeps a refused stored handle log',
      () async {
    final dir = await Directory.systemTemp.createTemp('z_devurl_hreload_');
    temps.add(dir);
    var vault = await Vault.open(rootOverride: dir);
    final id = await ZIdentity.generate();
    final pub = key();
    final next = b64(Uint8List(32)..[0] = 1);
    final fetch = _RecordingFetch();
    const refused = 'ftp://127.0.0.1:9';
    await vault.kvPut(
      'handle_config',
      jsonEncode({
        'url': refused,
        'pub': pub,
        'wurl': 'https://witness.example/sth.json',
        'wpub': pub,
      }),
    );

    Future<HandleService> loaded() async {
      final handles = HandleService(
        vault: vault,
        host: _HandleHost(id),
        fetcher: fetch,
        config: HandleConfig.defaults,
      );
      await handles.load();
      return handles;
    }

    var handles = await loaded();
    expect(handles.config.enabled, isFalse);
    expect(handles.config.logUrl, isEmpty);
    expect(handles.storedLogUrlRejected, isTrue);
    expect(handles.storedUrlRejected, isTrue);
    await expectLater(
      handles.find('@halle.91'),
      throwsA(isA<HandleException>()),
    );
    expect(fetch.urls, isEmpty);

    // The log-key editor writes the stored values with a new key. That
    // save must keep the refused log address.
    final base = handles.storedRejected!;
    await handles.setConfig(
      HandleConfig(
        logUrl: base.logUrl,
        logPubB64: next,
        witnessUrl: base.witnessUrl,
        witnessPubB64: base.witnessPubB64,
      ),
      replaceWitness: false,
    );
    expect(fetch.urls, isEmpty);
    expect(handles.storedLogUrlRejected, isTrue);
    expect(handles.config.enabled, isFalse);
    handles.dispose();

    await vault.db.close();
    vault = await Vault.open(rootOverride: dir);
    fetch.urls.clear();
    handles = await loaded();
    final kept = HandleConfig.fromJson(
      (jsonDecode((await vault.kvGet('handle_config'))!) as Map)
          .cast<String, Object?>(),
    );
    expect(kept.logUrl, refused);
    expect(kept.logPubB64, next);
    expect(kept.witnessUrl, 'https://witness.example/sth.json');
    expect(kept.witnessPubB64, pub);
    expect(handles.config.enabled, isFalse);
    expect(handles.config.logUrl, isEmpty);
    expect(handles.storedLogUrlRejected, isTrue);
    expect(handles.storedUrlRejected, isTrue);
    await expectLater(
      handles.find('@halle.91'),
      throwsA(isA<HandleException>()),
    );
    expect(fetch.urls, isEmpty);
    handles.dispose();
    await vault.db.close();
  });

  test(
      'reloading after an unrelated save keeps a refused stored handle witness',
      () async {
    final dir = await Directory.systemTemp.createTemp('z_devurl_wreload_');
    temps.add(dir);
    var vault = await Vault.open(rootOverride: dir);
    final id = await ZIdentity.generate();
    final pub = key();
    final next = b64(Uint8List(32)..[0] = 1);
    final fetch = _RecordingFetch();
    const log = 'http://127.0.0.1:9';
    const refused = 'ftp://127.0.0.1:9/sth.json';
    await vault.kvPut(
      'handle_config',
      jsonEncode({
        'url': log,
        'pub': pub,
        'wurl': refused,
        'wpub': pub,
      }),
    );

    Future<HandleService> loaded() async {
      final handles = HandleService(
        vault: vault,
        host: _HandleHost(id),
        fetcher: fetch,
        config: HandleConfig.defaults,
      );
      await handles.load();
      return handles;
    }

    var handles = await loaded();
    expect(handles.config.logUrl, log);
    expect(handles.config.hasWitness, isFalse);
    expect(handles.config.witnessUrl, isEmpty);
    expect(handles.storedWitnessUrlRejected, isTrue);
    expect(handles.storedUrlRejected, isTrue);
    await expectLater(
      handles.find('@halle.91'),
      throwsA(isA<HandleException>()),
    );
    expect(
      fetch.urls.every((u) => u.host == '127.0.0.1' && u.scheme == 'http'),
      isTrue,
    );
    expect(fetch.urls.any((u) => u.scheme == 'ftp'), isFalse);

    // The log-key editor writes the live config, which no longer holds the
    // refused witness. That save must not erase it.
    await handles.setConfig(
      HandleConfig(
        logUrl: handles.config.logUrl,
        logPubB64: next,
        witnessUrl: handles.config.witnessUrl,
        witnessPubB64: handles.config.witnessPubB64,
      ),
      replaceWitness: false,
    );
    expect(
      fetch.urls.every((u) => u.host == '127.0.0.1' && u.scheme == 'http'),
      isTrue,
    );
    expect(fetch.urls.any((u) => u.scheme == 'ftp'), isFalse);
    expect(handles.storedWitnessUrlRejected, isTrue);
    expect(handles.config.hasWitness, isFalse);
    handles.dispose();

    await vault.db.close();
    vault = await Vault.open(rootOverride: dir);
    fetch.urls.clear();
    handles = await loaded();
    final kept = HandleConfig.fromJson(
      (jsonDecode((await vault.kvGet('handle_config'))!) as Map)
          .cast<String, Object?>(),
    );
    expect(kept.logUrl, log);
    expect(kept.logPubB64, next);
    expect(kept.witnessUrl, refused);
    expect(kept.witnessPubB64, pub);
    expect(handles.config.logUrl, log);
    expect(handles.config.hasWitness, isFalse);
    expect(handles.config.witnessUrl, isEmpty);
    expect(handles.storedWitnessUrlRejected, isTrue);
    expect(handles.storedUrlRejected, isTrue);
    await expectLater(
      handles.find('@halle.91'),
      throwsA(isA<HandleException>()),
    );
    expect(
      fetch.urls.every((u) => u.host == '127.0.0.1' && u.scheme == 'http'),
      isTrue,
    );
    expect(fetch.urls.any((u) => u.scheme == 'ftp'), isFalse);
    handles.dispose();
    await vault.db.close();
  });

  test(
      'reloading after an unrelated save keeps a refused stored transparency address',
      () async {
    final dir = await Directory.systemTemp.createTemp('z_devurl_ktreload_');
    temps.add(dir);
    var vault = await Vault.open(rootOverride: dir);
    final pub = key();
    final next = b64(Uint8List(32)..[0] = 1);
    final fetch = _RecordingFetch();

    Future<KeyTransparency> loaded() async {
      final kt = KeyTransparency(
        vault: vault,
        host: _KtHost(),
        fetcher: fetch,
        config: KtConfig.defaults,
      );
      await kt.load();
      return kt;
    }

    Future<void> refusedThenReload(Map<String, Object?> stored) async {
      await vault.kvPut('kt_config', jsonEncode(stored), sensitive: false);
      fetch.urls.clear();
      var kt = await loaded();
      expect(kt.config.enabled, isFalse);
      expect(kt.config.logUrl, isEmpty);
      expect(kt.config.hasWitness, isFalse);
      expect(kt.storedUrlRejected, isTrue);
      await kt.check();
      expect(fetch.urls, isEmpty);

      // The log-key editor writes the stored values with a new key. That
      // save must keep whichever address was refused.
      await kt.setConfig(
        KtConfig(
          logUrl: kt.storedRejected!.logUrl,
          logPubB64: next,
          witnessUrl: kt.storedRejected!.witnessUrl,
          witnessPubB64: kt.storedRejected!.witnessPubB64,
        ),
        replaceWitness: false,
      );
      expect(fetch.urls, isEmpty);
      expect(kt.storedUrlRejected, isTrue);
      expect(kt.config.enabled, isFalse);
      kt.dispose();

      await vault.db.close();
      vault = await Vault.open(rootOverride: dir);
      fetch.urls.clear();
      kt = await loaded();
      final kept = KtConfig.fromJson(
        (jsonDecode((await vault.kvGet('kt_config'))!) as Map)
            .cast<String, Object?>(),
      );
      expect(kept.logUrl, stored['url']);
      expect(kept.logPubB64, next);
      expect(kept.witnessUrl, stored['wurl']);
      expect(kept.witnessPubB64, stored['wpub']);
      expect(kt.config.enabled, isFalse);
      expect(kt.config.logUrl, isEmpty);
      expect(kt.config.hasWitness, isFalse);
      expect(kt.storedUrlRejected, isTrue);
      await kt.check();
      expect(fetch.urls, isEmpty);
      kt.dispose();
    }

    await refusedThenReload({
      'url': 'ftp://127.0.0.1:9',
      'pub': pub,
      'wurl': 'https://witness.example/sth.json',
      'wpub': pub,
    });
    await refusedThenReload({
      'url': 'http://127.0.0.1:9',
      'pub': pub,
      'wurl': 'ftp://127.0.0.1:9/sth.json',
      'wpub': pub,
    });

    await vault.db.close();
  });
}

class _RecordingFetch implements KtFetcher {
  final urls = <Uri>[];

  @override
  Future<KtResponse> get(Uri url) async {
    urls.add(url);
    return KtResponse(500, '{}');
  }

  @override
  Future<KtResponse> post(Uri url, String jsonBody) async {
    urls.add(url);
    return KtResponse(500, '{}');
  }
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
