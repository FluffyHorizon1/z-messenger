// iOS push: the APNs side of PushPlatform, over the `z/push` channel.
//
// PushBridge.swift answers the channel on a device; here a mock handler
// stands in for it, so these run on any machine. No Firebase is involved.
//
// Exit criteria:
//   1. The APNs token is handed over as the relay will need it, and the
//      relay platform names the APNs environment the build's profile says:
//      'apns-sandbox' for a development profile, 'apns-production' otherwise.
//      No token (an unsigned build, registration refused) is null.
//   2. Permission questions go to the bridge, and a bridge that answers
//      nothing has not said yes.
//   3. A renewed token and a wake pushed by the bridge reach Dart: the token
//      on tokenRefresh, the wake on foregroundWakes.
//   4. Settings on iOS names Apple, not Google, as the party that learns of
//      a wake, and keeps the same claims: no message, no sender, 30 days.
library;

import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:zapp/core/push_service.dart';
import 'package:zapp/l10n/app_localizations_en.dart';
import 'package:zapp/l10n/app_localizations_es.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel(ApnsPushPlatform.channelName);
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final calls = <String>[];

  void bridge(Object? Function(MethodCall call) answer) {
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      return answer(call);
    });
  }

  setUp(calls.clear);
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('1. the token and its APNs environment', () async {
    const hex =
        '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0';
    var env = 'sandbox';
    String? token = hex;
    bridge(
      (c) => c.method == 'token'
          ? (token == null ? null : {'token': token, 'environment': env})
          : null,
    );
    final p = ApnsPushPlatform();
    expect(p.relayPlatform, 'apns-production', reason: 'before any token');
    expect(await p.token(), hex);
    expect(p.relayPlatform, 'apns-sandbox');
    env = 'production';
    expect(await p.token(), hex);
    expect(p.relayPlatform, 'apns-production');
    expect(p.relayPlatform.length, lessThanOrEqualTo(16),
        reason: 'the relay keeps 16 characters of the platform field');
    token = null;
    expect(await p.token(), isNull);
    await p.forgetToken();
    expect(calls, ['token', 'token', 'token', 'forgetToken']);
  });

  test('2. permission is the bridge\'s answer, and no answer is no', () async {
    bridge((c) => c.method == 'requestPermission' ? true : null);
    final p = ApnsPushPlatform();
    expect(await p.requestPermission(), isTrue);
    expect(await p.permitted(), isFalse);
    expect(calls, ['requestPermission', 'permitted']);
  });

  test('3. a renewed token and a wake reach Dart', () async {
    bridge((_) => null);
    final p = ApnsPushPlatform();
    final tokens = <String>[];
    var wakes = 0;
    final s1 = p.tokenRefresh.listen(tokens.add);
    final s2 = p.foregroundWakes.listen((_) => wakes++);
    Future<void> push(String method, [Object? args]) async {
      final data = const StandardMethodCodec()
          .encodeMethodCall(MethodCall(method, args));
      final done = Completer<void>();
      await messenger.handlePlatformMessage(
          channel.name, data, (_) => done.complete());
      await done.future;
    }

    await push('tokenRefresh', 'ab' * 32);
    await push('tokenRefresh', ''); // nothing to register
    await push('wake');
    await push('wake');
    await Future<void>.delayed(Duration.zero);
    expect(tokens, ['ab' * 32]);
    expect(wakes, 2);
    await s1.cancel();
    await s2.cancel();
  });

  test('4. Settings on iOS names Apple, with the same claims', () {
    final en = AppLocalizationsEn();
    for (final phrase in [
      'relay',
      "Apple's Push Notification service",
      'no message and no sender',
      '30 days',
    ]) {
      expect(en.stPushOnHelpApple, contains(phrase));
    }
    expect(en.stPushOnHelpApple, isNot(contains('Google')));
    expect(en.stPushOnHelpApple, isNot(contains('Firebase')));
    final es = AppLocalizationsEs();
    expect(es.stPushOnHelpApple, contains('Apple'));
    expect(es.stPushOnHelpApple, isNot(contains('Google')));
    expect(es.stPushOnHelpApple, contains('30 días'));
  });
}
