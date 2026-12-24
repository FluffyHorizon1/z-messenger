// RelayClient.httpClientFactory: when set, relay WebSockets are opened with
// the HttpClient it returns (the app's in-app exit tunnel uses this to dial
// the relay through a loopback proxy); when null, dart:io's default.

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';
import 'package:z_protocol/z_protocol.dart';

void main() {
  tearDown(() => RelayClient.httpClientFactory = null);

  test('relay sockets go through the supplied HttpClient', () async {
    final seen = <String>[];
    final proxy = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    proxy.listen((s) {
      utf8.decoder.bind(s).first.then((req) {
        seen.add(req.split('\r\n').first);
        s.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
        s.close();
      });
    });
    var made = 0;
    RelayClient.httpClientFactory = () {
      made++;
      return HttpClient()
        ..findProxy = (_) => 'PROXY z:t@127.0.0.1:${proxy.port}';
    };
    await expectLater(
      RelayClient.probe('wss://relay.example',
          timeout: const Duration(seconds: 5)),
      throwsA(anything),
    );
    await proxy.close();
    expect(made, 1);
    expect(seen, ['CONNECT relay.example:443 HTTP/1.1']);
  });

  test('null factory: the default client is used', () {
    expect(RelayClient.httpClientFactory, isNull);
  });
}
