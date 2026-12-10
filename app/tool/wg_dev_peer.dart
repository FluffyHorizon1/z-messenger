// Generates a local WireGuard exit for testing the exit-tunnel prototype.
// Pure Dart (needs only `cryptography`); run from app/ after `pub get`:
//
//   dart run tool/wg_dev_peer.dart --out /tmp/zwg --endpoint 192.168.1.10:51820 \
//       [--client-pub <the device's WG public key from developer settings>] \
//       [--dns 9.9.9.9] [--lan]
//
// Writes, mode 0600:
//   server/wg_confs/wg0.conf  the exit's wg-quick config (linuxserver/wireguard
//                             reads this path; plain wg-quick works too)
//   client.json               provisioning JSON to paste into Z's developer
//                             settings. No private key: the device has its own.
//   client-test.conf          ONLY without --client-pub: a throwaway client
//                             for a desktop handshake test (has a private key).
//
// Private keys are written to files, never printed.

import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:zapp/core/wireguard/wg_config.dart';

Future<(String, String)> _keyPair() async {
  final kp = await X25519().newKeyPair();
  return (
    base64.encode(await kp.extractPrivateKeyBytes()),
    base64.encode((await kp.extractPublicKey()).bytes),
  );
}

void _write(String path, String text) {
  final f = File(path)..createSync(recursive: true);
  f.writeAsStringSync(text);
  Process.runSync('chmod', ['600', path]);
}

Future<void> main(List<String> args) async {
  String? arg(String name) {
    final i = args.indexOf(name);
    return i >= 0 && i + 1 < args.length ? args[i + 1] : null;
  }

  final out = arg('--out') ?? 'wg-dev-peer';
  final endpoint = arg('--endpoint') ?? '127.0.0.1:51820';
  // The exit forwards DNS like any other traffic; a public resolver keeps
  // the demo free of a resolver on the exit itself.
  final dns = arg('--dns') ?? '9.9.9.9';
  final listenPort = parseEndpoint(endpoint)?.port ?? 51820;
  var clientPub = arg('--client-pub');
  if (clientPub != null && !isWgKey(clientPub)) {
    stderr.writeln('--client-pub is not a WireGuard public key');
    exit(2);
  }

  final (serverPriv, serverPub) = await _keyPair();
  String? clientPriv;
  if (clientPub == null) {
    final (p, q) = await _keyPair();
    clientPriv = p;
    clientPub = q;
  }

  final config = WgConfig(
    endpoint: endpoint,
    serverPublicKey: serverPub,
    clientAddresses: const ['10.66.0.2/32'],
    dns: [dns],
    // --lan: the test relay sits on a private address behind the exit.
    allowPrivateTargets: args.contains('--lan'),
  );

  _write('$out/server/wg_confs/wg0.conf', '''
[Interface]
Address = 10.66.0.1/24
ListenPort = $listenPort
PrivateKey = $serverPriv
# Forward the client's traffic out of the exit (wg-quick in a container).
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth+ -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth+ -j MASQUERADE

[Peer]
PublicKey = $clientPub
AllowedIPs = 10.66.0.2/32
''');
  _write('$out/client.json',
      const JsonEncoder.withIndent('  ').convert(config.toJson()));
  if (clientPriv != null) {
    _write('$out/client-test.conf',
        config.toWgQuick(clientPrivateKey: clientPriv));
  }
  stdout.writeln('exit public key: $serverPub');
  stdout.writeln('wrote $out/server/wg_confs/wg0.conf, $out/client.json'
      '${clientPriv != null ? ', $out/client-test.conf' : ''}');
}
