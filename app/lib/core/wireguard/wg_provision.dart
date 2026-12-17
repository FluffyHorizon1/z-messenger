// Per-device provisioning for the managed WireGuard tunnel. Pure Dart.
//
// Each install makes its own WireGuard keypair (wg_keys.dart) and asks the
// provisioning service to authorise the PUBLIC key. Nothing here is shared
// between devices, nothing is derived from the Z identity, and the private
// key never leaves the device. The request carries the public key and an
// anti-abuse token, and no account, handle or relay credential.
//
// Contract (docs/dev/wireguard-exit.md and the provisioning service in app/tool/exit/provision/):
//
//   GET  <url>/v1/wg/challenge   -> {"challenge": "...", "difficulty": N}
//        optional: a 404 (or any failure) means "no token needed / none
//        available" and the register call goes out with an empty token.
//   POST <url>/v1/wg/register    {"pubkey": "<b64>", "token": "<token>"}
//        -> {"address": "10.77.x.y/32", "serverPublicKey": "<b64>",
//            "endpoint": "host:51821", "allowedIPs": "10.77.0.1/32",
//            "keepalive": 25}
//
// Registering the same key again returns the same address (idempotent), so
// a refresh costs nothing. The token is a hashcash-style proof of work over
// the public key: SHA-256("<challenge>:<pubkey>:<nonce>") must start with
// `difficulty` zero bits; the token is "<challenge>:<nonce>".
//
// Every failure ends in null and the app stays Direct. Nothing throws.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data' show BytesBuilder;

import 'package:cryptography/dart.dart' show DartSha256;

import 'wg_config.dart';
import 'wg_flag.dart' show kWgGateMarker;
import 'wg_keys.dart';

/// A response from the provisioning service.
class WgHttpResult {
  const WgHttpResult(this.status, this.body);
  final int status;
  final String body;
}

/// The HTTP transport; replaced in tests.
typedef WgHttp = Future<WgHttpResult> Function(
  String method,
  Uri url, {
  String? body,
  required Duration timeout,
});

/// The port of the exit's hostname-pinned forwarder inside the tunnel.
const int kWgForwarderPort = 443;

/// Vault key (sealed) for the provisioned config.
const String wgProvisionedKey = 'wg_provisioned_v1';

/// Default transport: dart:io, never through a proxy, small bodies only.
Future<WgHttpResult> defaultWgHttp(
  String method,
  Uri url, {
  String? body,
  required Duration timeout,
}) async {
  final c = HttpClient()
    ..connectionTimeout = timeout
    ..findProxy = ((_) => 'DIRECT')
    ..userAgent = null;
  try {
    final req = await c.openUrl(method, url).timeout(timeout);
    req.headers.set(HttpHeaders.acceptHeader, 'application/json');
    if (body != null) {
      req.headers.contentType = ContentType.json;
      req.add(utf8.encode(body));
    }
    final res = await req.close().timeout(timeout);
    final out = BytesBuilder(copy: false);
    await for (final chunk in res.timeout(timeout)) {
      out.add(chunk);
      if (out.length > 4096) {
        return WgHttpResult(res.statusCode, '');
      }
    }
    return WgHttpResult(res.statusCode, utf8.decode(out.takeBytes()));
  } finally {
    c.close(force: true);
  }
}

/// Number of leading zero bits of [bytes].
int leadingZeroBits(List<int> bytes) {
  var n = 0;
  for (final b in bytes) {
    if (b == 0) {
      n += 8;
      continue;
    }
    var m = 0x80;
    while (m != 0 && (b & m) == 0) {
      n++;
      m >>= 1;
    }
    return n;
  }
  return n;
}

/// Finds the proof-of-work nonce, or null when it takes more than
/// [maxAttempts] hashes.
String? solveHashcash(
  String challenge,
  String pubkey,
  int difficulty, {
  int maxAttempts = 1 << 24,
}) {
  const sha = DartSha256();
  final prefix = '$challenge:$pubkey:';
  for (var i = 0; i < maxAttempts; i++) {
    final h = sha.hashSync(utf8.encode('$prefix$i')).bytes;
    if (leadingZeroBits(h) >= difficulty) return '$i';
  }
  return null;
}

/// Extra registration attempts, each with a fresh challenge, after the
/// service answers 403 to a proof of work that went stale.
const int kWgRegisterRetries = 2;

/// The highest proof-of-work difficulty the client will work for (about 4M
/// hashes on average, seconds on a phone). The provisioning service never
/// issues more; a higher one is treated as a broken service.
const int kWgMaxDifficulty = 22;

class WgProvisioner {
  WgProvisioner({
    required this.keys,
    required this.store,
    required this.serverPublicKey,
    required this.provisionUrl,
    this.endpoint = '',
    WgHttp? http,
    int Function()? nowMs,
    this.refreshAfter = const Duration(days: 7),
    this.timeout = const Duration(seconds: 8),
  })  : _http = http ?? defaultWgHttp,
        _nowMs = nowMs ?? (() => DateTime.now().millisecondsSinceEpoch);

  final WgKeyManager keys;
  final WgSecretStore store;

  /// The pinned exit key (build-time).
  final String serverPublicKey;

  /// https base URL of the provisioning service (build-time).
  final String provisionUrl;

  /// Optional build-time endpoint override.
  final String endpoint;
  final Duration refreshAfter;
  final Duration timeout;
  final WgHttp _http;
  final int Function() _nowMs;

  /// The engine config JSON for this device, or null when the device could
  /// not be provisioned and has no usable earlier config. Never throws.
  Future<String?> loadConfigJson() async {
    try {
      final kp = await keys.loadOrCreate();
      final cached = await _readCache(kp.publicKeyBase64);
      if (cached != null &&
          _nowMs() - cached.at < refreshAfter.inMilliseconds) {
        return jsonEncode(cached.config.toJson());
      }
      final reg = await _register(kp.publicKeyBase64);
      final fresh = reg.config;
      if (fresh != null) {
        await store.write(
          wgProvisionedKey,
          jsonEncode({
            'v': 1,
            'gate': kWgGateMarker,
            'pub': kp.publicKeyBase64,
            'at': _nowMs(),
            'cfg': fresh.toJson(),
          }),
        );
        return jsonEncode(fresh.toJson());
      }
      // The service refused this key outright: whatever is cached for it is
      // no longer valid at the exit either.
      if (reg.refused) {
        await invalidate();
        return null;
      }
      // The service is unreachable: an older registration may still work.
      return cached == null ? null : jsonEncode(cached.config.toJson());
    } catch (_) {
      return null;
    }
  }

  /// True when [loadConfigJson] has to ask the service: no registration
  /// for this device's key is cached, or it is due for a refresh.
  Future<bool> needsRegistration() async {
    try {
      final kp = await keys.loadOrCreate();
      final cached = await _readCache(kp.publicKeyBase64);
      return cached == null ||
          _nowMs() - cached.at >= refreshAfter.inMilliseconds;
    } catch (_) {
      return true;
    }
  }

  /// Forgets the cached registration so the next start registers again.
  /// For the tunnel's recovery path: call it when a handshake never arrives
  /// with the cached config or the service refuses this key (the exit may
  /// have pruned an idle peer). Never throws.
  Future<void> invalidate() async {
    _missedHandshakes = 0;
    try {
      await store.delete(wgProvisionedKey);
    } catch (_) {}
  }

  /// Consecutive tunnel starts with this device's config that got no
  /// handshake from the exit.
  int _missedHandshakes = 0;

  /// After this many such starts in a row the cached registration is
  /// dropped, so the next start registers again. The exit frees peers that
  /// never complete a handshake after a few hours.
  static const int missedHandshakeLimit = 2;

  /// Tells the provisioner how a tunnel start with its config went: [ok] is
  /// a verified handshake, false is none (or a stale one). Never throws.
  Future<void> noteHandshake({required bool ok}) async {
    if (ok) {
      _missedHandshakes = 0;
      return;
    }
    _missedHandshakes++;
    if (_missedHandshakes >= missedHandshakeLimit) await invalidate();
  }

  Future<({WgConfig config, int at})?> _readCache(String pub) async {
    final text = await store.read(wgProvisionedKey);
    if (text == null) return null;
    try {
      final v = jsonDecode(text);
      if (v is! Map || v['v'] != 1 || v['pub'] != pub) return null;
      final at = v['at'];
      final cfg = v['cfg'];
      if (at is! int || cfg is! Map) return null;
      final c = WgConfig.fromJson(cfg.cast<String, Object?>());
      if (c.serverPublicKey != serverPublicKey) return null;
      if (endpoint.isNotEmpty && c.endpoint != endpoint) return null;
      return (config: c, at: at);
    } catch (_) {
      return null;
    }
  }

  Uri _url(String path) {
    final base = provisionUrl.endsWith('/')
        ? provisionUrl.substring(0, provisionUrl.length - 1)
        : provisionUrl;
    return Uri.parse('$base$path');
  }

  /// The registration, or why there is none: [refused] is a definite "no"
  /// from the service for this key (a 4xx other than 429), as opposed to the
  /// service being unreachable, busy or failing.
  Future<({WgConfig? config, bool refused})> _register(String pub) async {
    try {
      // The service may raise the proof-of-work difficulty while a solution
      // is being worked out, and then answers 403 to it. Ask for a fresh
      // challenge and try again, a couple of times; a 403 that persists
      // is then a refusal like any other.
      late WgHttpResult res;
      for (var attempt = 0; attempt <= kWgRegisterRetries; attempt++) {
        final token = await _token(pub);
        res = await _http(
          'POST',
          _url('/v1/wg/register'),
          body: jsonEncode({'pubkey': pub, 'token': token ?? ''}),
          timeout: timeout,
        );
        if (res.status != 403) break;
      }
      if (res.status != 200) {
        final refused =
            res.status >= 400 && res.status < 500 && res.status != 429;
        return (config: null, refused: refused);
      }
      return (
        config: parseRegistration(
          res.body,
          pinnedServerKey: serverPublicKey,
          endpointOverride: endpoint,
        ),
        refused: false,
      );
    } catch (_) {
      return (config: null, refused: false);
    }
  }

  /// The proof-of-work token, or null when the service asks for none (or
  /// cannot be asked: the register call then decides).
  Future<String?> _token(String pub) async {
    try {
      final res = await _http(
        'GET',
        _url('/v1/wg/challenge'),
        timeout: timeout,
      );
      if (res.status != 200) return null;
      final v = jsonDecode(res.body);
      if (v is! Map) return null;
      final ch = v['challenge'];
      final d = v['difficulty'];
      if (ch is! String || ch.isEmpty || ch.length > 128 || d is! int) {
        return null;
      }
      if (d < 0 || d > kWgMaxDifficulty) return null;
      if (d == 0) return '$ch:0';
      final nonce = await Isolate.run(() => solveHashcash(ch, pub, d));
      return nonce == null ? null : '$ch:$nonce';
    } catch (_) {
      return null;
    }
  }
}

/// The keepalive range (seconds) the app accepts in a registration reply. The
/// provisioning service only ever sends a value in this range (default 25).
const int kWgMinKeepalive = 10;
const int kWgMaxKeepalive = 120;

/// Parses a registration reply into the config the engine starts from.
///
/// The documented reply is
///   {"address": "10.77.x.y/32", "serverPublicKey": "<b64>",
///    "endpoint": "host:51821", "allowedIPs": "10.77.0.1/32", "keepalive": 25}
/// The same values in the engine's own config shape (clientAddresses,
/// allowedIps, persistentKeepalive, an empty dns list and an optional
/// relayVia) are accepted too, so either form of the service works.
///
/// Strict: unknown fields, a different server key than the pinned one, a
/// keepalive outside [kWgMinKeepalive]..[kWgMaxKeepalive], or a route wider
/// than one host address all mean "not usable" (null).
WgConfig? parseRegistration(
  String body, {
  required String pinnedServerKey,
  String endpointOverride = '',
}) {
  try {
    final v = jsonDecode(body);
    if (v is! Map) return null;
    const documented = {
      'address',
      'serverPublicKey',
      'endpoint',
      'allowedIPs',
      'keepalive',
    };
    const configShape = {
      'endpoint',
      'serverPublicKey',
      'clientAddresses',
      'dns',
      'allowedIps',
      'persistentKeepalive',
      'relayVia',
    };
    final Object? address;
    final List<String>? allowed;
    final Object? ka;
    Object? via;
    if (v.keys.every(documented.contains)) {
      address = v['address'];
      final a = v['allowedIPs'];
      allowed = a is String
          ? a
              .split(',')
              .map((s) => s.trim())
              .where((s) => s.isNotEmpty)
              .toList()
          : null;
      ka = v['keepalive'] ?? 25;
    } else if (v.keys.every(configShape.contains)) {
      final ca = v['clientAddresses'];
      address = ca is List && ca.length == 1 ? ca.single : null;
      final a = v['allowedIps'];
      allowed = a is List && a.every((e) => e is String)
          ? a.cast<String>().toList()
          : null;
      ka = v['persistentKeepalive'] ?? 25;
      final dns = v['dns'];
      if (dns != null && (dns is! List || dns.isNotEmpty)) return null;
      via = v['relayVia'];
    } else {
      return null;
    }
    final key = v['serverPublicKey'];
    final ep = v['endpoint'];
    if (address is! String || key is! String || allowed == null) {
      return null;
    }
    if (ka is! int || ka < kWgMinKeepalive || ka > kWgMaxKeepalive) {
      return null;
    }
    if (key != pinnedServerKey) return null;
    final endpointText = endpointOverride.isNotEmpty
        ? endpointOverride
        : (ep is String ? ep : '');
    if (allowed.length != 1) return null;
    final parts = allowed.single.split('/');
    // Only the exit's own tunnel address: never a default route.
    if (parts.length != 2 || parts[1] != '32' || !isCidr(allowed.single)) {
      return null;
    }
    final addrParts = address.split('/');
    if (addrParts.length != 2 || addrParts[1] != '32' || !isCidr(address)) {
      return null;
    }
    // The forwarder sits on the exit's tunnel address. A reply may name it,
    // but only at that address.
    final relayVia = '${parts[0]}:$kWgForwarderPort';
    if (via != null && via != relayVia) return null;
    return WgConfig(
      endpoint: endpointText,
      serverPublicKey: key,
      clientAddresses: [address],
      allowedIps: allowed,
      persistentKeepalive: ka,
      relayVia: relayVia,
    );
  } catch (_) {
    return null;
  }
}
