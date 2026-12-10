// WireGuard exit prototype (feature/swiss-wireguard).
//
// Pure Dart: no Flutter imports, so the parsing and validation here run
// under plain `dart test` as well as `flutter test`.
//
// A [WgConfig] describes ONE exit: the client's tunnel address, the exit's
// public key and endpoint, and what to route. It never contains the
// client's private key; that lives in the vault (see wg_keys.dart) and is
// only joined to the config at the moment the tunnel is brought up
// ([toWgQuick]). Nothing in here is derived from, or linked to, the Z
// identity.

import 'dart:convert';

/// The only application the tunnel may carry. The exit tunnel is per-app
/// (VpnService allowed-application list), never device-wide.
const String zAndroidPackage = 'com.zmessenger.www';

class WgConfigError implements Exception {
  WgConfigError(this.field, this.message);
  final String field;
  final String message;
  @override
  String toString() => 'WgConfigError($field): $message';
}

/// A Curve25519 key in WireGuard's text form: standard base64 of 32 bytes.
bool isWgKey(String s) {
  if (s.length != 44 || !s.endsWith('=')) return false;
  try {
    return base64.decode(s).length == 32;
  } on FormatException {
    return false;
  }
}

/// An IPv4 or IPv6 network in CIDR form (`10.66.0.2/32`, `::/0`).
bool isCidr(String s) {
  final parts = s.split('/');
  if (parts.length != 2) return false;
  final bits = int.tryParse(parts[1]);
  if (bits == null) return false;
  if (_isIpv4(parts[0])) return bits >= 0 && bits <= 32;
  if (_isIpv6(parts[0])) return bits >= 0 && bits <= 128;
  return false;
}

bool _isIpv4(String s) {
  final o = s.split('.');
  if (o.length != 4) return false;
  for (final x in o) {
    final n = int.tryParse(x);
    if (x.isEmpty || x.length > 3 || n == null || n < 0 || n > 255) {
      return false;
    }
  }
  return true;
}

bool _isIpv6(String s) =>
    s.contains(':') &&
    RegExp(r'^[0-9a-fA-F:.]+$').hasMatch(s) &&
    !s.contains(':::') &&
    '::'.allMatches(s).length <= 1;

bool isIpAddress(String s) => _isIpv4(s) || _isIpv6(s);

final _hostName =
    RegExp(r'^(?=.{1,253}$)([a-zA-Z0-9-]{1,63}\.)*[a-zA-Z0-9-]{1,63}$');

/// `host:port` or `[v6]:port`. The host is a name or an address.
({String host, int port})? parseEndpoint(String s) {
  String host;
  String portText;
  if (s.startsWith('[')) {
    final close = s.indexOf(']');
    if (close < 0 || close + 1 >= s.length || s[close + 1] != ':') return null;
    host = s.substring(1, close);
    portText = s.substring(close + 2);
    if (!_isIpv6(host)) return null;
  } else {
    final i = s.lastIndexOf(':');
    if (i <= 0) return null;
    host = s.substring(0, i);
    portText = s.substring(i + 1);
    if (host.contains(':')) return null; // a bare v6 must be bracketed
    if (!_isIpv4(host) && !_hostName.hasMatch(host)) return null;
  }
  final port = int.tryParse(portText);
  if (port == null || port < 1 || port > 65535) return null;
  return (host: host, port: port);
}

class WgConfig {
  WgConfig({
    required this.endpoint,
    required this.serverPublicKey,
    required this.clientAddresses,
    this.dns = const [],
    this.allowedIps = const ['0.0.0.0/0', '::/0'],
    this.persistentKeepalive = 25,
    this.mtu,
  }) {
    _validate();
  }

  /// `host:port` of the exit. Configurable; there is no baked-in server.
  final String endpoint;

  /// The exit's public key (base64). Public by nature, not a secret.
  final String serverPublicKey;

  /// The client's address(es) inside the tunnel, CIDR.
  final List<String> clientAddresses;

  /// Resolvers to use while the tunnel is up (addresses only).
  final List<String> dns;

  /// What the peer routes. Default: all of Z's own traffic.
  final List<String> allowedIps;

  /// Seconds; 0 disables. Keeps NAT bindings alive, and costs battery.
  final int persistentKeepalive;
  final int? mtu;

  void _validate() {
    if (parseEndpoint(endpoint) == null) {
      throw WgConfigError('endpoint', 'expected host:port');
    }
    if (!isWgKey(serverPublicKey)) {
      throw WgConfigError('serverPublicKey', 'expected a base64 32-byte key');
    }
    if (clientAddresses.isEmpty || !clientAddresses.every(isCidr)) {
      throw WgConfigError('clientAddresses', 'expected one or more CIDRs');
    }
    if (!dns.every(isIpAddress)) {
      throw WgConfigError('dns', 'expected IP addresses');
    }
    if (allowedIps.isEmpty || !allowedIps.every(isCidr)) {
      throw WgConfigError('allowedIps', 'expected one or more CIDRs');
    }
    if (persistentKeepalive < 0 || persistentKeepalive > 65535) {
      throw WgConfigError('persistentKeepalive', 'expected 0..65535');
    }
    final m = mtu;
    if (m != null && (m < 1280 || m > 1500)) {
      throw WgConfigError('mtu', 'expected 1280..1500');
    }
  }

  static List<String> _strings(Object? v, String field) {
    if (v == null) return const [];
    if (v is String) {
      return v
          .split(',')
          .map((s) => s.trim())
          .where((s) => s.isNotEmpty)
          .toList();
    }
    if (v is List && v.every((e) => e is String)) return v.cast<String>();
    throw WgConfigError(field, 'expected a string or a list of strings');
  }

  /// Parses the provisioning JSON. Unknown keys are rejected, so a pasted
  /// config that carries a private key (`privateKey`) is refused rather
  /// than silently accepted and stored.
  factory WgConfig.fromJson(Map<String, Object?> j) {
    const known = {
      'endpoint',
      'serverPublicKey',
      'clientAddresses',
      'dns',
      'allowedIps',
      'persistentKeepalive',
      'mtu',
    };
    for (final k in j.keys) {
      if (!known.contains(k)) throw WgConfigError(k, 'unknown field');
    }
    final endpoint = j['endpoint'];
    final pub = j['serverPublicKey'];
    if (endpoint is! String) throw WgConfigError('endpoint', 'required');
    if (pub is! String) throw WgConfigError('serverPublicKey', 'required');
    final ka = j['persistentKeepalive'] ?? 25;
    final mtu = j['mtu'];
    if (ka is! int) throw WgConfigError('persistentKeepalive', 'expected int');
    if (mtu != null && mtu is! int) throw WgConfigError('mtu', 'expected int');
    final allowed = _strings(j['allowedIps'], 'allowedIps');
    return WgConfig(
      endpoint: endpoint.trim(),
      serverPublicKey: pub.trim(),
      clientAddresses: _strings(j['clientAddresses'], 'clientAddresses'),
      dns: _strings(j['dns'], 'dns'),
      allowedIps: allowed.isEmpty ? const ['0.0.0.0/0', '::/0'] : allowed,
      persistentKeepalive: ka,
      mtu: mtu as int?,
    );
  }

  static WgConfig parse(String jsonText) {
    final Object? v;
    try {
      v = jsonDecode(jsonText);
    } on FormatException {
      throw WgConfigError('json', 'not valid JSON');
    }
    if (v is! Map) throw WgConfigError('json', 'expected an object');
    return WgConfig.fromJson(v.cast<String, Object?>());
  }

  Map<String, Object?> toJson() => {
        'endpoint': endpoint,
        'serverPublicKey': serverPublicKey,
        'clientAddresses': clientAddresses,
        if (dns.isNotEmpty) 'dns': dns,
        'allowedIps': allowedIps,
        'persistentKeepalive': persistentKeepalive,
        if (mtu != null) 'mtu': mtu,
      };

  /// The wg-quick text that the Android library (`Config.parse`) and the wg
  /// tools read. [includedApplications] scopes the tunnel to Z alone; pass
  /// an empty list only for desktop or peer tooling, where it does not apply.
  ///
  /// The result contains [clientPrivateKey]: never log it, never persist it.
  String toWgQuick({
    required String clientPrivateKey,
    List<String> includedApplications = const [zAndroidPackage],
  }) {
    if (!isWgKey(clientPrivateKey)) {
      throw WgConfigError('clientPrivateKey', 'expected a base64 32-byte key');
    }
    final b = StringBuffer()
      ..writeln('[Interface]')
      ..writeln('PrivateKey = $clientPrivateKey')
      ..writeln('Address = ${clientAddresses.join(', ')}');
    if (dns.isNotEmpty) b.writeln('DNS = ${dns.join(', ')}');
    if (mtu != null) b.writeln('MTU = $mtu');
    if (includedApplications.isNotEmpty) {
      b.writeln('IncludedApplications = ${includedApplications.join(', ')}');
    }
    b
      ..writeln()
      ..writeln('[Peer]')
      ..writeln('PublicKey = $serverPublicKey')
      ..writeln('AllowedIPs = ${allowedIps.join(', ')}')
      ..writeln('Endpoint = $endpoint');
    if (persistentKeepalive > 0) {
      b.writeln('PersistentKeepalive = $persistentKeepalive');
    }
    return b.toString();
  }
}
