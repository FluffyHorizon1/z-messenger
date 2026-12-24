// Device-local WireGuard keypair for the exit prototype. Pure Dart.
//
// Independence from the Z identity is the point of this file:
//  * the keypair comes from a fresh random X25519 key, never from the Z
//    identity's keys or seed, and no identity is passed in here at all;
//  * the private key is kept only in the vault (sealed) under its own name,
//    and is handed to the platform only when the tunnel comes up;
//  * nothing here sends either key to the relay. The exit sees the WG
//    public key; the relay never does, so the relay stays account-free and
//    the exit cannot tie a tunnel to a Z identity from the keys alone.
//  * neither key is logged: [WgKeyPair.toString] is redacted.

import 'dart:convert';

import 'package:cryptography/cryptography.dart';

/// Where the private key lives. The app backs this with the sealed vault
/// key-value store; tests back it with a map.
abstract class WgSecretStore {
  Future<String?> read(String key);
  Future<void> write(String key, String value);
  Future<void> delete(String key);
}

/// The vault key. Deliberately not on `Vault.plainKeys`: it is sealed.
const String wgPrivateKeyName = 'wg_client_private_key_v1';

class WgKeyPair {
  const WgKeyPair._(this.privateKeyBase64, this.publicKeyBase64);

  /// Secret. Joined to the config only to bring the tunnel up.
  final String privateKeyBase64;

  /// Given to the exit operator when provisioning this device.
  final String publicKeyBase64;

  @override
  String toString() =>
      'WgKeyPair(public: $publicKeyBase64, private: <redacted>)';
}

class WgKeyManager {
  WgKeyManager(this._store, {X25519? algorithm})
      : _x25519 = algorithm ?? X25519();

  final WgSecretStore _store;
  final X25519 _x25519;

  /// Returns this device's WG keypair, creating it on first use.
  Future<WgKeyPair> loadOrCreate() async {
    final existing = await _store.read(wgPrivateKeyName);
    if (existing != null) {
      final priv = base64.decode(existing);
      if (priv.length == 32) {
        return WgKeyPair._(existing, await _publicFor(priv));
      }
    }
    final kp = await _x25519.newKeyPair();
    final priv = await kp.extractPrivateKeyBytes();
    final pub = await kp.extractPublicKey();
    final privB64 = base64.encode(priv);
    await _store.write(wgPrivateKeyName, privB64);
    return WgKeyPair._(privB64, base64.encode(pub.bytes));
  }

  /// Forgets the keypair; the next tunnel uses a new one (and the exit must
  /// be given the new public key).
  Future<void> rotate() => _store.delete(wgPrivateKeyName);

  Future<String> _publicFor(List<int> priv) async {
    final kp = await _x25519.newKeyPairFromSeed(priv);
    return base64.encode((await kp.extractPublicKey()).bytes);
  }
}
