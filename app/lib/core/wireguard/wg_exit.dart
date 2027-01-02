// App wiring for the in-app WireGuard exit: the FFI engine, the vault-backed
// key store and dev settings, routing the relay WebSocket through the
// engine's loopback proxy, and a ChangeNotifier for the developer tile.
//
// Release builds: on by default when the build carries the exit's pinned key
// and a provisioning URL (wg_flag.dart, "managed"); each device registers its
// own public key (wg_provision.dart). Otherwise off. Debug builds: the
// prototype switch.
//
// When on, the tunnel is tried first: at start-up the relay dial waits for
// the first attempt (longer on a first run, while this device registers),
// and only then goes ahead directly (shown as Direct). After a fallback to
// direct the tunnel is tried again in the background (backoff, network
// change, app resume), and the relay link moves over to it once the relay
// has answered through it.

import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:z_protocol/z_protocol.dart' show RelayClient;

import '../models.dart' show LinkStatus;
import '../transport.dart';
import '../vault.dart';
import 'wg_ffi.dart';
import 'wg_flag.dart';
import 'wg_keys.dart';
import 'wg_provision.dart';
import 'wg_tunnel.dart';

/// Developer-settings keys. Both sealed (not on `Vault.plainKeys`).
const String wgDevEnabledKey = 'wg_dev_enabled';
const String wgDevConfigKey = 'wg_dev_config_json';

/// The Settings switch for the managed tunnel: '0' is off, anything else
/// (including absent) is on. Sealed like the other wg_ keys.
const String wgUserEnabledKey = 'wg_user_enabled';

class WgVaultStore implements WgSecretStore {
  WgVaultStore(this._vault);
  final Vault _vault;
  @override
  Future<String?> read(String key) => _vault.kvGet(key);
  @override
  Future<void> write(String key, String value) => _vault.kvPut(key, value);
  @override
  Future<void> delete(String key) => _vault.kvDelete(key);
}

/// An HttpClient that sends [host]'s connections through the session's
/// loopback proxy. TLS to the relay, and its certificate check, are the
/// HttpClient's usual ones.
HttpClient tunnelHttpClient(WgSession s, String host) => HttpClient()
  ..connectionTimeout = const Duration(seconds: 15)
  ..findProxy = (uri) => uri.host == host ? s.proxyDirective : 'DIRECT';

class WgExit extends ChangeNotifier {
  WgExit._(
    this._vault,
    this._transport,
    WgEngine engine, {
    required this.managed,
    WgProvisioner Function(WgKeyManager keys, WgSecretStore store)? provisioner,
    Future<bool> Function(WgSession session)? relayAnswers,
  }) {
    if (managed) {
      _provisioner = (provisioner ?? _defaultProvisioner)(keys, _store);
    }
    controller = WgController(
      engine: engine,
      loadConfigJson: () => _configJson(engine),
      keys: keys,
      enabled: () => wgPrototypeEnabled(
        devSetting: _devEnabled,
        managed: managed,
        userEnabled: _userEnabled,
      ),
      relayTarget: () => relayTargetFor(_transport.serverUrl),
      onRouteChanged: (_) => unawaited(_reroute()),
      relayAnswers: relayAnswers ?? _relayAnswers,
      retryNoConfig: managed,
    );
    _sub = controller.changes.listen((st) {
      _noteHandshake(st);
      _noteRelayRoute(st);
      notifyListeners();
    });
    _transport.addListener(_onTransport);
  }

  /// The running instance, for the developer settings tile. Null in release
  /// builds and before the vault is open.
  static WgExit? current;

  final Vault _vault;
  final Transport _transport;
  late final WgController controller;
  late final WgSecretStore _store = WgVaultStore(_vault);
  late final WgKeyManager keys = WgKeyManager(_store);
  WgProvisioner? _provisioner;
  StreamSubscription<WgStatus>? _sub;
  Timer? _health;
  bool _devEnabled = false;
  bool _userEnabled = true;

  /// True for a build that carries the exit's pinned key and provisioning
  /// URL: the tunnel is on by default and each device provisions itself.
  final bool managed;

  static WgProvisioner _defaultProvisioner(
    WgKeyManager keys,
    WgSecretStore store,
  ) =>
      WgProvisioner(
        keys: keys,
        store: store,
        serverPublicKey: kWgServerPublicKey,
        provisionUrl: kWgProvisionUrl,
        endpoint: kWgEndpoint,
      );

  /// The config the controller starts from. Managed: this device's own
  /// provisioned config, fetched only once the engine library is known to
  /// load, so a build without the engine never contacts the service.
  /// Otherwise: the pasted developer config.
  Future<String?> _configJson(WgEngine engine) async {
    final prov = _provisioner;
    if (prov == null) return _vault.kvGet(wgDevConfigKey);
    if (!engine.load()) return null;
    return prov.loadConfigJson();
  }

  /// The Settings switch, on unless the user turned it off.
  bool get userEnabled => _userEnabled;

  /// True while the tunnel is wanted: the relay is "Protected" once it is up
  /// and "Direct" otherwise.
  bool get wanted => wgPrototypeEnabled(
        devSetting: _devEnabled,
        managed: managed,
        userEnabled: _userEnabled,
      );
  HttpClient? _client;
  LinkStatus? _lastLink;
  bool _attemptViaExit = false;
  Future<WgStatus>? _first;
  bool _firstNeedsRegistration = false;
  DateTime? _lastRecover;

  /// The least time between two recoveries set off by losing the relay
  /// link, so a flapping network does not restart the tunnel often.
  static const Duration linkRecoverGap = Duration(seconds: 30);

  bool get devEnabled => _devEnabled;
  WgStatus get status => controller.status;

  /// The relay link goes through the tunnel. Anything else is Direct.
  bool get protected => controller.status.viaExit;

  /// Starts the first tunnel attempt. Returns null (and does nothing) in a
  /// release build that is not managed. A build without the engine library
  /// (or, on iOS, without wgnet.xcframework linked in) falls back to direct.
  /// Call before the transport starts, and hold its first dial on
  /// [startupWait]. [relayAnswers] stands in for asking the relay, in tests.
  static Future<WgExit?> start(
    Vault vault,
    Transport transport, {
    WgEngine? engine,
    bool? managed,
    WgProvisioner Function(WgKeyManager keys, WgSecretStore store)? provisioner,
    Future<bool> Function(WgSession session)? relayAnswers,
  }) async {
    final isManaged =
        managed ?? (kWgManaged && wgManagedPlatform(Platform.operatingSystem));
    if (!isManaged && kWgIsRelease) return null;
    if (!wgPlatformSupported(Platform.operatingSystem)) return null;
    current?.dispose();
    final exit = WgExit._(
      vault,
      transport,
      engine ?? FfiWgEngine(),
      managed: isManaged,
      provisioner: provisioner,
      relayAnswers: relayAnswers,
    );
    exit._devEnabled = await vault.kvGet(wgDevEnabledKey) == '1';
    exit._userEnabled = await vault.kvGet(wgUserEnabledKey) != '0';
    current = exit;
    final prov = exit._provisioner;
    exit._firstNeedsRegistration =
        prov != null && exit.wanted && await prov.needsRegistration();
    exit._first = exit.controller.start();
    exit._health = Timer.periodic(
      const Duration(seconds: 60),
      (_) => unawaited(exit.controller.checkHealth()),
    );
    return exit;
  }

  WgState? _lastState;

  /// Managed builds: tells the provisioner whether a tunnel start with this
  /// device's registration reached the exit, so a registration the exit no
  /// longer holds is dropped and the next start registers again.
  void _noteHandshake(WgStatus st) {
    final prov = _provisioner;
    final was = _lastState;
    _lastState = st.state;
    if (prov == null || st.state == was) return;
    if (st.handshakeVerified) {
      // Up, or direct because the relay did not answer: the exit did.
      unawaited(prov.noteHandshake(ok: true));
    } else if (st.state == WgState.direct &&
        (st.reason == WgDirectReason.noHandshake ||
            st.reason == WgDirectReason.stale)) {
      unawaited(prov.noteHandshake(ok: false));
    }
  }

  /// Forgets this device's cached registration (managed builds), so the
  /// next tunnel start registers again. For the recovery path, when the
  /// cached config gets no handshake or the service refuses the key.
  Future<void> forgetProvisioning() async => _provisioner?.invalidate();

  /// The Settings switch for the managed tunnel.
  Future<void> setUserEnabled(bool on) async {
    _userEnabled = on;
    await _vault.kvPut(wgUserEnabledKey, on ? '1' : '0');
    notifyListeners();
    if (on) {
      await controller.start();
    } else {
      await controller.stop();
    }
  }

  /// Completes when the first tunnel attempt has finished, or after
  /// [limit], whichever is sooner. Never throws. By default the limit is
  /// [wgStartupWait], or [wgProvisionWait] when this device must register
  /// first, so the relay is not dialled before registration has finished.
  Future<void> startupWait([Duration? limit]) => _holdingRelay(waitForTunnel(
        _first ?? controller.start(),
        limit ?? startupLimit,
      ));

  /// How many waits for the tunnel are currently holding the relay's dial.
  int _relayHolds = 0;
  bool _relayWasUp = false;
  bool _relayUsesDirect = false;

  /// True while the relay's dials go out directly because the tunnel is not
  /// up: after a wait for the tunnel ran out while it was still connecting,
  /// or between background retries after a tunnel that was up went direct.
  /// The tunnel attempt itself keeps running; only the route shown changes.
  bool get relayUsesDirect => _relayUsesDirect;

  Future<void> _holdingRelay(Future<void> wait) async {
    _relayHolds++;
    try {
      await wait;
    } finally {
      _relayHolds--;
      if (_relayHolds == 0 &&
          controller.status.state == WgState.connecting &&
          !_disposedExit) {
        _relayUsesDirect = true;
        notifyListeners();
      }
    }
  }

  bool _disposedExit = false;

  void _noteRelayRoute(WgStatus st) {
    if (st.viaExit) {
      _relayWasUp = true;
      _relayUsesDirect = false;
    } else if (st.state == WgState.direct) {
      if (_relayWasUp) _relayUsesDirect = true;
      _relayWasUp = false;
    } else if (st.state == WgState.connecting &&
        _relayUsesDirect == false &&
        _relayHolds == 0 &&
        _transport.isRunning &&
        !_firstHoldPending) {
      // A background retry while the relay is already dialling directly.
      _relayUsesDirect = true;
    }
  }

  bool _firstHoldPending = true;

  /// The default limit for [startupWait].
  Duration get startupLimit =>
      wgStartupLimitFor(registering: _firstNeedsRegistration);

  /// The app came back to the front: check the tunnel, or try it again if
  /// it had fallen back to direct.
  Future<void> onResume() => controller.recover();

  /// The network changed: try the tunnel again if it is not up, and hold
  /// the relay's re-dial until that attempt has finished (at most
  /// [wgStartupWait]), so the re-dial goes through the tunnel when it can.
  Future<void> onNetworkChanged() async {
    _lastRecover = DateTime.now();
    if (controller.status.viaExit) {
      await controller.checkHealth();
      return;
    }
    final attempt = controller.recover();
    final held = waitForTunnel(attempt, wgStartupWait);
    _transport.holdUntil(held);
    await _holdingRelay(held);
    await attempt;
  }

  Future<void> setDevEnabled(bool on) async {
    _devEnabled = on;
    await _vault.kvPut(wgDevEnabledKey, on ? '1' : '0');
    notifyListeners();
    if (on) {
      await controller.start();
    } else {
      await controller.stop();
    }
  }

  /// Stores (or clears, with null) the provisioning JSON and retries.
  Future<void> setConfigJson(String? json) async {
    if (json == null || json.trim().isEmpty) {
      await _vault.kvDelete(wgDevConfigKey);
    } else {
      await _vault.kvPut(wgDevConfigKey, json.trim());
    }
    await controller.start();
  }

  /// Whether the relay answers through [s]: a connection made for this
  /// alone, which waits for the relay's challenge, never signs in, and is
  /// closed again. It goes through [s] or nowhere, a redirect included.
  Future<bool> _relayAnswers(WgSession s) async {
    final url = _transport.serverUrl;
    final host = relayTargetFor(url)?.host;
    if (host == null) return false;
    final client = tunnelHttpClient(s, host)
      ..findProxy = (_) => s.proxyDirective;
    try {
      await RelayClient.probe(url, client: client, timeout: wgAnswerWait);
      return true;
    } catch (_) {
      return false;
    } finally {
      client.close(force: true);
    }
  }

  /// Points relay WebSockets at the tunnel (or back to direct), then
  /// re-dials, since open sockets keep the route they were opened on.
  Future<void> _reroute() async {
    final s = controller.session;
    final host = controller.sessionHost;
    _client?.close(force: true);
    _client = null;
    if (s != null && host != null) {
      final c = tunnelHttpClient(s, host);
      _client = c;
      RelayClient.httpClientFactory = () => c;
    } else {
      RelayClient.httpClientFactory = null;
    }
    // Before the service has started the transport there is nothing to
    // re-dial: its first dial picks up the route set above.
    if (_transport.isRunning) {
      await _transport.setServer(_transport.serverUrl);
    }
  }

  /// Feeds relay connection results made through the tunnel to the
  /// controller (repeated failures: go direct), and restarts the tunnel
  /// when the relay address changes.
  void _onTransport() {
    final now = _transport.status;
    if (now == _lastLink) return;
    final was = _lastLink;
    _lastLink = now;
    if (now == LinkStatus.connecting) _firstHoldPending = false;
    if (now == LinkStatus.disconnected &&
        was == LinkStatus.connected &&
        _transport.isRunning &&
        !_attemptViaExit &&
        !controller.status.viaExit) {
      // A direct relay link was lost, often a network change: try the
      // tunnel before the transport re-dials.
      final last = _lastRecover;
      if (last == null || DateTime.now().difference(last) >= linkRecoverGap) {
        unawaited(onNetworkChanged());
      }
    }
    if (now == LinkStatus.connecting) {
      _attemptViaExit = controller.status.viaExit;
      final host = relayTargetFor(_transport.serverUrl)?.host;
      if (_attemptViaExit && host != controller.sessionHost) {
        unawaited(controller.start());
      }
      return;
    }
    if (was == LinkStatus.connecting && _attemptViaExit) {
      unawaited(
        controller.reportRelayAttempt(ok: now == LinkStatus.connected),
      );
    }
  }

  @override
  void dispose() {
    _disposedExit = true;
    _health?.cancel();
    _sub?.cancel();
    _transport.removeListener(_onTransport);
    RelayClient.httpClientFactory = null;
    _client?.close(force: true);
    unawaited(controller.dispose());
    if (identical(current, this)) current = null;
    super.dispose();
  }
}
