// Settings, Privacy: the WireGuard switch and its state, "Protected" when
// Z's relay connection goes through the in-app WireGuard tunnel and "Direct"
// otherwise. Shown only in builds that carry the managed tunnel.

import 'package:flutter/material.dart';

import '../core/wireguard/wg_exit.dart';
import '../core/wireguard/wg_tunnel.dart';
import '../l10n/app_localizations.dart';

class WgStatusTile extends StatelessWidget {
  const WgStatusTile({super.key, required this.exit});
  final WgExit exit;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return ListenableBuilder(
      listenable: exit,
      builder: (context, _) {
        final st = exit.status;
        final on = exit.userEnabled;
        final protected = on && st.viaExit;
        // Connecting only while the relay is still waiting for the tunnel;
        // once it has fallen back to a direct dial, Direct.
        final connecting =
            on && st.state == WgState.connecting && !exit.relayUsesDirect;
        final String state = protected
            ? l.wgStateProtected
            : connecting
                ? l.wgStateConnecting
                : l.wgStateDirect;
        final String help = protected
            ? l.wgHelpProtected
            : !on
                ? l.wgHelpOff
                : l.wgHelpDirect;
        return SwitchListTile(
          key: const ValueKey('wg-status-tile'),
          secondary: Icon(
            protected ? Icons.shield_outlined : Icons.public,
            semanticLabel: state,
          ),
          title: Text(l.wgSwitchTitle),
          subtitle: Semantics(
            liveRegion: true,
            container: true,
            label: [state, help].join('. '),
            excludeSemantics: true,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  state,
                  key: const ValueKey('wg-state'),
                  style: const TextStyle(fontWeight: FontWeight.w600),
                ),
                Text(help, style: const TextStyle(fontSize: 12)),
              ],
            ),
          ),
          value: on,
          onChanged: (v) => exit.setUserEnabled(v),
        );
      },
    );
  }
}
