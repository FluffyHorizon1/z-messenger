// Developer settings: the WireGuard exit prototype (debug builds only).
// Never shown in a release build; its words still come from the ARB, like
// every other screen's.

import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show Clipboard, ClipboardData;

import '../core/wireguard/wg_config.dart';
import '../core/wireguard/wg_exit.dart';
import '../l10n/app_localizations.dart';

class WgDevTile extends StatelessWidget {
  const WgDevTile({super.key, required this.exit});
  final WgExit exit;

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return ListenableBuilder(
      listenable: exit,
      builder: (context, _) => Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          SwitchListTile(
            secondary: const Icon(Icons.vpn_lock_outlined),
            title: Text(l.wgTileTitle),
            subtitle: Text(
              exit.status.summary,
              style: const TextStyle(fontSize: 12),
            ),
            value: exit.devEnabled,
            onChanged: (v) => exit.setDevEnabled(v),
          ),
          ListTile(
            leading: const Icon(Icons.settings_ethernet),
            title: Text(l.wgConfigTitle),
            subtitle: Text(
              l.wgConfigSubtitle,
              style: const TextStyle(fontSize: 12),
            ),
            onTap: () => _edit(context),
          ),
        ],
      ),
    );
  }

  Future<void> _edit(BuildContext context) async {
    final pub = (await exit.keys.loadOrCreate()).publicKeyBase64;
    if (!context.mounted) return;
    final l = AppLocalizations.of(context);
    final ctrl = TextEditingController();
    String? error;
    final result = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setState) => AlertDialog(
          title: Text(l.wgConfigTitle),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(l.wgPublicKeyLabel),
              SelectableText(pub, style: const TextStyle(fontSize: 12)),
              TextButton(
                onPressed: () => Clipboard.setData(ClipboardData(text: pub)),
                child: Text(l.wgCopyPublicKey),
              ),
              TextField(
                controller: ctrl,
                maxLines: 6,
                autocorrect: false,
                enableSuggestions: false,
                enableIMEPersonalizedLearning: false,
                decoration: InputDecoration(
                  hintText: '{"endpoint":"192.168.1.10:51820", ...}',
                  errorText: error,
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, ''),
              child: Text(l.wgClear),
            ),
            FilledButton(
              onPressed: () {
                try {
                  WgConfig.parse(ctrl.text);
                  Navigator.pop(ctx, ctrl.text);
                } on WgConfigError catch (e) {
                  setState(() => error = '${e.field}: ${e.message}');
                }
              },
              child: Text(l.wgSave),
            ),
          ],
        ),
      ),
    );
    if (result == null) return;
    await exit.setConfigJson(result.isEmpty ? null : result);
  }
}
