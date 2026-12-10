// Developer settings: the WireGuard exit prototype (debug builds only).
// English-only on purpose: this tile never ships in a release build.

import 'package:flutter/material.dart';
import 'package:flutter/services.dart' show Clipboard, ClipboardData;

import '../core/wireguard/wg_config.dart';
import '../core/wireguard/wg_exit.dart';

class WgDevTile extends StatelessWidget {
  const WgDevTile({super.key, required this.exit});
  final WgExit exit;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: exit,
      builder: (context, _) => Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          SwitchListTile(
            secondary: const Icon(Icons.vpn_lock_outlined),
            title: const Text('Exit tunnel (prototype)'),
            subtitle: Text(
              exit.status.summary,
              style: const TextStyle(fontSize: 12),
            ),
            value: exit.devEnabled,
            onChanged: (v) => exit.setDevEnabled(v),
          ),
          ListTile(
            leading: const Icon(Icons.settings_ethernet),
            title: const Text('Exit tunnel config'),
            subtitle: const Text(
              'Paste the exit JSON; copy this device\'s WG public key',
              style: TextStyle(fontSize: 12),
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
    final ctrl = TextEditingController();
    String? error;
    final result = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setState) => AlertDialog(
          title: const Text('Exit tunnel config'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('This device\'s WG public key:'),
              SelectableText(pub, style: const TextStyle(fontSize: 12)),
              TextButton(
                onPressed: () => Clipboard.setData(ClipboardData(text: pub)),
                child: const Text('Copy public key'),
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
              child: const Text('Clear'),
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
              child: const Text('Save'),
            ),
          ],
        ),
      ),
    );
    if (result == null) return;
    await exit.setConfigJson(result.isEmpty ? null : result);
  }
}
