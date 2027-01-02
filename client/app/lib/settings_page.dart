import 'dart:async';
import 'dart:io';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';

import 'controller.dart';
import 'autostart.dart';
import 'desktop_service.dart';
import 'enroll.dart';
import 'egress.dart';

/// Settings window: only the import until the connection is set up; then the details, the export and the background service.
class SettingsPage extends StatefulWidget {
  final OneqController c;
  const SettingsPage({super.key, required this.c});
  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  late final TextEditingController _relays, _community, _user, _name, _ca, _password;
  bool _withKey = false;
  String? _note;
  bool _noteIsError = false;
  String _service = '';
  bool _svcBusy = false;
  bool _svcRunning = false; // decides which of Start / Stop is offered
  Timer? _svcTimer;

  OneqController get c => widget.c;
  bool get _locked => c.active || c.busy;

  @override
  void initState() {
    super.initState();
    _relays = TextEditingController(text: c.settings.relays);
    _community = TextEditingController(text: c.settings.community);
    _user = TextEditingController(text: c.settings.user);
    _name = TextEditingController(text: c.settings.name);
    _ca = TextEditingController(text: c.settings.ca);
    _password = TextEditingController(text: c.password);
    _configured = c.settings.isConfigured;
    c.addListener(_controllerChanged);
    if (Platform.isWindows || Platform.isMacOS) {
      _refreshService();
      _svcTimer = Timer.periodic(const Duration(seconds: 3), (_) => _refreshService());
    }
  }

  late bool _configured = c.settings.isConfigured;

  /// The settings can arrive while the page is open (sent from /admin): show them.
  void _controllerChanged() {
    if (!mounted) return;
    setState(() {
      if (_configured != c.settings.isConfigured) {
        _configured = c.settings.isConfigured;
        _fillForm();
        if (_configured) {
          _note = 'Settings received. Type your password and connect.';
          _noteIsError = false;
        }
      }
    });
  }

  @override
  void dispose() {
    c.removeListener(_controllerChanged);
    _svcTimer?.cancel();
    super.dispose();
  }

  void _readForm() {
    c.settings
      ..relays = _relays.text
      ..community = _community.text.trim()
      ..user = _user.text.trim()
      ..name = _name.text.trim()
      ..ca = _ca.text;
    c.password = _password.text;
  }

  void _fillForm() {
    _relays.text = c.settings.relays;
    _community.text = c.settings.community;
    _user.text = c.settings.user;
    _name.text = c.settings.name;
    _ca.text = c.settings.ca;
    _password.text = c.password;
  }

  void _say(String m, {bool error = false}) => setState(() {
        _note = m;
        _noteIsError = error;
      });

  Future<void> _save() async {
    _readForm();
    await c.save();
    if (mounted) Navigator.pop(context); // back to the main page
  }

  // ------------------------------------------------------------------ export / import
  Future<String> _exportText() async {
    _readForm();
    return c.exportJson(withKey: _withKey);
  }

  Future<String?> _askPassword() async {
    final field = TextEditingController();
    return showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Password the file was encrypted with'),
        content: TextField(controller: field, obscureText: true, autofocus: true, onSubmitted: (v) => Navigator.pop(ctx, v)),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, field.text), child: const Text('Import')),
        ],
      ),
    );
  }

  Future<void> _exportFile() async {
    try {
      final text = await _exportText();
      final loc = await getSaveLocation(
        suggestedName: 'oneq-settings.json',
        acceptedTypeGroups: const [XTypeGroup(label: 'oneq settings', extensions: ['json'])],
      );
      if (loc == null) return;
      await File(loc.path).writeAsString(text);
      _say('Exported to ${loc.path}');
    } catch (e) {
      _say('Export failed: $e', error: true);
    }
  }

  Future<void> _import(Future<String?> Function() source) async {
    try {
      final text = await source();
      if (text == null || text.trim().isEmpty) return;
      final relay = enrollRelay(text);
      if (relay != null) {
        if (!mounted || !await confirmEnrollment(context, relay)) return;
        final msg = await c.enroll(text.trim());
        _fillForm();
        _say(msg);
        return;
      }
      _readForm();
      final passphrase = c.password.isNotEmpty ? c.password : await _askPassword();
      if (passphrase == null) return;
      final msg = await c.importJson(text, passphrase);
      _fillForm();
      _say(msg);
    } on FormatException catch (e) {
      _say('Import failed: ${e.message}', error: true);
    } catch (e) {
      _say('Import failed: $e', error: true);
    }
  }

  Future<String?> _readFile() async {
    final f = await openFile(acceptedTypeGroups: const [XTypeGroup(label: 'oneq settings', extensions: ['json'])]);
    if (f == null) return null;
    if (await f.length() > 1024 * 1024) throw const FormatException('The file is too large to be a settings file.');
    return f.readAsString();
  }

  // ------------------------------------------------------------------ background service (desktop)
  Future<void> _refreshService() async {
    final st = await DesktopService.readStatus();
    final running = st != null && st.state != 'stopped';
    if (mounted) {
      setState(() {
        _svcRunning = running;
        _service = running ? 'running (${st.state})' : 'not running';
      });
    }
  }

  Future<void> _svcAction(String what) async {
    setState(() => _svcBusy = true);
    try {
      await DesktopService.control(what);
      _say('Service: $what done.');
    } catch (e) {
      _say('Service: $e', error: true);
    } finally {
      await _refreshService();
      if (mounted) setState(() => _svcBusy = false);
    }
  }

  // ------------------------------------------------------------------ UI
  Widget _noteText(ColorScheme cs) => Padding(
        padding: const EdgeInsets.only(top: 16),
        child: SelectableText(_note!, style: TextStyle(color: _noteIsError ? cs.error : cs.primary)),
      );

  /// Nothing is set up yet: only the import.
  Widget _importOnly(ColorScheme cs) => ListView(padding: const EdgeInsets.all(16), children: [
        Wrap(spacing: 8, runSpacing: 8, children: [
          FilledButton.icon(
              onPressed: _locked ? null : () => _import(_readFile), icon: const Icon(Icons.file_download_rounded), label: const Text('Import from file…')),
        ]),
        const Padding(
          padding: EdgeInsets.only(top: 12),
          child: Text('A settings file, or the enrollment link (oneq://…) from your administrator.'),
        ),
        if (c.waitingCode != null)
          Card(
            margin: const EdgeInsets.only(top: 16),
            child: ListTile(
              leading: const Icon(Icons.hourglass_top_rounded),
              title: Text('Waiting for the settings · code ${c.waitingCode}'),
              subtitle: Text('Or ask your administrator to send them from /admin to "${Platform.localHostname}".'),
            ),
          ),
        if (_note != null) _noteText(cs),
      ]);

  Widget _field(TextEditingController t, String label, {int lines = 1, bool secret = false}) => Padding(
        padding: const EdgeInsets.only(bottom: 12),
        child: TextField(
          controller: t,
          obscureText: secret,
          minLines: lines,
          maxLines: secret ? 1 : lines,
          enabled: !_locked,
          decoration: InputDecoration(labelText: label, border: const OutlineInputBorder()),
        ),
      );

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    final desktop = Platform.isWindows || Platform.isMacOS || Platform.isLinux;
    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: SafeArea(
        child: !c.settings.isConfigured ? _importOnly(cs) : ListView(padding: const EdgeInsets.all(16), children: [
          if (_locked)
            const Card(child: ListTile(leading: Icon(Icons.info_rounded), title: Text('Disconnect to change the connection settings.'))),
          Text('Connection', style: Theme.of(context).textTheme.titleMedium),
          const SizedBox(height: 8),
          _field(_relays, 'Relays (https://host:port, one per line)', lines: 2),
          _field(_community, 'Community'),
          _field(_user, 'User'),
          _field(_password, 'Password (not saved)', secret: true),
          _field(_name, 'Device name (optional)'),
          _field(_ca, 'Private CA certificate, PEM (empty = public CAs)', lines: 3),
          SwitchListTile(
            title: const Text('Send everything through the relay'),
            value: c.settings.forceRelay,
            onChanged: _locked ? null : (v) => setState(() => c.settings.forceRelay = v),
          ),
          SwitchListTile(
            title: const Text('Use routed networks'),
            subtitle: const Text('Reach the private networks the administrator routed through a gateway member (for example 192.168.16.0/24).'),
            value: c.settings.acceptRoutes,
            onChanged: _locked ? null : (v) => setState(() => c.settings.acceptRoutes = v),
          ),
          ListenableBuilder(
            listenable: c,
            builder: (_, _) {
              final exitPeers = (c.snap?.peers ?? []).where((p) => p.exitNode).toList();
              final options = [
                const DropdownMenuItem(value: '', child: Text('None — direct internet')),
                ...exitPeers.map((p) => DropdownMenuItem(
                  value: p.name,
                  child: Text('${p.name}${p.publicIp.isNotEmpty ? '  (${p.publicIp})' : ''}'),
                )),
                if (c.settings.exitNode.isNotEmpty && !exitPeers.any((p) => p.name == c.settings.exitNode))
                  DropdownMenuItem(value: c.settings.exitNode, child: Text(c.settings.exitNode)),
              ];
              return Padding(
                padding: const EdgeInsets.only(bottom: 12),
                child: DropdownButtonFormField<String>(
                  initialValue: c.settings.exitNode.isEmpty ? '' : c.settings.exitNode,
                  decoration: const InputDecoration(
                    labelText: 'Exit node (route internet traffic through)',
                    border: OutlineInputBorder(),
                  ),
                  items: options,
                  onChanged: _locked ? null : (v) { setState(() { c.settings.exitNode = v ?? ''; c.exitChosen = true; }); },
                ),
              );
            },
          ),
          ListenableBuilder(
            listenable: c,
            builder: (_, _) => c.egress == null
                ? const SizedBox.shrink()
                : EgressSelector(egress: c.egress!, onChanged: c.selectEgress),
          ),
          if (Platform.isAndroid) ...[
            SwitchListTile(
              title: const Text('SOCKS5 proxy for hotspot devices'),
              subtitle: const Text('Devices connected to this phone\'s Wi-Fi hotspot reach the routed networks (needs "Use routed '
                  'networks"). Listens on port 1080 of the hotspot address only; the notification shows the address.'),
              value: c.settings.socksEnabled,
              onChanged: _locked
                  ? null
                  : (v) async {
                      setState(() => c.settings.socksEnabled = v);
                      if (v) await c.loadSocksPassword();
                      await c.save();
                    },
            ),
            if (c.settings.socksEnabled)
              ListenableBuilder(
                listenable: c,
                builder: (_, _) => ListTile(
                  title: SelectableText('User: ${OneqController.socksUser}\nPassword: ${c.socksPassword}'),
                  trailing: IconButton(
                    icon: const Icon(Icons.refresh_rounded),
                    tooltip: 'New password',
                    onPressed: _locked ? null : () => c.loadSocksPassword(renew: true),
                  ),
                ),
              ),
          ],
          if (desktop)
            SwitchListTile(
              title: const Text('Start hidden in the tray'),
              value: c.settings.startHidden,
              onChanged: (v) => setState(() => c.settings.startHidden = v),
            ),
          if (Platform.isWindows)
            SwitchListTile(
              title: const Text('Open in the tray at sign-in'),
              subtitle: const Text('Needed for a login confirmation to bring this window up by itself.'),
              value: c.settings.openAtSignIn,
              onChanged: (v) async {
                setState(() => c.settings.openAtSignIn = v);
                await c.save();
                await applyOpenAtSignIn(v);
              },
            ),
          SwitchListTile(
            title: const Text('Start at boot'),
            subtitle: Text(Platform.isAndroid
                ? 'Keeps the connection details, including the password, encrypted with a key in the Android Keystore, so the node '
                    'can connect without opening the app. Also used by the Android "Always-on VPN" option.'
                : 'The node runs as a background service. With this on, the service starts at boot, before anyone logs in; '
                    'otherwise it is installed but started by hand. Applies the next time you press Connect.'),
            value: c.settings.autoStart,
            onChanged: _locked ? null : (v) => setState(() => c.settings.autoStart = v),
          ),
          CheckboxListTile(
            dense: true,
            contentPadding: EdgeInsets.zero,
            title: const Text('Check for updates automatically'),
            value: c.settings.updateCheck,
            onChanged: _locked ? null : (v) => setState(() => c.settings.updateCheck = v ?? true),
          ),
          ListenableBuilder(
            listenable: c,
            builder: (_, _) => Wrap(spacing: 12, crossAxisAlignment: WrapCrossAlignment.center, children: [
              OutlinedButton(onPressed: c.updateBusy ? null : c.checkUpdate, child: const Text('Check for updates')),
              if (c.updateMessage.isNotEmpty) Text(c.updateMessage),
            ]),
          ),
          const SizedBox(height: 8),
          Align(alignment: Alignment.centerLeft, child: FilledButton(onPressed: _locked ? null : _save, child: const Text('Save'))),
          if (desktop) ...[
            const Divider(height: 40),
            Text('Export', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 4),
            const Text('The exported file is encrypted with your account password (type it above) and contains it.'),
            CheckboxListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              title: const Text('Include this device\'s node key (keeps its address; moves the identity)'),
              value: _withKey,
              onChanged: (v) => setState(() => _withKey = v ?? false),
            ),
            Align(alignment: Alignment.centerLeft, child: OutlinedButton.icon(onPressed: _exportFile, icon: const Icon(Icons.file_upload_rounded), label: const Text('Export to file…'))),
          ],
          if (Platform.isWindows || Platform.isMacOS) ...[
            const Divider(height: 40),
            Text('Background service', style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 4),
            Text('Keeps the node connected from boot, even when nobody is logged in and this window is closed.\nStatus: $_service'),
            const SizedBox(height: 8),
            Wrap(spacing: 8, runSpacing: 8, children: [
              if (!_svcRunning) OutlinedButton(onPressed: _svcBusy ? null : () => _svcAction('start'), child: const Text('Start')),
              if (_svcRunning) OutlinedButton(onPressed: _svcBusy ? null : () => _svcAction('stop'), child: const Text('Stop')),
              OutlinedButton(onPressed: _svcBusy ? null : () => _svcAction('uninstall'), child: const Text('Uninstall')),
            ]),
          ],
          if (_note != null) _noteText(cs),
        ]),
      ),
    );
  }
}
