import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:package_info_plus/package_info_plus.dart';
import 'package:tray_manager/tray_manager.dart';
import 'package:window_manager/window_manager.dart';

import 'autostart.dart';
import 'controller.dart';
import 'core.dart';
import 'egress.dart';
import 'enroll.dart';
import 'settings_page.dart';
import 'approval_card.dart';
import 'update_banner.dart';

final controller = OneqController();
final navigatorKey = GlobalKey<NavigatorState>();
bool get isDesktop => Platform.isWindows || Platform.isMacOS || Platform.isLinux;

/// The window/app title, from the package version (pubspec `version`), so it can never drift from the real build.
String appTitle = 'oneq';

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  appTitle = 'oneq ${(await PackageInfo.fromPlatform()).version}';
  await controller.load();
  await controller.attach();
  controller.startWaiting();
  if (isDesktop) {
    await windowManager.ensureInitialized();
    await windowManager.setPreventClose(true); // the close button hides the window; the tray keeps the app alive
    // --tray: started at sign-in
    final hidden = args.contains('--tray') || controller.settings.startHidden;
    if (controller.settings.isConfigured) unawaited(applyOpenAtSignIn(controller.settings.openAtSignIn));
    await windowManager.waitUntilReadyToShow(WindowOptions(size: const Size(520, 760), minimumSize: const Size(380, 520), title: appTitle), () async {
      if (!hidden) {
        await windowManager.show();
        await windowManager.focus();
      }
    });
    TrayHandler.start();
  }
  runApp(const OneqApp());
}

/// Tray icon: colour shows the state; left click opens the window, right click the menu.
class TrayHandler with TrayListener, WindowListener {
  static final TrayHandler _i = TrayHandler._();
  TrayHandler._();
  String _icon = '';
  String _menuSig = '';
  final Set<String> _seenLogins = {};
  bool _loginWaiting = false;

  static void start() {
    trayManager.addListener(_i);
    windowManager.addListener(_i);
    controller.addListener(_i._refresh);
    _i._refresh();
  }

  String get _state {
    if (!controller.active) return 'off';
    return controller.snap?.state == 'connected' && (controller.snap?.peers.any((p) => p.session) ?? false) ? 'connected' : 'connecting';
  }

  Future<void> _refresh() async {
    // a login waiting for a confirmation brings the window up, once for each request
    final fresh = controller.approvals.where((a) => _seenLogins.add(a.key)).toList();
    if (fresh.isNotEmpty) {
      navigatorKey.currentState?.popUntil((r) => r.isFirst); // the request is shown on the first page
      await _show();
    }
    // answered on another device, or expired: nothing left to ask, so the window goes away
    final waiting = controller.snap?.approvals;
    if (waiting != null) {
      final gone = _loginWaiting && waiting.isEmpty;
      _loginWaiting = waiting.isNotEmpty;
      if (gone) await windowManager.hide();
    }
    final ext = Platform.isWindows ? 'ico' : 'png';
    final icon = 'assets/tray_$_state.$ext';
    if (icon != _icon) {
      _icon = icon;
      await trayManager.setIcon(icon);
    }
    final s = controller.snap;
    final sig = '${controller.active}|${controller.busy}|${s?.ip}|${s?.peers.where((p) => p.session).length}';
    if (sig != _menuSig) {
      _menuSig = sig;
      final up = s?.peers.where((p) => p.session).length ?? 0;
      await trayManager.setToolTip(controller.active ? 'oneq: ${s?.ip ?? ''} - $up peer(s) connected' : 'oneq: disconnected');
      await trayManager.setContextMenu(Menu(items: [
        MenuItem(key: 'open', label: 'Open oneq'),
        MenuItem(key: 'settings', label: 'Settings…'),
        MenuItem.separator(),
        MenuItem(key: 'toggle', label: controller.active ? 'Disconnect' : 'Connect', disabled: controller.busy),
        MenuItem.separator(),
        MenuItem(key: 'quit', label: 'Quit'),
      ]));
    }
  }

  Future<void> _show() async {
    if (await windowManager.isMinimized()) await windowManager.restore();
    await windowManager.show();
    // Windows does not let a program in the background take the focus; this still puts the window on top
    await windowManager.setAlwaysOnTop(true);
    await windowManager.focus();
    await windowManager.setAlwaysOnTop(false);
  }

  @override
  void onTrayIconMouseDown() => _show();

  @override
  void onTrayIconRightMouseDown() => trayManager.popUpContextMenu();

  @override
  void onTrayMenuItemClick(MenuItem menuItem) async {
    switch (menuItem.key) {
      case 'open':
        await _show();
      case 'settings':
        await _show();
        navigatorKey.currentState?.push(MaterialPageRoute(builder: (_) => SettingsPage(c: controller)));
      case 'toggle':
        if (controller.active) {
          await controller.disconnect();
        } else if (controller.password.isEmpty) {
          await _show(); // the password is never stored: ask for it
        } else {
          await controller.connect();
        }
      case 'quit':
        if (controller.active) await controller.disconnect();
        await trayManager.destroy();
        await windowManager.destroy();
    }
  }

  @override
  void onWindowClose() async {
    if (await windowManager.isPreventClose()) await windowManager.hide();
  }
}

class OneqApp extends StatelessWidget {
  const OneqApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
        title: appTitle,
        navigatorKey: navigatorKey,
        theme: ThemeData(colorSchemeSeed: const Color(0xFF1B6B5A), useMaterial3: true),
        darkTheme: ThemeData(colorSchemeSeed: const Color(0xFF1B6B5A), brightness: Brightness.dark, useMaterial3: true),
        home: const HomePage(),
      );
}

class _ExitNodeSelector extends StatelessWidget {
  final List<Peer> peers;
  final String selected;
  final ValueChanged<String> onChanged;

  const _ExitNodeSelector({required this.peers, required this.selected, required this.onChanged});

  @override
  Widget build(BuildContext context) {
    final exitPeers = peers.where((p) => p.exitNode).toList();
    return Card(
      margin: const EdgeInsets.symmetric(vertical: 4),
      child: RadioGroup<String>(
        groupValue: selected,
        onChanged: (v) => onChanged(v ?? ''),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          ListTile(
            dense: true,
            leading: const Radio<String>(value: ''),
            title: const Text('No exit node'),
            subtitle: const Text('Direct internet'),
            onTap: () => onChanged(''),
          ),
          for (final p in exitPeers)
            Opacity(
              opacity: p.online ? 1.0 : 0.45,
              child: AbsorbPointer(
                absorbing: !p.online,
                child: ListTile(
                  dense: true,
                  leading: Radio<String>(value: p.name),
                  title: Text(p.name),
                  subtitle: Text('${p.ip}${p.publicIp.isNotEmpty ? "  ·  ${p.publicIp}" : ""}${p.rtt != null ? "  ·  ${p.rtt!.round()} ms" : ""}'),
                  trailing: Icon(
                    p.session ? Icons.lock_rounded : Icons.lock_open_rounded,
                    size: 16,
                    color: p.session ? Colors.green : (p.online ? Colors.orange : Colors.grey),
                  ),
                  onTap: () => onChanged(p.name),
                ),
              ),
            ),
        ]),
      ),
    );
  }
}

/// How a direct path to peers is obtained, given the measured NAT (see nat.rs): a router port mapping, plain UDP
/// hole punching, or neither (NAT type unknown, or it blocks inbound UDP entirely so only the relay path is used).
String natMethod(Snapshot s) {
  if (s.natVia.isNotEmpty) return 'opened by the router (${s.natVia})';
  switch (s.natType) {
    case 'open':
      return 'already open, no punching needed';
    case 'blocked':
      return 'blocked, relay only';
    case 'cone':
    case 'port-restricted':
    case 'symmetric':
      return 'UDP hole punching';
    default:
      return '';
  }
}

String fmtBytes(int b) {
  const u = ['B', 'KB', 'MB', 'GB'];
  var v = b.toDouble(), i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return '${v.toStringAsFixed(i == 0 ? 0 : 1)} ${u[i]}';
}

class HomePage extends StatefulWidget {
  const HomePage({super.key});
  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> with WidgetsBindingObserver {
  final _password = TextEditingController();
  OneqController get c => controller;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      // first start: nothing to show here yet, go straight to the setup
      if (!await _openedByLink() && !c.settings.isConfigured) await _firstStart();
    });
    _password.text = c.password;
    c.addListener(_changed);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) unawaited(_openedByLink());
  }

  /// Android: a oneq:// link that opened the app, or brought it forward. True when there was one.
  Future<bool> _openedByLink() async {
    if (!Platform.isAndroid) return false;
    final link = await OneqController.vpn.invokeMethod<String>('takeLink');
    final relay = link == null ? null : enrollRelay(link);
    if (relay == null || !mounted) return false;
    navigatorKey.currentState?.popUntil((r) => r.isFirst);
    if (await confirmEnrollment(context, relay, replaces: c.settings.isConfigured)) await _setUp(link!);
    return true;
  }

  Future<void> _setUp(String link) async {
    try {
      await c.enroll(link);
      c.error = null;
    } catch (e) {
      c.error = e is FormatException ? e.message : '$e';
    }
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    c.removeListener(_changed);
    super.dispose();
  }

  void _changed() {
    if (mounted) setState(() {});
  }

  /// A code in the installer's name sets the device up; without one the settings are opened.
  Future<void> _firstStart() async {
    final installer = await installerEnrollment();
    if (!mounted) return;
    if (installer != null && await confirmEnrollment(context, enrollRelay(installer)!)) {
      await _setUp(installer);
      return;
    }
    if (mounted) await _openSettings();
  }

  Future<void> _openSettings() async {
    await Navigator.of(context).push(MaterialPageRoute(builder: (_) => SettingsPage(c: c)));
    _password.text = c.password;
    setState(() {});
  }

  /// The window goes away once nothing else waits for an answer: to the tray, or on Android to the app before it.
  Future<void> _answerLogin(String key, bool approve) async {
    if (!await controller.decideAdminLogin(key, approve) || controller.approvals.isNotEmpty) return;
    if (isDesktop) {
      await windowManager.hide();
    } else {
      await SystemNavigator.pop();
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = c.snap;
    final cs = Theme.of(context).colorScheme;
    final configured = c.settings.isConfigured;
    return PopScope(
      canPop: !Platform.isAndroid || !c.active,
      onPopInvoked: (didPop) {
        if (!didPop && Platform.isAndroid && c.active) {
          OneqController.vpn.invokeMethod<void>('minimizeToBackground');
        }
      },
      child: Scaffold(
      appBar: AppBar(title: Text(appTitle), actions: [
        if (c.active)
          Padding(
            padding: const EdgeInsets.only(right: 4),
            child: Tooltip(
              message: s?.state ?? 'starting',
              child: Icon(Icons.circle_rounded, size: 14, color: s?.state == 'connected' ? Colors.green : Colors.orange),
            ),
          ),
        IconButton(tooltip: 'Settings', icon: const Icon(Icons.settings_rounded), onPressed: _openSettings),
      ]),
      body: SafeArea(
        child: ListView(padding: const EdgeInsets.all(16), children: [
          for (final a in c.approvals) AdminLoginCard(approval: a, onDecide: (ok) => _answerLogin(a.key, ok)),
          UpdateBanner(c: c),
          if (!c.active) ...[
            if (!configured)
              Card(
                child: ListTile(
                  leading: const Icon(Icons.info_rounded),
                  title: const Text('Set up the connection'),
                  subtitle: const Text('Open Settings to import a settings file.'),
                  onTap: _openSettings,
                ),
              )
            else
              Card(
                child: ListTile(
                  title: Text('${c.settings.user} @ ${c.settings.community}'),
                  subtitle: Text(c.settings.relayList.join('\n')),
                  isThreeLine: c.settings.relayList.length > 1,
                  trailing: IconButton(icon: const Icon(Icons.edit_rounded), onPressed: _openSettings),
                ),
              ),
            const SizedBox(height: 12),
            TextField(
              controller: _password,
              obscureText: true,
              enabled: !c.busy,
              onChanged: (v) => c.password = v,
              onSubmitted: (_) => c.connect(),
              decoration: const InputDecoration(labelText: 'Password', border: OutlineInputBorder()),
            ),
          ],
          if (c.error != null)
            Padding(padding: const EdgeInsets.symmetric(vertical: 8), child: Text(c.error!, style: TextStyle(color: cs.error))),
          const SizedBox(height: 12),
          FilledButton.icon(
            onPressed: c.busy ? null : (c.active ? c.disconnect : c.connect),
            icon: c.busy
                ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                : Icon(c.active ? Icons.link_off_rounded : Icons.link_rounded),
            label: Text(c.active ? 'Disconnect' : 'Connect'),
          ),
          if (c.active && s != null) ...[
            const SizedBox(height: 16),
            Card(
              child: ListTile(
                title: Text('${s.ip}/${s.prefix}', style: const TextStyle(fontWeight: FontWeight.bold)),
                subtitle: Text('${s.community} · MTU ${s.mtu}\n'
                    '↑ ${fmtBytes(s.txBytes)}   ↓ ${fmtBytes(s.rxBytes)}'
                    '${s.message.isEmpty ? "" : "\n${s.message}"}'),
                isThreeLine: true,
              ),
            ),
            if (c.settings.relayList.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text('Relays', style: Theme.of(context).textTheme.titleMedium),
              Card(
                margin: const EdgeInsets.symmetric(vertical: 4),
                child: Column(mainAxisSize: MainAxisSize.min, children: [
                  for (final r in c.settings.relayList)
                    ListTile(
                      dense: true,
                      leading: Icon(
                        r == s.relayUrl && s.relayConnected ? Icons.cloud_done_rounded : Icons.cloud_queue_rounded,
                        color: r == s.relayUrl && s.relayConnected ? Colors.green : Colors.grey,
                      ),
                      title: Text(r),
                      subtitle: Text(r == s.relayUrl ? (s.relayConnected ? 'Connected' : 'Disconnected') : 'Standby'),
                      trailing: r == c.settings.relayList.first ? const Icon(Icons.vertical_align_top_rounded, size: 18) : null,
                      onTap: c.busy || r == c.settings.relayList.first ? null : () => c.preferRelay(r),
                    ),
                  if (s.natType.isNotEmpty)
                    ListTile(
                      dense: true,
                      leading: const Icon(Icons.router_rounded),
                      title: Text('NAT: ${s.natType}'),
                      subtitle: Text([
                        if (s.natPublic.isNotEmpty) 'public ${s.natPublic}',
                        if (natMethod(s).isNotEmpty) natMethod(s),
                        if (s.natInbound != null) (s.natInbound! ? 'inbound reachable' : 'inbound not reachable'),
                      ].join('  ·  ')),
                    ),
                ]),
              ),
            ],
            if (s.peers.any((p) => p.exitNode)) ...[
              const SizedBox(height: 8),
              Text('Exit nodes', style: Theme.of(context).textTheme.titleMedium),
              _ExitNodeSelector(
                peers: s.peers,
                selected: c.settings.exitNode,
                onChanged: (v) { setState(() { c.settings.exitNode = v; c.exitChosen = true; }); c.save(); },
              ),
              if (c.egress != null) ...[
                const SizedBox(height: 8),
                Text('Exit address', style: Theme.of(context).textTheme.titleMedium),
                EgressSelector(egress: c.egress!, onChanged: c.selectEgress),
              ],
            ],
            if (s.announcedRoutes.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text('Remote LAN', style: Theme.of(context).textTheme.titleMedium),
              Card(
                margin: const EdgeInsets.symmetric(vertical: 4),
                child: Column(mainAxisSize: MainAxisSize.min, children: [
                  for (final r in s.announcedRoutes)
                    CheckboxListTile(
                      dense: true,
                      value: c.settings.acceptRoutes,
                      onChanged: (v) { setState(() => c.settings.acceptRoutes = v ?? false); c.save(); },
                      title: Text(r.net),
                      subtitle: Text('via ${r.gateway.isNotEmpty ? r.gateway : r.via}'),
                      controlAffinity: ListTileControlAffinity.leading,
                    ),
                ]),
              ),
            ],
            const SizedBox(height: 8),
            Text('Members', style: Theme.of(context).textTheme.titleMedium),
            for (final p in s.peers)
              ListTile(
                dense: true,
                leading: Icon(p.session ? Icons.lock_rounded : Icons.lock_open_rounded,
                    color: p.session ? Colors.green : (p.online ? Colors.orange : Colors.grey)),
                title: Text(p.name),
                subtitle: Text(p.ip),
                trailing: Text(p.session ? p.path : (p.online ? 'connecting' : 'offline')),
              ),
            const SizedBox(height: 8),
            ExpansionTile(
              title: const Text('Log'),
              children: [
                SelectableText(s.log.reversed.take(60).join('\n'), style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
              ],
            ),
          ],
        ]),
      ),
      ),
    );
  }
}
