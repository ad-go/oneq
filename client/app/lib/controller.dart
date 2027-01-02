import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'core.dart';
import 'desktop_service.dart';
import 'egress.dart';

/// What the user configures. The password is never part of it unless an export explicitly asks for it.
class Settings {
  String relays = '';
  String community = '';
  String user = '';
  String name = '';
  String ca = '';
  bool forceRelay = false;
  /// use the private networks the administrator routed through a gateway member
  bool acceptRoutes = false;
  /// name of the exit node to route all internet traffic through (empty = disabled)
  String exitNode = '';
  bool startHidden = false;
  /// Windows: start in the tray at sign-in
  bool openAtSignIn = true;
  /// Android: keep the (encrypted) connection config so the node starts at boot / as always-on VPN
  bool autoStart = false;
  /// Android: serve SOCKS5 to the devices on this phone's hotspot (stays on this device, not exported)
  bool socksEnabled = false;
  /// check git.1q.ro for a newer release (default yes)
  bool updateCheck = true;

  List<String> get relayList => relays.split(RegExp(r'[\s,]+')).where((s) => s.isNotEmpty).toList();

  /// The connection details are there; until then the only thing offered is importing them.
  bool get isConfigured => relayList.isNotEmpty && community.isNotEmpty && user.isNotEmpty;

  Map<String, dynamic> toJson() => {
        'relays': relayList,
        'community': community,
        'user': user,
        'name': name,
        'ca_pem': ca,
        'force_relay': forceRelay,
        'accept_routes': acceptRoutes,
        'exit_node': exitNode,
        'start_hidden': startHidden,
        'open_at_sign_in': openAtSignIn,
        'auto_start': autoStart,
        'update_check': updateCheck,
      };

  /// Validates an imported map; throws [FormatException] with a message for the user.
  static Settings fromJson(Map<String, dynamic> j) {
    final s = Settings();
    final r = j['relays'];
    if (r is! List || r.isEmpty || r.any((e) => e is! String || !e.startsWith('https://'))) {
      throw const FormatException('"relays" must be a list of https:// URLs');
    }
    s.relays = r.join('\n');
    String str(String k, {bool required = false}) {
      final v = j[k];
      if (v == null && !required) return '';
      if (v is! String || (required && v.trim().isEmpty)) throw FormatException('"$k" is missing or not text');
      return v;
    }

    s.community = str('community', required: true);
    s.user = str('user', required: true);
    s.name = str('name');
    s.ca = str('ca_pem');
    if (s.ca.isNotEmpty && !s.ca.contains('BEGIN CERTIFICATE')) throw const FormatException('"ca_pem" is not a PEM certificate');
    s.forceRelay = j['force_relay'] == true;
    s.acceptRoutes = j['accept_routes'] == true;
    s.exitNode = (j['exit_node'] is String) ? j['exit_node'] as String : '';
    s.startHidden = j['start_hidden'] == true;
    s.openAtSignIn = j['open_at_sign_in'] != false;
    s.autoStart = j['auto_start'] == true;
    s.updateCheck = j['update_check'] != false;
    return s;
  }
}

class ExportResult {
  final String json;
  ExportResult(this.json);
}

/// State shared by the window, the tray menu and the settings page.
class OneqController extends ChangeNotifier {
  static const vpn = MethodChannel('ro.1q.oneq/vpn');
  Settings settings = Settings();
  String password = ''; // memory only
  bool busy = false;
  bool active = false;
  String? error;
  Snapshot? snap;
  Timer? _timer;
  /// true once an exit node (or none) has been chosen, by the user or automatically: no more auto-selection
  bool exitChosen = false;
  /// exit node and routed LANs as the running node has them
  (String, bool)? _applied;

  bool get connected => active && snap?.state == 'connected';

  /// the ways out of the exit node in use (null: none, or it offers no choice)
  Egress? egress;
  String _egressNode = '';
  DateTime _egressAt = DateTime(0);

  String get _exitIp {
    if (!connected || settings.exitNode.isEmpty) return '';
    for (final p in snap!.peers) {
      if (p.exitNode && p.name == settings.exitNode && p.session) return p.ip;
    }
    return '';
  }

  /// Asks the exit node for its ways out: when it changes, then every 30 s.
  Future<void> refreshEgress() async {
    final ip = _exitIp;
    if (ip == _egressNode && (ip.isEmpty || DateTime.now().difference(_egressAt) < const Duration(seconds: 30))) return;
    if (ip != _egressNode) egress = null;
    _egressNode = ip;
    _egressAt = DateTime.now();
    if (ip.isEmpty) return;
    try {
      final e = await egressRequest(ip);
      if (ip == _egressNode) egress = e.worthShowing ? e : null;
    } catch (_) {
      if (ip == _egressNode) egress = null; // an exit node without -egress
    }
    notifyListeners();
  }

  Future<void> selectEgress(String id) async {
    final ip = _egressNode;
    if (ip.isEmpty) return;
    try {
      egress = await egressRequest(ip, select: id);
    } catch (e) {
      error = e.toString();
    }
    notifyListeners();
  }

  Future<void> load() async {
    try {
      final p = await SharedPreferences.getInstance();
      settings
        ..relays = p.getString('relays') ?? ''
        ..community = p.getString('community') ?? ''
        ..user = p.getString('user') ?? ''
        ..name = p.getString('name') ?? ''
        ..ca = p.getString('ca') ?? ''
        ..forceRelay = p.getBool('force') ?? false
        ..acceptRoutes = p.getBool('routes') ?? false
        ..exitNode = p.getString('exitnode') ?? ''
        ..startHidden = p.getBool('hidden') ?? false
        ..autoStart = p.getBool('autostart') ?? false
        ..updateCheck = p.getBool('updatecheck') ?? true
        ..socksEnabled = p.getBool('socks') ?? false;
      exitChosen = p.getBool('exitchosen') ?? false;
      _applied = (settings.exitNode, settings.acceptRoutes);
    } catch (_) {}
    if (settings.socksEnabled) await loadSocksPassword();
    notifyListeners();
  }

  // ------------------------------------------------------------------ hotspot proxy (Android)
  static const socksUser = 'oneq';
  String socksPassword = '';

  Future<String> _socksFile() async => '${await vpn.invokeMethod<String>('filesDir')}/socks.pass';

  /// The stored password, or a new one (stored sealed) when there is none or [renew] is set.
  Future<void> loadSocksPassword({bool renew = false}) async {
    try {
      final path = await _socksFile();
      if (!renew && await File(path).exists()) {
        socksPassword = await OneqCore.secretRead(path);
      } else {
        const chars = 'abcdefghijkmnpqrstuvwxyz23456789';
        final r = Random.secure();
        socksPassword = List.generate(16, (_) => chars[r.nextInt(chars.length)]).join();
        await OneqCore.secretWrite(path, socksPassword);
      }
    } catch (e) {
      error = 'Hotspot proxy password: $e';
    }
    notifyListeners();
  }

  Future<void> save() async {
    try {
      final p = await SharedPreferences.getInstance();
      await p.setString('relays', settings.relays);
      await p.setString('community', settings.community);
      await p.setString('user', settings.user);
      await p.setString('name', settings.name);
      await p.setString('ca', settings.ca);
      await p.setBool('force', settings.forceRelay);
      await p.setBool('routes', settings.acceptRoutes);
      await p.setString('exitnode', settings.exitNode);
      await p.setBool('exitchosen', exitChosen);
      await p.setBool('hidden', settings.startHidden);
      await p.setBool('autostart', settings.autoStart);
      await p.setBool('updatecheck', settings.updateCheck);
      await p.setBool('socks', settings.socksEnabled);
    } catch (_) {}
    notifyListeners();
    await _applyRouting();
  }

  /// A running node only knows the settings it was started with: hand it a changed exit node or routed-LAN choice.
  Future<void> _applyRouting() async {
    final wanted = (settings.exitNode, settings.acceptRoutes);
    if (!active || wanted == _applied) return;
    final before = _applied;
    _applied = wanted;
    try {
      if (Platform.isAndroid) {
        await vpn.invokeMethod('routing', {'exit_node': wanted.$1, 'accept_routes': wanted.$2});
      } else {
        await DesktopService.setRouting(wanted.$2, wanted.$1);
      }
      _startedAt = DateTime.now();
    } catch (e) {
      // not applied (for example the elevation prompt was refused): show what is really running
      _applied = before;
      if (before != null) {
        settings.exitNode = before.$1;
        settings.acceptRoutes = before.$2;
      }
      error = e.toString();
      notifyListeners();
    }
  }

  /// tests only: where the node key lives
  String? keyFileOverride;

  Future<String> keyFile() async {
    if (keyFileOverride != null) return keyFileOverride!;
    if (Platform.isAndroid) return '${await vpn.invokeMethod<String>('filesDir')}/client.key';
    final base = Platform.environment['APPDATA'] ?? '${Platform.environment['HOME'] ?? '.'}/.config';
    return '$base${Platform.pathSeparator}oneq${Platform.pathSeparator}client.key';
  }

  // ------------------------------------------------------------------ connect / disconnect
  // Same model on every platform: the node is a background service (Android foreground service, Windows service,
  // launchd daemon); this class only starts/stops it and watches its status.
  bool get _desktop => !Platform.isAndroid;
  DateTime _startedAt = DateTime.fromMillisecondsSinceEpoch(0);

  Future<void> connect() async {
    final s = settings;
    if (s.relayList.isEmpty || s.community.isEmpty || s.user.isEmpty || password.isEmpty) {
      error = 'Fill in relay, community, user and password.';
      notifyListeners();
      return;
    }
    busy = true;
    error = null;
    notifyListeners();
    await save();
    try {
      if (Platform.isAndroid) {
        final cfg = <String, dynamic>{
          'relays': s.relayList,
          'community': s.community.trim(),
          'user': s.user.trim(),
          'password': password,
          'name': s.name.trim().isEmpty ? Platform.localHostname : s.name.trim(),
          'ca_pem': s.ca,
          'key_file': await keyFile(),
          'force_relay': s.forceRelay,
          'accept_routes': s.acceptRoutes,
          if (s.exitNode.isNotEmpty) 'exit_node': s.exitNode,
          'update_check': s.updateCheck,
          if (s.socksEnabled && socksPassword.isNotEmpty) 'socks_user': socksUser,
          if (s.socksEnabled && socksPassword.isNotEmpty) 'socks_password': socksPassword,
        };
        final ok = await vpn.invokeMethod<bool>('start', {'config': jsonEncode(cfg), 'persist': s.autoStart});
        if (ok != true) throw OneqError('The VPN permission was refused.');
      } else {
        await DesktopService.install(s, password, await keyFile());
      }
      _startedAt = DateTime.now();
      _applied = (s.exitNode, s.acceptRoutes);
      active = true;
      _watch();
      await poll();
    } catch (e) {
      error = e.toString();
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  /// Moves [relay] to the top of the list, saves the order and, when connected, reconnects through it.
  Future<void> preferRelay(String relay) async {
    final list = settings.relayList;
    if (busy || !list.contains(relay) || list.first == relay) return;
    final order = [relay, ...list.where((r) => r != relay)];
    final before = settings.relays;
    settings.relays = order.join('\n');
    busy = true;
    error = null;
    notifyListeners();
    try {
      if (active) {
        if (Platform.isAndroid) {
          await vpn.invokeMethod('relays', {'relays': order});
        } else {
          await DesktopService.setRelays(order);
        }
        _startedAt = DateTime.now();
      }
      await save();
    } catch (e) {
      settings.relays = before;
      error = e.toString();
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  void _watch() {
    _timer?.cancel();
    _timer = Timer.periodic(Duration(seconds: _desktop ? 2 : 1), (_) => poll());
  }

  /// The node may already be running (started earlier, at boot, by the web UI, or as Android's always-on VPN): pick it up.
  Future<void> attach() async {
    try {
      if (_desktop) {
        _watch(); // keeps following the service for as long as the app lives
        await poll();
      } else {
        final st = await vpn.invokeMethod<Map>('state');
        if (st?['running'] == true) {
          active = true;
          _applied = null; // it may have been started with other settings (at boot, or before an update)
          await _applyRouting();
          _watch();
          await poll();
        }
      }
    } catch (_) {}
  }

  Future<void> poll() async {
    try {
      if (_desktop) {
        final st = await DesktopService.readStatus();
        if (st != null) {
          snap = st;
          _takeUpdate(st);
          await _takePushed(st);
          active = true;
          error = st.state == 'error' ? st.message : null;
          _autoSelectExit(st);
          unawaited(refreshEgress());
        } else if (DateTime.now().difference(_startedAt) > const Duration(seconds: 20)) {
          snap = null;
          active = false;
        }
        notifyListeners();
        return;
      }
      final st = await vpn.invokeMethod<Map>('state');
      final running = st?['running'] == true;
      final err = (st?['error'] as String?) ?? '';
      if (!running && DateTime.now().difference(_startedAt) > const Duration(seconds: 8)) {
        _timer?.cancel();
        active = false;
        snap = null;
        if (err.isNotEmpty) error = err;
        notifyListeners();
        return;
      }
      error = err.isEmpty ? null : err;
      snap = await OneqCore.status();
      _takeUpdate(snap!);
      _autoSelectExit(snap!);
      unawaited(refreshEgress());
      notifyListeners();
    } catch (_) {}
  }

  /// Once, when no choice was ever made: the fastest exit node (direct session first, then lowest RTT). Android only,
  /// where it can be applied without an elevation prompt.
  void _autoSelectExit(Snapshot st) {
    if (!Platform.isAndroid || exitChosen || settings.exitNode.isNotEmpty) return;
    final exits = st.peers.where((p) => p.exitNode && p.online && p.session).toList();
    if (exits.isEmpty) return;
    exits.sort((a, b) {
      if (a.path != b.path) return a.path == 'direct' ? -1 : 1;
      final ra = a.rtt, rb = b.rtt;
      if (ra == null && rb == null) return 0;
      if (ra == null) return 1;
      if (rb == null) return -1;
      return ra.compareTo(rb);
    });
    exitChosen = true;
    settings.exitNode = exits.first.name;
    unawaited(save());
  }

  // ------------------------------------------------------------------ admin logins waiting for a confirmation
  /// answered here, hidden until the node drops them from its list
  final Set<String> _answered = {};

  List<Approval> get approvals => active ? (snap?.approvals.where((a) => !_answered.contains(a.key)).toList() ?? const []) : const [];

  /// True when the answer was handed over; on failure the request stays on screen with the error.
  Future<bool> decideAdminLogin(String key, bool approve) async {
    _answered.add(key);
    notifyListeners();
    try {
      if (Platform.isAndroid) {
        await OneqCore.adminDecide(key, approve);
      } else {
        await DesktopService.adminDecide(key, approve);
      }
      return true;
    } catch (e) {
      _answered.remove(key);
      error = 'Admin login: $e';
      notifyListeners();
      return false;
    }
  }

  // ------------------------------------------------------------------ updates (never blocks connect/disconnect)
  UpdateInfo? updateInfo;
  bool updateDismissed = false; // this session only
  bool updateBusy = false;
  String updateMessage = '';

  /// The banner shows when the last result says a newer release exists and the user has not dismissed it.
  bool get updateBanner => updateInfo?.available == true && !updateDismissed;

  /// Settings pushed from /admin to the service are taken over: the next "Connect" installs these.
  Future<void> _takePushed(Snapshot st) async {
    final relays = st.pushedRelays.join('\n');
    var changed = false;
    if (relays.isNotEmpty && st.pushedRelays.join(' ') != settings.relayList.join(' ')) {
      settings.relays = relays;
      changed = true;
    }
    if (st.pushedName.isNotEmpty && st.pushedName != settings.name) {
      settings.name = st.pushedName;
      changed = true;
    }
    if (changed) await save();
  }

  void _takeUpdate(Snapshot st) {
    if (st.update != null && !updateBusy) updateInfo = st.update;
  }

  void dismissUpdate() {
    updateDismissed = true;
    notifyListeners();
  }

  /// Manual check: always works, bypasses the cache.
  Future<void> checkUpdate() async {
    if (updateBusy) return;
    updateBusy = true;
    updateMessage = 'Checking...';
    notifyListeners();
    final r = await OneqCore.updateCheck(force: true);
    updateInfo = r;
    updateBusy = false;
    if (r.available) {
      updateDismissed = false;
      updateMessage = 'Version ${r.latest} is available (you have ${r.current}).';
    } else if (r.status == 'current') {
      updateMessage = 'You have the latest version (${r.current}).';
    } else {
      updateMessage = 'Could not check for updates: ${r.error ?? 'unknown result'}';
    }
    notifyListeners();
  }

  /// tests only
  String? downloadDirOverride;

  /// Windows: the Downloads folder; Android: the app's external Downloads directory (no permission needed).
  Future<String> downloadDir() async {
    if (downloadDirOverride != null) return downloadDirOverride!;
    if (Platform.isAndroid) return (await vpn.invokeMethod<String>('downloadsDir'))!;
    final home = Platform.environment['USERPROFILE'] ?? Platform.environment['HOME'] ?? '.';
    final d = Directory('$home${Platform.pathSeparator}Downloads');
    await d.create(recursive: true);
    return d.path;
  }

  Future<void> downloadUpdate() async {
    if (updateBusy) return;
    updateBusy = true;
    updateMessage = 'Downloading and verifying...';
    notifyListeners();
    try {
      final r = await OneqCore.updateDownload(await downloadDir());
      updateMessage = r.ok ? 'Downloaded and verified: ${r.path}. Install it when you are ready.' : 'Download failed: ${r.error}';
    } catch (e) {
      updateMessage = 'Download failed: $e';
    }
    updateBusy = false;
    notifyListeners();
  }

  Future<void> disconnect() async {
    busy = true;
    error = null;
    notifyListeners();
    try {
      if (Platform.isAndroid) {
        _timer?.cancel();
        await vpn.invokeMethod('stop');
      } else {
        await DesktopService.control('stop');
      }
      active = false;
      snap = null;
    } catch (e) {
      error = e.toString();
    } finally {
      busy = false;
      notifyListeners();
    }
  }

  // ------------------------------------------------------------------ export / import
  /// The file is always encrypted with the user's password, which is also stored inside it; [withKey] adds the node key.
  Future<String> exportJson({bool withKey = false}) async {
    final m = <String, dynamic>{'format': 'oneq-settings', 'version': 1, 'settings': settings.toJson(), 'password': password};
    if (withKey) {
      final f = File(await keyFile());
      if (await f.exists()) m['node_key'] = await OneqCore.secretRead(f.path);
    }
    return OneqCore.settingsCrypt(password, jsonEncode(m), encrypt: true);
  }

  /// Returns a human-readable summary of what was imported; throws [FormatException] for a bad file.
  /// Takes over the settings an enrollment link stands for; the password stays for the user to type.
  Future<String> enroll(String link) async {
    if (active) throw const FormatException('Disconnect before setting up again.');
    await _takeSettings(await OneqCore.enroll(link));
    return 'This device is set up. Type your password and connect.';
  }

  Future<void> _takeSettings(String file) async {
    final m = jsonDecode(file) as Map<String, dynamic>;
    settings = Settings.fromJson((m['settings'] as Map).cast<String, dynamic>());
    await save();
    notifyListeners();
  }

  // ------------------------------------------------------------------ waiting for settings sent from /admin
  /// The code this device is listed under on /admin; null while no relay has answered.
  String? waitingCode;
  Timer? _waitTimer;
  bool _asking = false;

  /// With nothing set up, asks the relays every few seconds until the settings arrive.
  void startWaiting() {
    if (settings.isConfigured) return;
    _waitTimer ??= Timer.periodic(const Duration(seconds: 5), (_) => _askForSettings());
    unawaited(_askForSettings());
  }

  Future<void> _askForSettings() async {
    if (_asking) return;
    _asking = true;
    try {
      if (!settings.isConfigured) {
        final r = jsonDecode(await OneqCore.waiting(Platform.localHostname)) as Map<String, dynamic>;
        // set up another way while the question was out: leave it alone
        if (!settings.isConfigured && r['settings'] is String) await _takeSettings(r['settings'] as String);
        waitingCode = r['code'] as String?;
      }
    } catch (_) {
      waitingCode = null; // no network yet: the next round tries again
    }
    _asking = false;
    if (settings.isConfigured) {
      _waitTimer?.cancel();
      _waitTimer = null;
      waitingCode = null;
    }
    notifyListeners();
  }

  Future<String> importJson(String text, String passphrase) async {
    if (active) throw const FormatException('Disconnect before importing settings.');
    final plain = await OneqCore.settingsCrypt(passphrase, text, encrypt: false);
    final Object? m;
    try {
      m = jsonDecode(plain);
    } on FormatException {
      throw const FormatException('Not a JSON file.');
    }
    if (m is! Map<String, dynamic> || m['format'] != 'oneq-settings') throw const FormatException('Not a oneq settings file.');
    if (m['version'] != 1) throw FormatException('Unsupported settings version ${m['version']}.');
    final s = Settings.fromJson((m['settings'] as Map).cast<String, dynamic>());
    final parts = <String>['settings'];
    if (m['password'] is String && (m['password'] as String).isNotEmpty) {
      password = m['password'] as String;
      parts.add('password (kept in memory only)');
    }
    if (m['node_key'] is String && (m['node_key'] as String).isNotEmpty) {
      final key = (m['node_key'] as String).trim();
      try {
        final raw = base64Decode(key);
        if (raw.length != 32 + 2400) throw const FormatException('bad length');
      } catch (_) {
        throw const FormatException('The node key in the file is damaged.');
      }
      final f = File(await keyFile());
      await f.parent.create(recursive: true);
      if (await f.exists()) await f.rename('${f.path}.bak');
      await OneqCore.secretWrite(f.path, key);
      parts.add('node key (the old one was kept as client.key.bak)');
    }
    settings = s;
    await save();
    return 'Imported: ${parts.join(', ')}.';
  }

  @override
  void dispose() {
    _timer?.cancel();
    _waitTimer?.cancel();
    super.dispose();
  }
}
