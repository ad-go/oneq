/// Setting up a new device with a one-time code from the relay's /admin page.
library;

import 'dart:io';

import 'package:flutter/material.dart';

final _link = RegExp(r'^oneq://([A-Za-z0-9.-]+(?::\d{1,5})?)/[a-z2-7]{24}$');
final _page = RegExp(r'^https://([A-Za-z0-9.-]+(?::\d{1,5})?)/enroll#[a-z2-7]{24}$');
final _file = RegExp(r'~([A-Za-z0-9.-]+(?:\+\d{1,5})?)~[a-z2-7]{24}(?![a-z0-9])[^\\/]*\.msi$');

/// The relay an enrollment link or installer name points at, or null when [text] is neither.
String? enrollRelay(String text) {
  final t = text.trim();
  return _link.firstMatch(t)?.group(1) ?? _page.firstMatch(t)?.group(1) ?? _file.firstMatch(t)?.group(1)?.replaceAll('+', ':');
}

/// Windows: the installer the app came from, when its name carries a code (the MSI records its own path).
Future<String?> installerEnrollment() async {
  if (!Platform.isWindows) return null;
  final root = Platform.environment['SystemRoot'];
  if (root == null) return null;
  try {
    final r = await Process.run('$root\\System32\\reg.exe', ['query', r'HKLM\Software\oneq', '/v', 'installer']);
    final path = RegExp(r'installer\s+REG_SZ\s+(.+)').firstMatch('${r.stdout}')?.group(1)?.trim();
    return path != null && enrollRelay(path) != null ? path : null;
  } on ProcessException {
    return null;
  }
}

/// Whoever named the file or wrote the link chose the relay, so the user has to agree to it.
Future<bool> confirmEnrollment(BuildContext context, String relay, {bool replaces = false}) async =>
    await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Set up this device?'),
        content: Text('The settings come from the relay\n\n$relay\n\n'
            '${replaces ? 'They replace the ones this device has now. ' : ''}Accept only if your administrator gave you this.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Set up')),
        ],
      ),
    ) ??
    false;
