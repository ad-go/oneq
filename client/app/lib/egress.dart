/// Which way out of the exit node our traffic takes, when that node has more than one
/// (`oneqnode-go -egress`): it serves the choices over HTTP on its mesh address.
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';

const egressPort = 8470;

class EgressOption {
  final String id;
  final List<String> ips;
  EgressOption(this.id, this.ips);
}

class Egress {
  final List<EgressOption> options;
  final String selected;
  Egress(this.options, this.selected);

  static Egress fromJson(Map<String, dynamic> j) => Egress([
        for (final o in (j['egress'] as List? ?? []))
          EgressOption('${o['id']}', [for (final ip in (o['ips'] as List? ?? [])) '$ip']),
      ], '${j['selected'] ?? 'auto'}');

  /// Nothing to show when there is only one way out with one address.
  bool get worthShowing => options.length > 1 || options.any((o) => o.ips.length > 1);
}

/// Reads the choices from the exit node at [ip], after making one if [select] is given.
Future<Egress> egressRequest(String ip, {String? select, int port = egressPort}) async {
  final client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 4)
    ..findProxy = (_) => 'DIRECT';
  try {
    final uri = Uri(scheme: 'http', host: ip, port: port, path: '/v1/egress');
    final req = await (select == null ? client.getUrl(uri) : client.postUrl(uri)).timeout(const Duration(seconds: 5));
    if (select != null) {
      final body = utf8.encode(jsonEncode({'id': select}));
      req.headers
        ..set('X-Oneq', '1')
        ..contentType = ContentType.json;
      req.contentLength = body.length;
      req.add(body);
    }
    final res = await req.close().timeout(const Duration(seconds: 8));
    final text = await res.transform(utf8.decoder).join();
    if (res.statusCode != 200) throw HttpException('exit node: ${res.statusCode} ${text.trim()}');
    return Egress.fromJson(jsonDecode(text) as Map<String, dynamic>);
  } finally {
    client.close(force: true);
  }
}

/// Every public address the exit node can use, one row per way out.
class EgressSelector extends StatelessWidget {
  final Egress egress;
  final ValueChanged<String> onChanged;
  const EgressSelector({super.key, required this.egress, required this.onChanged});

  @override
  Widget build(BuildContext context) => Card(
        margin: const EdgeInsets.symmetric(vertical: 4),
        child: RadioGroup<String>(
          groupValue: egress.selected,
          onChanged: (v) {
            if (v != null) onChanged(v);
          },
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            for (final o in egress.options)
              ListTile(
                dense: true,
                leading: Radio<String>(value: o.id),
                title: Text(o.ips.isEmpty ? 'address not known yet' : o.ips.join(', ')),
                subtitle: Text(o.id == 'auto'
                    ? (o.ips.length > 1 ? 'Automatic: the network behind the exit node rotates these' : 'Automatic (default route)')
                    : 'Through ${o.id}'),
                onTap: () => onChanged(o.id),
              ),
          ]),
        ),
      );
}
