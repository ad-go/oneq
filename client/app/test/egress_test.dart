import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oneq_app/egress.dart';

const _reply = {
  'egress': [
    {'id': 'auto', 'ips': ['203.0.113.1', '203.0.113.2']},
    {'id': 'eth1', 'ips': ['203.0.113.9']},
  ],
  'selected': 'auto',
};

void main() {
  test('reads and selects over HTTP with the required header', () async {
    HttpOverrides.global = null; // the widget binding would otherwise answer every request itself
    final server = await HttpServer.bind('127.0.0.1', 0);
    final seen = <String>[];
    server.listen((r) async {
      seen.add('${r.method} ${r.headers.value('x-oneq')} ${await utf8.decoder.bind(r).join()}');
      r.response.write(jsonEncode(_reply));
      await r.response.close();
    });
    final e = await egressRequest('127.0.0.1', port: server.port);
    await egressRequest('127.0.0.1', port: server.port, select: 'eth1');
    await server.close(force: true);
    expect(e.options.map((o) => o.id), ['auto', 'eth1']);
    expect(seen, ['GET null ', 'POST 1 {"id":"eth1"}']);
  });

  testWidgets('lists every address and reports the choice', (tester) async {
    String? picked;
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: EgressSelector(egress: Egress.fromJson(_reply), onChanged: (v) => picked = v))));
    expect(find.text('203.0.113.1, 203.0.113.2'), findsOneWidget);
    await tester.tap(find.text('203.0.113.9'));
    expect(picked, 'eth1');
  });
}
