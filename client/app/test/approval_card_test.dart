import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oneq_app/approval_card.dart';
import 'package:oneq_app/core.dart';

void main() {
  testWidgets('the card shows the request and reports the answer', (tester) async {
    final answers = <bool>[];
    final snap = Snapshot({
      'approvals': [
        {'key': 'https://x|ab', 'relay': 'https://x', 'ip': '203.0.113.5', 'agent': 'Firefox', 'age': 4}
      ]
    });
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: AdminLoginCard(approval: snap.approvals.single, onDecide: answers.add))));
    expect(find.text('From: 203.0.113.5'), findsOneWidget);
    await tester.tap(find.text('Refuse'));
    await tester.tap(find.text('Approve'));
    expect(answers, [false, true]);
  });
}
