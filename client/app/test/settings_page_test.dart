import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:oneq_app/controller.dart';
import 'package:oneq_app/settings_page.dart';

Future<void> open(WidgetTester t, OneqController c) async {
  t.view.physicalSize = const Size(900, 3000);
  t.view.devicePixelRatio = 1;
  addTearDown(t.view.reset);
  await t.pumpWidget(MaterialApp(home: SettingsPage(c: c)));
}

void main() {
  testWidgets('with nothing set up only the import is offered', (t) async {
    await open(t, OneqController());
    expect(find.text('Import from file…'), findsOneWidget);
    expect(find.text('Paste from clipboard'), findsOneWidget);
    expect(find.byType(TextField), findsNothing);
    expect(find.text('Copy to clipboard'), findsNothing);
    expect(find.text('Save'), findsNothing);
  });

  testWidgets('once set up the export is offered and the import is not', (t) async {
    final c = OneqController();
    c.settings
      ..relays = 'https://r.example.org'
      ..community = 'lan'
      ..user = 'alice';
    await open(t, c);
    expect(find.text('Copy to clipboard'), findsOneWidget);
    expect(find.text('Import from file…'), findsNothing);
    expect(find.text('Paste from clipboard'), findsNothing);
  });
}
