import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:oneq_app/controller.dart';
import 'package:oneq_app/core.dart';
import 'package:shared_preferences/shared_preferences.dart';

const ca = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';

OneqController sample() {
  final c = OneqController();
  c.settings
    ..relays = 'https://r1.example.org:8443\nhttps://r2.example.org'
    ..community = 'lan'
    ..user = 'alice'
    ..name = 'laptop'
    ..ca = ca
    ..forceRelay = true;
  c.password = 'secret-pw';
  return c;
}

void main() {
  late Directory tmp;
  setUp(() {
    SharedPreferences.setMockInitialValues({});
    tmp = Directory.systemTemp.createTempSync('oneq-test');
  });
  tearDown(() => tmp.deleteSync(recursive: true));

  // real cryptography: oneq_core must be loadable (put client/target/release on PATH)
  test('the export is encrypted and importing it restores settings and password', () async {
    final a = sample();
    final text = await a.exportJson();
    expect(text.contains('secret-pw'), isFalse);
    expect(text.contains('example.org'), isFalse);
    expect(jsonDecode(text)['format'], 'oneq-settings-enc');
    final b = OneqController();
    final msg = await b.importJson(text, 'secret-pw');
    expect(msg, contains('password'));
    expect(b.password, 'secret-pw');
    expect(b.settings.relayList, ['https://r1.example.org:8443', 'https://r2.example.org']);
    expect((b.settings.community, b.settings.user, b.settings.name, b.settings.forceRelay), ('lan', 'alice', 'laptop', true));
    expect(b.settings.ca, ca);
    expect((await SharedPreferences.getInstance()).getString('community'), 'lan'); // persisted
  });

  test('the node key is exported only when asked, and the old key is kept as .bak', () async {
    final key = base64Encode(List<int>.generate(32 + 2400, (i) => i % 251));
    final src = File('${tmp.path}/src.key')..writeAsStringSync('$key\n');
    final a = sample()..keyFileOverride = src.path;
    final text = await a.exportJson(withKey: true);
    final dst = File('${tmp.path}/sub/dst.key');
    dst.parent.createSync();
    dst.writeAsStringSync('old\n');
    final b = OneqController()..keyFileOverride = dst.path;
    expect(await b.importJson(text, 'secret-pw'), contains('node key'));
    expect(dst.readAsStringSync(), startsWith('oneqseal1:'));
    expect(await OneqCore.secretRead(dst.path), key);
    expect(File('${dst.path}.bak').readAsStringSync().trim(), 'old');
  });

  test('no export without a password, no import of a plain or wrongly keyed file', () async {
    final noPw = sample()..password = '';
    await expectLater(noPw.exportJson(), throwsFormatException);
    final text = await sample().exportJson();
    final b = OneqController();
    await expectLater(b.importJson(text, 'other-password'), throwsFormatException);
    await expectLater(b.importJson('{"format":"oneq-settings","version":1,"settings":{}}', 'secret-pw'), throwsFormatException);
    expect(b.settings.community, '');
  });

  test('bad files are refused with a clear message and change nothing', () async {
    final b = sample();
    Future<String> err(String t) async {
      try {
        await b.importJson(await OneqCore.settingsCrypt('secret-pw', t, encrypt: true), 'secret-pw');
      } on FormatException catch (e) {
        return e.message;
      }
      return 'ACCEPTED';
    }

    final good = jsonDecode(await OneqCore.settingsCrypt('secret-pw', await sample().exportJson(), encrypt: false)) as Map<String, dynamic>;
    Map<String, dynamic> with_(void Function(Map<String, dynamic>) f) {
      final m = jsonDecode(jsonEncode(good)) as Map<String, dynamic>;
      f(m);
      return m;
    }

    expect(await err('not json'), 'Not a JSON file.');
    expect(await err('{"format":"other"}'), 'Not a oneq settings file.');
    expect(await err(jsonEncode(with_((m) => m['version'] = 2))), contains('Unsupported'));
    expect(await err(jsonEncode(with_((m) => m['settings']['relays'] = ['http://plain.example.org']))), contains('https://'));
    expect(await err(jsonEncode(with_((m) => m['settings']['relays'] = []))), contains('https://'));
    expect(await err(jsonEncode(with_((m) => m['settings']['community'] = ''))), contains('community'));
    expect(await err(jsonEncode(with_((m) => m['settings']['ca_pem'] = 'junk'))), contains('PEM'));
    expect(await err(jsonEncode(with_((m) => m['node_key'] = 'AAAA'))), contains('damaged'));
    b.active = true;
    expect(await err(jsonEncode(good)), contains('Disconnect'));
    b.active = false;
    expect(b.settings.community, 'lan'); // untouched by every failed import
  });
}
