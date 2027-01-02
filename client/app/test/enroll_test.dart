import 'package:flutter_test/flutter_test.dart';
import 'package:oneq_app/enroll.dart';

void main() {
  const code = 'abcdefghijklmnopqrstuv27';
  test('a link and an installer name give the relay', () {
    expect(enrollRelay(' oneq://x.example/$code\n'), 'x.example');
    expect(enrollRelay('https://x.example/enroll#$code'), 'x.example');
    expect(enrollRelay('C:\\a\\oneq-client-windows-x64~x.example~$code (1).msi'), 'x.example');
    expect(enrollRelay('oneq-client-windows-x64~r.example+8443~$code.msi'), 'r.example:8443');
  });
  test('anything else is not an enrollment', () {
    for (final t in ['C:\\a\\oneq-client-windows-x64.msi', 'https://x.example/$code', 'oneq://a@x.example/$code', '{"format":"oneq-settings"}']) {
      expect(enrollRelay(t), isNull, reason: t);
    }
  });
}
