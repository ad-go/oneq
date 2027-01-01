/// Windows: the app in the tray from sign-in on, so that a login waiting for a confirmation can bring its window up.
/// The program needs administrator rights, which a Run key cannot give it: a scheduled task can.
library;

import 'dart:io';

const _task = 'oneq-tray';

/// Registers (or removes) the task for the signed-in user. Only for an installed program: a task with the highest
/// rights must not start something an ordinary program can replace.
Future<void> applyOpenAtSignIn(bool on) async {
  if (!Platform.isWindows) return;
  final exe = Platform.resolvedExecutable;
  final programFiles = Platform.environment['ProgramFiles'];
  final root = Platform.environment['SystemRoot'];
  if (programFiles == null || root == null || !exe.toLowerCase().startsWith('${programFiles.toLowerCase()}\\')) return;
  String q(String s) => "'${s.replaceAll("'", "''")}'";
  final script = on
      ? '\$u = "\$env:USERDOMAIN\\\$env:USERNAME"; '
          'Register-ScheduledTask -Force -TaskName $_task '
          '-Action (New-ScheduledTaskAction -Execute ${q(exe)} -Argument "--tray") '
          '-Trigger (New-ScheduledTaskTrigger -AtLogOn -User \$u) '
          '-Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0) '
          '-Principal (New-ScheduledTaskPrincipal -UserId \$u -LogonType Interactive -RunLevel Highest)'
      : 'Unregister-ScheduledTask -TaskName $_task -Confirm:\$false -ErrorAction SilentlyContinue';
  try {
    await Process.run('$root\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script]);
  } on ProcessException {
    // without the task the app is still opened by hand
  }
}
