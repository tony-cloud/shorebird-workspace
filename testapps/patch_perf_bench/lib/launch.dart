import 'dart:io';

/// On iOS the app container has sibling tmp and Documents directories.
String documentsPath([Directory? temp]) =>
    '${(temp ?? Directory.systemTemp).parent.path}/Documents';

/// devicectl can omit child environment variables. Consume the staged UUID
/// once. Direct launches without a file use BENCH_RUN or a local timestamp.
String consumeLaunchId(Directory documents, String? fallback) {
  final file = File('${documents.path}/bench_launch_id.txt');
  if (!file.existsSync()) {
    return fallback ?? DateTime.now().millisecondsSinceEpoch.toString();
  }
  final id = file.readAsStringSync().trim();
  file.deleteSync();
  return validateLaunchId(id);
}

String validateLaunchId(String id) {
  if (!RegExp(
    r'^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$',
    caseSensitive: false,
  ).hasMatch(id)) {
    throw const FormatException('Invalid benchmark launch UUID');
  }
  return id;
}
