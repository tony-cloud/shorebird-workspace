import 'dart:io';

import '../lib/launch.dart';

void main() {
  const root = '/private/var/mobile/Containers/Data/Application/ABC';
  for (final path in ['$root/tmp', '$root/tmp/']) {
    if (documentsPath(Directory(path)) != '$root/Documents') {
      throw StateError('Incorrect Documents directory for $path');
    }
  }

  final docs = Directory.systemTemp.createTempSync('bench-launch-');
  try {
    final file = File('${docs.path}/bench_launch_id.txt');
    const id = '1A2B3C4D-1234-4567-89AB-0123456789AB';
    file.writeAsStringSync('$id\n');
    if (consumeLaunchId(docs, 'previous') != id || file.existsSync()) {
      throw StateError('Staged UUID must take precedence and be consumed');
    }
    if (consumeLaunchId(docs, 'direct') != 'direct' ||
        int.tryParse(consumeLaunchId(docs, null)) == null) {
      throw StateError('Missing direct launch fallback');
    }
    file.writeAsStringSync('../bad');
    try {
      consumeLaunchId(docs, 'previous');
      throw StateError('Invalid UUID accepted');
    } on FormatException {
      if (file.existsSync()) throw StateError('Bad UUID left behind');
    }
  } finally {
    docs.deleteSync(recursive: true);
  }
}
