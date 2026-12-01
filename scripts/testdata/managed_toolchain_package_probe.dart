// Runs against both installed package configurations with an empty Pub cache.
import 'dart:io';
import 'dart:isolate';

import 'package:path/path.dart' as p;
import 'package:shorebird_build_trace/shorebird_build_trace.dart';

Future<void> main(List<String> args) async {
  final String group = args[0];
  final root = Directory(args[1]);
  final Uri origin = Uri.parse(args[2]);
  if (BuildTracer.current != null || p.basename('locked/package') != 'package') {
    throw StateError('Unexpected package exports');
  }
  final Uri hosted = (await Isolate.resolvePackageUri(Uri.parse('package:path/path.dart')))!;
  final Uri git = (await Isolate.resolvePackageUri(
    Uri.parse('package:shorebird_build_trace/shorebird_build_trace.dart'),
  ))!;
  final packages = Directory(p.join(root.path, 'tool-packages', group));
  final String traceRoot = group == 'cli'
      ? p.join(root.path, 'packages', 'shorebird_build_trace')
      : packages.path;
  if (!p.isWithin(packages.path, hosted.toFilePath()) || !p.isWithin(traceRoot, git.toFilePath())) {
    throw StateError('Package resolution escaped the signed graph: $hosted $git');
  }
  if (group == 'flutter') {
    final images = Directory(p.join(packages.path, 'flutter_template_images', 'templates'));
    final File resource = images.listSync(recursive: true).whereType<File>().first;
    if (resource.readAsBytesSync().isEmpty) {
      throw StateError('The installed Flutter template resource was empty');
    }
    stdout.writeln('Read ${resource.path}');
  }
  try {
    final Socket socket = await Socket.connect(
      origin.host,
      origin.port,
      timeout: const Duration(seconds: 2),
    );
    socket.destroy();
    throw StateError('The managed fixture has outbound network access');
  } on SocketException {
    stdout.writeln('Read $hosted and $git with outbound networking denied');
  }
}
