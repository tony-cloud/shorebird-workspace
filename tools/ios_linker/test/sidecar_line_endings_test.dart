// dart test/sidecar_line_endings_test.dart  (no package dependencies)
import 'dart:io';

import '../lib/src/dd_select.dart';
import '../lib/src/link_info.dart';
import '../lib/src/pool_hints.dart';

void main() {
  var checks = 0;
  void check(bool ok, String name) {
    checks++;
    if (!ok) {
      stderr.writeln('FAIL $name');
      exitCode = 1;
    }
  }

  const hash = 'id\tsnapshot_hash\tabc';
  const features = 'id\tfeatures\t arm64 product ';
  const key = 'fn:package:app/main.dart::main#0/0s';
  const rows = [
    linkInfoHeader,
    hash,
    features,
    'class\t42\tMyClass',
    'pool\t0\t1\t1\tstr:hello ',
    'code\tisolate\t8\t16\t$key',
    'call\t8\t4\t1\t0\t$key',
    'uses\t$key\t',
  ];
  final dir = Directory.systemTemp.createTempSync('ios_linker_sidecars_');
  try {
    final file = File('${dir.path}/link.info');
    LinkInfo read(String text) {
      file.writeAsStringSync(text);
      return LinkInfo.read(file.path);
    }

    final lf = rows.join('\n');
    final crlf = rows.join('\r\n');
    final base = read(lf);
    for (final entry in {
      'LF': '$lf\n',
      'CRLF': '$crlf\r\n',
      'mixed': crlf.replaceFirst('\r\n', '\n'),
    }.entries) {
      final info = read(entry.value);
      final name = entry.key;
      check(base.identityMismatch(info) == null, '$name identity');
      check(info.identity['features'] == ' arm64 product ', '$name features');
      check(info.classCid['MyClass'] == 42, '$name class key');
      check(info.pool.single.key == 'str:hello ', '$name pool key');
      check(info.codes.single.key == key, '$name code key');
      check(info.codes.single.calls.single.targetKey == key, '$name call key');
      check(info.uses[key]!.isEmpty, '$name empty uses');
      final hints = computePoolHints(info, base);
      check(constraintsWithHints(info, hints) == '$lf\n', '$name constraints');
    }

    final changed = read(lf.replaceFirst('product ', 'product'));
    check(base.identityMismatch(changed) != null, 'changed compiler features');
    final other = read(crlf.replaceFirst('abc', 'def'));
    check(base.identityMismatch(other) != null, 'changed snapshot hash');
    for (final invalid in [
      ['#osb-link-info 3', hash, features],
      ['$linkInfoHeader ', hash, features],
      [linkInfoHeader, hash],
      [linkInfoHeader, features],
    ]) {
      var rejected = false;
      try {
        read(invalid.join('\r\n'));
      } on FormatException {
        rejected = true;
      }
      check(rejected, 'accepted $invalid');
    }

    for (final eol in ['\n', '\r\n']) {
      final targets = readDDTargets(['# targets', 'a ', '', 'b'].join(eol));
      check(targets.join('|') == 'a |b', 'DD targets, EOL size ${eol.length}');
    }
  } finally {
    dir.deleteSync(recursive: true);
  }
  if (exitCode == 0) {
    stdout.writeln('sidecar_line_endings_test: $checks checks ok');
  }
}
