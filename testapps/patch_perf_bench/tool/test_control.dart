import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../lib/control.dart';

void reject(void Function() body) {
  try {
    body();
    throw StateError('Accepted invalid control data');
  } on FormatException {
    // Expected rejection.
  }
}

Future<void> testControllerConnection() async {
  var attempts = 0;
  final opened = await openController(() async {
    if (++attempts < 3) throw const SocketException('Permission pending');
    return 'connected';
  }, retryDelay: Duration.zero);
  if (attempts != 3 || opened != 'connected') {
    throw StateError('Connection retry did not stop on success');
  }

  attempts = 0;
  try {
    await openController<void>(() async {
      attempts++;
      throw const HandshakeException('Certificate rejected');
    }, retryDelay: Duration.zero);
    throw StateError('TLS failure ignored');
  } on HandshakeException {
    if (attempts != 1) throw StateError('Retried TLS failure');
  }

  try {
    await openController<void>(
      () async => throw const SocketException('Permission denied'),
      timeout: const Duration(milliseconds: 10),
    );
    throw StateError('Missing deadline after repeated socket failures');
  } on TimeoutException {
    // No action was sent.
  }
  try {
    await openController<void>(
      () => Completer<void>().future,
      timeout: const Duration(milliseconds: 10),
    );
    throw StateError('Missing deadline for stalled connection');
  } on TimeoutException {
    // A single connection attempt must also respect the deadline.
  }
}

Future<void> testPinnedController(Map<String, String> action) async {
  final dir = await Directory.systemTemp.createTemp('bench-control-');
  File file(String name) => File('${dir.path}/$name');
  void openssl(String args) {
    final result = Process.runSync(
      'openssl',
      args.split(' '),
      workingDirectory: dir.path,
    );
    if (result.exitCode != 0) throw StateError(result.stderr.toString());
  }

  try {
    file('test.cnf').writeAsStringSync('''
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
[server]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
''');
    for (final name in ['trusted', 'other']) {
      openssl(
        'req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=$name '
        '-config test.cnf -extensions ca -keyout $name.key -out $name.pem',
      );
      openssl('x509 -in $name.pem -outform DER -out $name.der');
    }
    openssl(
      'req -new -newkey rsa:2048 -nodes -subj /CN=localhost '
      '-config test.cnf -keyout server.key -out server.csr',
    );
    openssl(
      'x509 -req -in server.csr -CA trusted.pem -CAkey trusted.key '
      '-set_serial 2 -days 1 -extfile test.cnf -extensions server -out server.pem',
    );

    final context = SecurityContext()
      ..useCertificateChain(file('server.pem').path)
      ..usePrivateKey(file('server.key').path);
    final server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      context,
    );
    final origin = 'https://127.0.0.1:${server.port}';
    final token = 'a' * 32;
    final trusted = file('trusted.der').readAsBytesSync();
    final other = file('other.der').readAsBytesSync();
    var requests = 0;
    server.listen((request) async {
      requests++;
      await request.drain<void>();
      final bytes = utf8.encode(jsonEncode(action));
      request.response
        ..contentLength = bytes.length
        ..add(bytes);
      await request.response.close();
    });
    try {
      reject(
        () => BenchControl(origin, token, base64Encode([...trusted, ...other])),
      );
      reject(
        () => BenchControl(origin, token, base64Encode(trusted.sublist(1))),
      );
      reject(
        () => BenchControl(
          origin,
          token,
          base64Encode(trusted.sublist(0, trusted.length - 1)),
        ),
      );
      final controller = BenchControl(origin, token, base64Encode(trusted));
      try {
        if ((await controller.action()).run != action['run']) {
          throw StateError('Controller returned a different launch');
        }
      } finally {
        controller.close();
      }
      final untrusted = BenchControl(origin, token, base64Encode(other));
      try {
        await untrusted.action();
        throw StateError('Accepted server signed by an unrelated CA');
      } on HandshakeException {
        if (requests != 1)
          throw StateError('Sent credentials before verifying CA');
      } finally {
        untrusted.close();
      }
    } finally {
      await server.close(force: true);
    }
  } finally {
    await dir.delete(recursive: true);
  }
}

Future<void> main() async {
  await testControllerConnection();
  const action = {
    'run': '12345678-1234-5678-9876-121212121212',
    'label': 'P0_run1',
    'action': 'sample',
  };
  await testPinnedController(action);
  const account = {
    'url': 'https://192.0.2.1:8443/account',
    'session': 'temporary',
  };
  if (BenchAction(action).run != action['run']) {
    throw StateError('Lost launch identity');
  }
  final enrollment = BenchAction({
    ...action,
    'action': 'enroll',
    'provision': account,
  });
  if (enrollment.provision?.endpoint.path != '/account') {
    throw StateError('Missing account endpoint');
  }
  reject(() => BenchAction({...action, 'run': '../other'}));
  reject(() => BenchAction({...action, 'label': 'bad/path'}));
  reject(() => BenchAction({...action, 'action': 'install'}));
  reject(() => BenchAction({...action, 'action': 'enroll'}));
  reject(() => BenchAction({...action, 'provision': account}));
  reject(() => Provision({...account, 'session': 'bad\nheader'}));
  for (final url in ['http://192.0.2.1', 'https://user@192.0.2.1', '/bind']) {
    reject(() => Provision({...account, 'url': url}));
  }
  reject(() => selectionReceipt({'version': 2}));
  final selection = selectionReceipt({
    'version': 3,
    'accepted': {'patch_number': '2', 'digest': 'grant'},
    'current': {'patch_number': '1'},
    'next_boot': {'patch_number': null, 'reason': 'key_unavailable'},
    'restart_required': true,
  });
  if (selection['patch_number'] != '2' ||
      selection['next_reason'] != 'key_unavailable' ||
      selection['grant_sha256'] != 'grant' ||
      (selection['current'] as Map)['patch_number'] != '1') {
    throw StateError('Conflated active and accepted patches');
  }
}
