import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'launch.dart';

Uri _https(String value, {bool origin = false}) {
  final url = Uri.parse(value);
  if (url.scheme != 'https' ||
      url.host.isEmpty ||
      url.userInfo.isNotEmpty ||
      url.hasFragment ||
      url.hasQuery ||
      (origin && url.path.isNotEmpty && url.path != '/')) {
    throw const FormatException('Invalid benchmark HTTPS endpoint');
  }
  return url;
}

class Provision {
  Provision(Map<String, dynamic> json)
    : endpoint = _https(json['url'] as String),
      session = json['session'] as String {
    if (!RegExp(r'^[!-~]{1,4096}$').hasMatch(session)) {
      throw const FormatException('Invalid benchmark account session');
    }
  }

  final Uri endpoint;
  final String session;
}

class BenchAction {
  BenchAction(Map<String, dynamic> json)
    : run = validateLaunchId(json['run'] as String),
      label = json['label'] as String,
      action = json['action'] as String,
      provision = json['provision'] == null
          ? null
          : Provision(json['provision'] as Map<String, dynamic>) {
    if (!RegExp(r'^[A-Za-z0-9_-]{1,128}$').hasMatch(label) ||
        !const {'sample', 'enroll', 'check', 'probe'}.contains(action) ||
        (action == 'enroll') != (provision != null)) {
      throw const FormatException('Invalid benchmark action');
    }
  }

  final String run;
  final String label;
  final String action;
  final Provision? provision;
}

Map<String, Object?> selectionReceipt(Map<String, dynamic> status) {
  if (status['version'] != 3) {
    throw const FormatException('Expected protocol 3 selection');
  }
  final accepted = status['accepted'] as Map<String, dynamic>;
  final next = status['next_boot'] as Map<String, dynamic>;
  return {
    'version': 3,
    'generation': accepted['generation'],
    'epoch': accepted['epoch'],
    'grant_sha256': accepted['digest'],
    'patch_number': accepted['patch_number'],
    'next_reason': next['reason'],
    'current': status['current'],
    'next_boot': next,
    'restart_required': status['restart_required'],
  };
}

// iOS can refuse local sockets while the permission dialog is open. Retry
// connection establishment only, before sending the one-time launch request.
Future<T> openController<T>(
  Future<T> Function() connect, {
  Duration timeout = const Duration(seconds: 30),
  Duration retryDelay = const Duration(seconds: 1),
}) async {
  final elapsed = Stopwatch()..start();
  while (true) {
    final remaining = timeout - elapsed.elapsed;
    if (remaining <= Duration.zero) {
      throw TimeoutException('Benchmark controller unavailable', timeout);
    }
    try {
      return await connect().timeout(remaining);
    } on SocketException {
      final wait = timeout - elapsed.elapsed;
      if (wait > Duration.zero) {
        await Future<void>.delayed(wait < retryDelay ? wait : retryDelay);
      }
    }
  }
}

// BENCH_CA carries one DER certificate. The embedded TLS reader expects PEM.
List<int> _controllerPem(String ca) {
  final der = base64Decode(ca);
  const invalid = FormatException('Expected one DER benchmark certificate');
  if (der.length < 3 || der.first != 0x30) throw invalid;
  var offset = 2;
  var length = der[1];
  if (length >= 0x80) {
    final count = length & 0x7f;
    if (count == 0 ||
        count > 4 ||
        offset + count >= der.length ||
        der[2] == 0) {
      throw invalid;
    }
    length = 0;
    for (var i = 0; i < count; i++) {
      length = (length << 8) | der[offset++];
    }
    if (length < 128) throw invalid;
  }
  if (offset + length != der.length) throw invalid;

  final encoded = base64Encode(der);
  final pem = StringBuffer('-----BEGIN CERTIFICATE-----\n');
  for (var i = 0; i < encoded.length; i += 64) {
    final end = i + 64;
    pem.writeln(encoded.substring(i, end < encoded.length ? end : null));
  }
  pem.writeln('-----END CERTIFICATE-----');
  return ascii.encode(pem.toString());
}

class BenchControl {
  BenchControl(String origin, this._token, String ca)
    : _origin = _https(origin, origin: true) {
    if (!RegExp(r'^[A-Za-z0-9_-]{32,256}$').hasMatch(_token) || ca.isEmpty) {
      throw const FormatException('Missing benchmark credentials');
    }
    final context = SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificatesBytes(_controllerPem(ca));
    _client = HttpClient(context: context)
      ..connectionTimeout = const Duration(seconds: 10)
      ..autoUncompress = false
      ..findProxy = (_) => 'DIRECT';
  }

  final Uri _origin;
  final String _token;
  late final HttpClient _client;

  Future<BenchAction> action() async {
    final response = await _post(
      _origin.resolve('/bench/action'),
      _token,
      '{}',
      initialConnection: true,
    );
    return BenchAction(jsonDecode(response) as Map<String, dynamic>);
  }

  Future<String> bindAccount(Provision account, String context) =>
      _post(account.endpoint, account.session, context);

  Future<void> finish(BenchAction action, Map<String, Object?> result) async {
    await _post(
      _origin.resolve('/bench/result'),
      _token,
      jsonEncode({'label': action.label, 'result': result}),
      allowEmpty: true,
    );
  }

  Future<String> _post(
    Uri endpoint,
    String token,
    String body, {
    bool allowEmpty = false,
    bool initialConnection = false,
  }) async {
    final bytes = utf8.encode(body);
    final request = initialConnection
        ? await openController(() => _client.postUrl(endpoint))
        : await _client.postUrl(endpoint);
    request
      ..followRedirects = false
      ..contentLength = bytes.length
      ..headers.set(HttpHeaders.contentTypeHeader, 'application/json')
      ..headers.set(HttpHeaders.authorizationHeader, 'Bearer $token')
      ..add(bytes);
    final response = await request.close().timeout(const Duration(seconds: 30));
    if (allowEmpty && response.statusCode == 204) return '';
    if (response.statusCode != 200 ||
        response.contentLength < (allowEmpty ? 0 : 1) ||
        response.contentLength > 8192) {
      throw HttpException('Unexpected response (${response.statusCode})');
    }
    return utf8.decoder
        .bind(response)
        .join()
        .timeout(const Duration(seconds: 30));
  }

  void close() => _client.close(force: true);
}
