import 'dart:convert';
import 'dart:ffi' hide Size;
import 'dart:ffi' as ffi show Size;
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'account_config.dart';

const _bridge = MethodChannel('dev.open_shorebird.p4_live');
const _content = String.fromEnvironment('P4_CONTENT', defaultValue: 'base');

final class _UpdateResult extends Struct {
  @Int32()
  external int status;
}

DynamicLibrary _updater() => Platform.isAndroid
    ? DynamicLibrary.open('libflutter.so')
    : DynamicLibrary.process();

int _runningPatch() =>
    _updater().lookupFunction<UintPtr Function(), int Function()>(
      'shorebird_current_boot_patch_number',
    )();

int _nextPatch() =>
    _updater().lookupFunction<UintPtr Function(), int Function()>(
      'shorebird_next_boot_patch_number',
    )();

Map<String, Object?>? _selectionStatus() {
  final dylib = _updater();
  final result = dylib
      .lookupFunction<Pointer<Uint8> Function(), Pointer<Uint8> Function()>(
        'shorebird_selection_status_json',
      )();
  if (result == nullptr) return null;
  try {
    final json = _readCString(result);
    if (json == null) return null;
    final status = jsonDecode(json) as Map<String, dynamic>;
    return {
      'version': status['version'],
      'generation': status['accepted']['generation'],
      'epoch': status['accepted']['epoch'],
      'grant_sha256': status['accepted']['digest'],
      'patch_number': status['accepted']['patch_number'],
      'next_reason': status['next_boot']['reason'],
    };
  } finally {
    dylib.lookupFunction<
      Void Function(Pointer<Uint8>),
      void Function(Pointer<Uint8>)
    >('shorebird_free_status_string')(result);
  }
}

String? _readCString(Pointer<Uint8> result) {
  for (var length = 0; length < 8192; length++) {
    if (result[length] == 0) return utf8.decode(result.asTypedList(length));
  }
  return null;
}

int _performUpdate() {
  final dylib = _updater();
  final result = dylib
      .lookupFunction<
        Pointer<_UpdateResult> Function(Pointer<Char>),
        Pointer<_UpdateResult> Function(Pointer<Char>)
      >('shorebird_update_with_result')(nullptr);
  try {
    return result == nullptr ? -1 : result.ref.status;
  } finally {
    dylib.lookupFunction<
      Void Function(Pointer<_UpdateResult>),
      void Function(Pointer<_UpdateResult>)
    >('shorebird_free_update_result')(result);
  }
}

String? _beginEnrollment() {
  final dylib = _updater();
  final result = dylib
      .lookupFunction<Pointer<Uint8> Function(), Pointer<Uint8> Function()>(
        'shorebird_begin_installation_enrollment_v3',
      )();
  if (result == nullptr) return null;
  try {
    return _readCString(result);
  } finally {
    dylib.lookupFunction<
      Void Function(Pointer<Uint8>),
      void Function(Pointer<Uint8>)
    >('shorebird_free_string')(result);
  }
}

bool _completeEnrollment(String receipt) {
  final bytes = utf8.encode(receipt);
  if (bytes.isEmpty || bytes.length > 8192) return false;
  final allocator = Platform.isAndroid
      ? DynamicLibrary.open('libc.so')
      : DynamicLibrary.process();
  final buffer = allocator
      .lookupFunction<
        Pointer<Uint8> Function(ffi.Size),
        Pointer<Uint8> Function(int)
      >('malloc')(bytes.length);
  if (buffer == nullptr) return false;
  try {
    buffer.asTypedList(bytes.length).setAll(0, bytes);
    return _updater().lookupFunction<
      Bool Function(Pointer<Uint8>, ffi.Size),
      bool Function(Pointer<Uint8>, int)
    >('shorebird_complete_installation_enrollment_v3')(buffer, bytes.length);
  } finally {
    allocator.lookupFunction<
      Void Function(Pointer<Uint8>),
      void Function(Pointer<Uint8>)
    >('free')(buffer);
  }
}

Future<bool> _enroll() async {
  final publicContext = await Isolate.run(_beginEnrollment);
  if (publicContext == null) return false;
  final ca = base64Decode(accountCa);
  final accountContext = SecurityContext(withTrustedRoots: false)
    ..setTrustedCertificatesBytes(ca);
  final client = HttpClient(context: accountContext)
    ..connectionTimeout = const Duration(seconds: 10)
    ..findProxy = (_) => 'DIRECT';
  try {
    final endpoint = Uri.parse(accountUrl);
    final request = await client.postUrl(endpoint);
    final body = utf8.encode(publicContext);
    request
      ..followRedirects = false
      ..contentLength = body.length
      ..headers.set(HttpHeaders.contentTypeHeader, 'application/json')
      ..headers.set(HttpHeaders.authorizationHeader, 'Bearer $accountSession')
      ..add(body);
    final response = await request.close().timeout(const Duration(seconds: 30));
    if (response.statusCode != 200 ||
        response.contentLength < 1 ||
        response.contentLength > 8192) {
      return false;
    }
    final receipt = await utf8.decoder.bind(response).join();
    return await Isolate.run(() => _completeEnrollment(receipt));
  } finally {
    client.close(force: true);
  }
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(
    const MaterialApp(
      home: Scaffold(body: Center(child: Text('P4 content: $_content'))),
    ),
  );
  var nonce = '';
  try {
    final launch = await _bridge.invokeMapMethod<String, String>('launch');
    nonce = launch?['nonce'] ?? '';
    if (!RegExp(r'^[0-9a-f]{32}$').hasMatch(nonce)) return;
    final action = launch?['action'];
    final dataMarker = launch?['data_marker'];
    final running = _runningPatch();
    final result = switch (action) {
      'probe' => null,
      'update' || 'refused-update' => await Isolate.run(_performUpdate),
      'enroll' => await _enroll(),
      _ => throw const FormatException(),
    };
    final provider = action == 'refused-update'
        ? null
        : await _bridge.invokeMapMethod<String, Object?>('keyInfo');
    final observation = {
      'nonce': nonce,
      'content': _content,
      'running': running,
      'next': _nextPatch(),
      'selection': _selectionStatus(),
      'result': result,
      'provider': provider,
      'data_marker': dataMarker,
    };
    debugPrint('P4_LIVE ${jsonEncode(observation)}');
  } catch (_) {
    debugPrint('P4_LIVE ${jsonEncode({'nonce': nonce, 'failed': true})}');
  }
}
