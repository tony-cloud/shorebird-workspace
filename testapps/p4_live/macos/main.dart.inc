// The updater writes its macOS success log to os_log, outside the launch pipe.
bool _admissionPassed() {
  final status = _updater()
      .lookupFunction<Pointer<Uint8> Function(), Pointer<Uint8> Function()>(
        'shorebird_integrity_status',
      )();
  // This is a static string owned by the updater.
  return status != nullptr && _readCString(status) == 'ok';
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final marker = GlobalKey();
  runApp(
    MaterialApp(
      home: Scaffold(
          body: Center(child: Text('P4 content: $_content', key: marker))),
    ),
  );

  var nonce = '';
  try {
    await WidgetsBinding.instance.endOfFrame;
    final launch = await _bridge.invokeMapMethod<String, String>('launch');
    nonce = launch?['nonce'] ?? '';
    if (!RegExp(r'^[0-9a-f]{32}$').hasMatch(nonce)) return;
    final action = launch?['action'];
    if (action == 'cleanup') {
      final provider =
          await _bridge.invokeMapMethod<String, Object?>('keyInfo');
      final cleanup = {
        'nonce': nonce,
        'cleanup': provider?['removed'] == true,
        'marker_present': provider?['marker_present'] == true,
      };
      debugPrint('P4_LIVE ${jsonEncode(cleanup)}');
      return;
    }
    final admitted = _admissionPassed();
    if (!admitted) throw StateError('Startup admission failed');
    final running = _runningPatch();
    final result = switch (action) {
      'probe' => null,
      'update' || 'refused-update' => await Isolate.run(_performUpdate),
      'enroll' => await _enroll(),
      _ => throw const FormatException(),
    };
    final provider = await _bridge.invokeMapMethod<String, Object?>('keyInfo');
    final text = marker.currentContext?.findRenderObject();
    final observation = {
      'nonce': nonce,
      'content': _content,
      'admitted': admitted,
      'running': running,
      'next': _nextPatch(),
      'selection': _selectionStatus(),
      'result': result,
      'provider': provider,
      'data_marker': launch?['data_marker'],
      'rendered': text is RenderParagraph &&
          text.attached &&
          text.hasSize &&
          text.size.width > 0 &&
          text.size.height > 0 &&
          await _bridge.invokeMethod<bool>('windowVisible') == true,
    };
    debugPrint('P4_LIVE ${jsonEncode(observation)}');
  } catch (_) {
    debugPrint('P4_LIVE ${jsonEncode({'nonce': nonce, 'failed': true})}');
  }
}
