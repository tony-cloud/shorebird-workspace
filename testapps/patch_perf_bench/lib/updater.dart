import 'dart:convert';
import 'dart:ffi';
import 'dart:isolate';

import 'control.dart';

final _library = DynamicLibrary.process();

final class _UpdateResult extends Struct {
  @Int32()
  external int status;

  external Pointer<Char> message;
}

int runningPatch() => _library.lookupFunction<UintPtr Function(), int Function()>(
  'shorebird_current_boot_patch_number',
)();

int nextPatch() => _library.lookupFunction<UintPtr Function(), int Function()>(
  'shorebird_next_boot_patch_number',
)();

String _readString(String name, {String free = 'shorebird_free_status_string'}) {
  final release = _library.lookupFunction<
    Void Function(Pointer<Uint8>),
    void Function(Pointer<Uint8>)
  >(free);
  final value = _library
      .lookupFunction<Pointer<Uint8> Function(), Pointer<Uint8> Function()>(
        name,
      )();
  if (value == nullptr) throw StateError('Updater returned no value for $name');
  try {
    for (var i = 0; i < 8192; i++) {
      if (value[i] == 0) return utf8.decode(value.asTypedList(i));
    }
    throw StateError('Updater response exceeds limit');
  } finally {
    release(value);
  }
}

String installationId() => _readString('shorebird_installation_id');

Map<String, Object?> selectionStatus() => selectionReceipt(
  jsonDecode(_readString('shorebird_selection_status_json'))
      as Map<String, dynamic>,
);

int performUpdate() {
  final result = _library.lookupFunction<
    Pointer<_UpdateResult> Function(Pointer<Char>),
    Pointer<_UpdateResult> Function(Pointer<Char>)
  >('shorebird_update_with_result')(nullptr);
  if (result == nullptr) return -1;
  try {
    return result.ref.status;
  } finally {
    _library.lookupFunction<
      Void Function(Pointer<_UpdateResult>),
      void Function(Pointer<_UpdateResult>)
    >('shorebird_free_update_result')(result);
  }
}

String _beginEnrollment() => _readString(
  'shorebird_begin_installation_enrollment_v3',
  free: 'shorebird_free_string',
);

bool _completeEnrollment(String receipt) {
  final bytes = utf8.encode(receipt);
  if (bytes.isEmpty || bytes.length > 8192) return false;
  final buffer = _library.lookupFunction<
    Pointer<Uint8> Function(Size),
    Pointer<Uint8> Function(int)
  >('malloc')(bytes.length);
  if (buffer == nullptr) return false;
  try {
    buffer.asTypedList(bytes.length).setAll(0, bytes);
    return _library.lookupFunction<
      Bool Function(Pointer<Uint8>, Size),
      bool Function(Pointer<Uint8>, int)
    >('shorebird_complete_installation_enrollment_v3')(buffer, bytes.length);
  } finally {
    _library.lookupFunction<
      Void Function(Pointer<Uint8>),
      void Function(Pointer<Uint8>)
    >('free')(buffer);
  }
}

Future<bool> enroll(BenchControl controller, Provision provision) async {
  final context = await Isolate.run(_beginEnrollment);
  final receipt = await controller.bindAccount(provision, context);
  return Isolate.run(() => _completeEnrollment(receipt));
}
