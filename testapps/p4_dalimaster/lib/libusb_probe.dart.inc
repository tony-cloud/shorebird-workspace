// Enumerate through the same libusb loader and context as the production
// scanner. No device is opened and no device identity is returned.
Future<int> p4CountBundledUsbDevices() async {
  final exe = File(Platform.resolvedExecutable).parent;
  final bundled = exe.parent.uri.resolve('Frameworks/libusb-1.0.0.dylib');
  final (path, _) = _findLibrary(_candidatePaths());
  if (!Platform.isMacOS ||
      path == null ||
      !File(path).existsSync() ||
      File(path).resolveSymbolicLinksSync() !=
          File.fromUri(bundled).resolveSymbolicLinksSync()) {
    throw const SwdException('usb_unavailable', 'Signed bundled libusb was not selected');
  }
  return Isolate.run(() => _LibUsb(path).withDevices((_, devices) => devices.length));
}

