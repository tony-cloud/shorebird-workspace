import CryptoKit
import Flutter
import UIKit

#if LEGACY_BENCH_KEYS
import Security
#endif

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  #if LEGACY_BENCH_KEYS
  override init() {
    super.init()
    PatchTestKeys.provisionFromTestEnvironment()
    let registered = FlutterDartProject.setShorebirdAotPatchKeyProvider { keyID in
      PatchTestKeys.read(keyID: keyID)
    }
    precondition(registered, "Patch key provider must precede engine creation")
  }
  #endif

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    application.isIdleTimerDisabled = true
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let channel = FlutterMethodChannel(
      name: "dev.open_shorebird.patch_perf_bench",
      binaryMessenger: engineBridge.applicationRegistrar.messenger()
    )
    channel.setMethodCallHandler { call, result in
      switch call.method {
      case "launch":
        let process = ProcessInfo.processInfo
        func value(_ option: String, _ variable: String) -> String? {
          let arguments = process.arguments
          if let index = arguments.firstIndex(of: option), index + 1 < arguments.count {
            return arguments[index + 1]
          }
          return process.environment[variable]
        }
        result([
          "url": value("--bench-url", "BENCH_URL") ?? "",
          "token": value("--bench-token", "BENCH_TOKEN") ?? "",
        ])
      case "activation":
        // The legacy benchmark engine predates this diagnostic.
        let selector = NSSelectorFromString("shorebirdAotLinkActivation")
        guard FlutterDartProject.responds(to: selector) else {
          result(FlutterError(code: "missing_activation_api", message: nil, details: nil))
          return
        }
        result(FlutterDartProject.perform(selector)?.takeUnretainedValue())
      case "clientIdHash":
        guard let id = call.arguments as? String, !id.isEmpty else {
          result(FlutterError(code: "missing_installation_id", message: nil, details: nil))
          return
        }
        result(SHA256.hash(data: Data(id.utf8)).map { String(format: "%02x", $0) }.joined())
      default:
        result(FlutterMethodNotImplemented)
      }
    }
  }
}

#if LEGACY_BENCH_KEYS
private enum PatchTestKeys {
  static let service = "open-shorebird-patch-perf-bench"

  static func query(keyID: String) -> [String: Any] {
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: keyID,
    ]
  }

  static func provisionFromTestEnvironment() {
    let environment = ProcessInfo.processInfo.environment
    guard let hex = environment["OPEN_SHOREBIRD_TEST_KEY_HEX"],
          let keyID = environment["OPEN_SHOREBIRD_TEST_KEY_ID"] else { return }
    precondition(hex.count == 64 && !keyID.isEmpty, "Invalid test provisioning")
    var bytes = [UInt8]()
    var index = hex.startIndex
    while index < hex.endIndex {
      let end = hex.index(index, offsetBy: 2)
      guard let byte = UInt8(hex[index..<end], radix: 16) else {
        preconditionFailure("Invalid test provisioning")
      }
      bytes.append(byte)
      index = end
    }
    let identity = query(keyID: keyID)
    SecItemDelete(identity as CFDictionary)
    var item = identity
    item[kSecValueData as String] = Data(bytes)
    item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    precondition(SecItemAdd(item as CFDictionary, nil) == errSecSuccess,
                 "Could not provision test patch key")
  }

  // Benchmark-only convenience: with_key.sh substitutes the disposable local
  // test key here at build time (the committed placeholder is empty), because
  // devicectl launch environment is not reliably delivered to the process.
  static let embeddedKeyHex = "__PERF_KEY_HEX__"

  static func embeddedKey() -> Data? {
    let hex = embeddedKeyHex
    guard hex.count == 64 else { return nil }
    var bytes = [UInt8]()
    var index = hex.startIndex
    while index < hex.endIndex {
      let end = hex.index(index, offsetBy: 2)
      guard let byte = UInt8(hex[index..<end], radix: 16) else { return nil }
      bytes.append(byte)
      index = end
    }
    return Data(bytes)
  }

  static func read(keyID: String) -> Data? {
    if let key = embeddedKey() {
      NSLog("PERFBENCH key provider: embedded key for %@", keyID)
      return key
    }
    var request = query(keyID: keyID)
    request[kSecReturnData as String] = true
    request[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    guard SecItemCopyMatching(request as CFDictionary, &result) == errSecSuccess,
          let data = result as? Data, data.count == 32 else { return nil }
    return data
  }
}
#endif
