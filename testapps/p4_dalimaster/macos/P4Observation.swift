import CryptoKit
import LocalAuthentication
import Security

// Added to the disposable MainFlutterWindow.swift. The engine owns key creation
// and access. The fixture reads attributes and can remove this run's exact items.
private final class P4Observation {
  private let group: String
  private let appId: String
  private let runId: String
  private let nonce: String
  private let action: String
  private let support: URL
  private let ownerFile: URL

  init?() {
    let args = ProcessInfo.processInfo.arguments
    guard args.count == 6, args[1] == "--p4-dalimaster",
          args[2].range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
          args[3].range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
          ["probe", "update", "enroll", "refused-update", "cleanup"].contains(args[4]),
          args[5].lowercased() == args[5], UUID(uuidString: args[5]) != nil,
          let bundle = Bundle.main.bundleIdentifier,
          let task = SecTaskCreateFromSelf(nil),
          let identifier = SecTaskCopyValueForEntitlement(
            task, "com.apple.application-identifier" as CFString, nil) as? String,
          identifier.range(of: "^[A-Z0-9]{10}\\." + NSRegularExpression.escapedPattern(for: bundle) + "$",
                           options: .regularExpression) != nil else { return nil }
    let home = NSHomeDirectory()
    guard home.hasSuffix("/Library/Containers/" + bundle + "/Data") else { return nil }
    support = URL(fileURLWithPath: home).appendingPathComponent("Library/Application Support")
    ownerFile = support.appendingPathComponent("open-shorebird-p4-dalimaster-owner")
    runId = args[2]
    nonce = args[3]
    action = args[4]
    appId = args[5]
    group = identifier
  }

  func attach(to controller: FlutterViewController) {
    let channel = FlutterMethodChannel(
      name: "dev.open_shorebird.p4_dalimaster",
      binaryMessenger: controller.engine.binaryMessenger)
    channel.setMethodCallHandler { [weak controller] call, reply in
      do {
        switch call.method {
        case "launch":
          try self.confirmOwnership()
          reply(["nonce": self.nonce, "action": self.action])
        case "keyInfo":
          try self.confirmOwnership()
          reply(try self.keyInfo(cleanup: self.action == "cleanup"))
        case "windowVisible":
          reply(controller?.view.window?.isVisible == true)
        default:
          reply(FlutterMethodNotImplemented)
        }
      } catch {
        reply(FlutterError(code: "p4_observation_failed", message: nil, details: nil))
      }
    }
  }

  private func confirmOwnership() throws {
    let expected = Data("\(runId)\n\(getuid())\n\(group)\n\(appId)\n".utf8)
    if !FileManager.default.fileExists(atPath: ownerFile.path) && action != "cleanup" {
      try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
      try expected.write(to: ownerFile, options: [.withoutOverwriting])
    }
    guard try Data(contentsOf: ownerFile) == expected else { throw ObservationError.ownership }
  }

  private func query(_ kind: CFString) -> [String: Any] {
    let context = LAContext()
    context.interactionNotAllowed = true
    return [
      kSecClass as String: kind,
      kSecUseDataProtectionKeychain as String: true,
      kSecUseAuthenticationContext as String: context,
      kSecAttrAccessGroup as String: group,
      kSecAttrSynchronizable as String: false,
    ]
  }

  private func keyInfo(cleanup: Bool) throws -> [String: Any] {
    // Match the engine's per-app updater storage and provider namespace.
    let namespace = support.appendingPathComponent(
      "shorebird/shorebird_updater/\(appId)/installation-v3/\(appId)")
    let marker = namespace.appendingPathComponent("installation")
    var attributes = stat()
    let found = lstat(marker.path, &attributes)
    var result: [String: Any] = [
      "store": "AppleDataProtectionKeychain",
      "group": group,
      "signing": [String](),
      "wrapping": [String](),
      "wrapped_entries": 0,
    ]
    if found != 0 {
      guard errno == ENOENT else { throw ObservationError.ownership }
      if cleanup {
        result["removed"] = true
        result["marker_present"] = false
      }
      return result
    }
    guard attributes.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
          attributes.st_mode & 0o077 == 0,
          attributes.st_size == 193, attributes.st_uid == getuid() else {
      throw ObservationError.ownership
    }
    let data = try Data(contentsOf: marker)
    let scope = SHA256.hash(data: Data(("open-shorebird.install-scope.v3:" + namespace.path +
                                       "\u{0}" + group).utf8))
      .map { String(format: "%02x", $0) }.joined()
    guard data.count == 193, data.prefix(64) == Data(scope.utf8),
          let alias = String(data: data[64..<128], encoding: .ascii),
          alias.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
      throw ObservationError.ownership
    }
    var key = query(kSecClassKey)
    key[kSecAttrApplicationTag as String] = Data(("open-shorebird.install.v3:" + alias).utf8)
    key[kSecAttrKeyClass as String] = kSecAttrKeyClassPrivate
    key[kSecAttrKeyType as String] = kSecAttrKeyTypeECSECPrimeRandom
    var inspection = key
    inspection[kSecReturnAttributes as String] = true
    var item: CFTypeRef?
    let keyStatus = SecItemCopyMatching(inspection as CFDictionary, &item)
    if keyStatus == errSecSuccess, let found = item as? [String: Any],
       found[kSecAttrAccessGroup as String] as? String == group {
      let enclave = found[kSecAttrTokenID as String] as? String == kSecAttrTokenIDSecureEnclave as String
      result["signing"] = [enclave ? "secure_enclave_reported" : "device_local_keychain"]
    } else if keyStatus != errSecItemNotFound {
      throw ObservationError.keychain
    }

    var passwords = query(kSecClassGenericPassword)
    passwords[kSecAttrService as String] = "open-shorebird.key-cache.v3:" + alias
    inspection = passwords
    inspection[kSecReturnAttributes as String] = true
    inspection[kSecMatchLimit as String] = kSecMatchLimitAll
    item = nil
    let passwordStatus = SecItemCopyMatching(inspection as CFDictionary, &item)
    var accounts = [String]()
    if passwordStatus == errSecSuccess, let found = item as? [[String: Any]] {
      for entry in found {
        guard entry[kSecAttrAccessGroup as String] as? String == group,
              let account = entry[kSecAttrAccount as String] as? String,
              account.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
          throw ObservationError.keychain
        }
        accounts.append(account)
      }
      result["wrapping"] = ["device_local_keychain"]
      result["wrapped_entries"] = accounts.count
    } else if passwordStatus != errSecItemNotFound {
      throw ObservationError.keychain
    }

    if cleanup {
      for account in accounts {
        var exact = passwords
        exact[kSecAttrAccount as String] = account
        guard SecItemDelete(exact as CFDictionary) == errSecSuccess else {
          throw ObservationError.keychain
        }
      }
      guard keyStatus == errSecItemNotFound || SecItemDelete(key as CFDictionary) == errSecSuccess else {
        throw ObservationError.keychain
      }
      result["removed"] = true
      result["marker_present"] = true
    }
    return result
  }

  private enum ObservationError: Error { case ownership, keychain }
}
