import CryptoKit
import Flutter
import LocalAuthentication
import Security

/// Hardware-bound biometric unlock (7.8b), the iOS half of `BioKey.kt`.
///
/// The vault's pass key is sealed under a Secure Enclave P-256 key whose
/// private key the system will use only after a biometric prompt, and which
/// `biometryCurrentSet` deletes when fingerprints or Face ID are re-enrolled.
/// Copying the app's data does not yield the pass key: the private key never
/// leaves the enclave. The typed passphrase stays the fallback, as on Android
/// when the hardware key is gone.
///
/// The enclave does AES only inside ECIES, so the ciphertext in `ct` is the
/// self-contained ECIES blob (`eciesEncryptionCofactorVariableIVX963SHA256AESGCM`).
/// `iv` is twelve zero bytes because the shared blob shape requires one; this
/// side does not read it. Android's AES-GCM blobs are a different device's
/// and will not decrypt here.
///
/// Secure Enclave is absent on the simulator. `available` is then false and
/// Dart keeps the ordinary keychain entry.
///
/// Method channel `z/biokey`:
///   available()     -> Bool
///   seal({secret})  -> {iv, ct}   (prompts)
///   open({iv, ct})  -> Data       (prompts)
///   forget()        -> nil
/// Errors: "cancelled" | "unavailable" | "invalidated" | "failed".
/// "unavailable" only ever means the Secure Enclave key could not be made;
/// a prompt that was interrupted or did not complete is "failed".
final class BioKey: NSObject {
  static let channelName = "z/biokey"
  private static let tag = Data("z_bio_passkey_v2".utf8)
  private static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

  private var channel: FlutterMethodChannel?

  func attach(messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: BioKey.channelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self else {
        result(FlutterError(code: "failed", message: "released", details: nil))
        return
      }
      if Thread.isMainThread {
        self.handle(call, result: result)
      } else {
        DispatchQueue.main.async {
          self.handle(call, result: result)
        }
      }
    }
    self.channel = channel
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "available":
      result(available())
    case "seal":
      guard let secret = bytes((call.arguments as? [String: Any])?["secret"]) else {
        result(FlutterError(code: "failed", message: "secret missing", details: nil))
        return
      }
      seal(secret, result: result)
    case "open":
      let args = call.arguments as? [String: Any]
      guard let ct = bytes(args?["ct"]) else {
        result(FlutterError(code: "failed", message: "ct missing", details: nil))
        return
      }
      open(ct, result: result)
    case "forget":
      forget()
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  /// Biometrics enrolled and a Secure Enclave to bind the key to.
  private func available() -> Bool {
    if !SecureEnclave.isAvailable { return false }
    var error: NSError?
    return LAContext().canEvaluatePolicy(
      .deviceOwnerAuthenticationWithBiometrics, error: &error)
  }

  private func seal(_ secret: Data, result: @escaping FlutterResult) {
    forget()
    var error: Unmanaged<CFError>?
    guard let access = accessControl(),
      let privateKey = SecKeyCreateRandomKey(keyAttributes(access: access), &error),
      let publicKey = SecKeyCopyPublicKey(privateKey),
      SecKeyIsAlgorithmSupported(publicKey, .encrypt, BioKey.algorithm)
    else {
      forget()
      result(flutterError("unavailable", error?.takeRetainedValue()))
      return
    }
    error = nil
    guard let ct = SecKeyCreateEncryptedData(
      publicKey, BioKey.algorithm, secret as CFData, &error) as Data?
    else {
      forget()
      result(flutterError("unavailable", error?.takeRetainedValue()))
      return
    }
    // The public-key encrypt does not prompt. Decrypting once does, so seal
    // does not succeed unless the person who turned the feature on was there
    // — the same rule as Android's prompt-on-seal. A cancel deletes the key.
    switch decrypt(ct, reason: "Confirm to enable biometric unlock") {
    case .success(let clear) where clear == secret:
      result([
        "iv": FlutterStandardTypedData(bytes: Data(repeating: 0, count: 12)),
        "ct": FlutterStandardTypedData(bytes: ct),
      ])
    case .success(_):
      forget()
      result(FlutterError(code: "failed", message: "seal did not round-trip", details: nil))
    case .failure(let code, let message):
      forget()
      // The key exists by now, so the confirming prompt not completing is
      // "failed" (or "cancelled"), never "unavailable": that code is kept
      // for a Secure Enclave key that could not be made at all.
      let reported = code == "unavailable" ? "failed" : code
      result(FlutterError(code: reported, message: message, details: nil))
    }
  }

  private func open(_ ct: Data, result: @escaping FlutterResult) {
    switch decrypt(ct, reason: "Unlock Z") {
    case .success(let clear):
      result(FlutterStandardTypedData(bytes: clear))
    case .failure(let code, let message):
      if code == "invalidated" { forget() }
      result(FlutterError(code: code, message: message, details: nil))
    }
  }

  private enum Decrypt {
    case success(Data)
    case failure(String, String)
  }

  private func decrypt(_ ct: Data, reason: String) -> Decrypt {
    let context = LAContext()
    context.localizedReason = reason
    context.localizedCancelTitle = "Cancel"
    context.touchIDAuthenticationAllowableReuseDuration = 0
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: BioKey.tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
      kSecUseAuthenticationContext as String: context,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
      return .failure("invalidated", "no key")
    }
    if status != errSecSuccess {
      return .failure(codeForStatus(status), "SecItemCopyMatching \(status)")
    }
    guard let raw = item, CFGetTypeID(raw) == SecKeyGetTypeID() else {
      return .failure("invalidated", "no key")
    }
    let privateKey = raw as! SecKey
    var error: Unmanaged<CFError>?
    guard let clear = SecKeyCreateDecryptedData(
      privateKey, BioKey.algorithm, ct as CFData, &error) as Data?
    else {
      let cf = error?.takeRetainedValue()
      let code = cf.map(codeForError) ?? "failed"
      return .failure(code, cf.map { String(describing: $0) } ?? "decrypt failed")
    }
    return .success(clear)
  }

  private func forget() {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: BioKey.tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    ]
    SecItemDelete(query as CFDictionary)
  }

  private func accessControl() -> SecAccessControl? {
    var error: Unmanaged<CFError>?
    let access = SecAccessControlCreateWithFlags(
      nil,
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
      [.privateKeyUsage, .biometryCurrentSet],
      &error)
    if access == nil {
      _ = error?.takeRetainedValue()
    }
    return access
  }

  private func keyAttributes(access: SecAccessControl) -> CFDictionary {
    let privateAttrs: [String: Any] = [
      kSecAttrIsPermanent as String: true,
      kSecAttrApplicationTag as String: BioKey.tag,
      kSecAttrAccessControl as String: access,
    ]
    let attrs: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: privateAttrs,
    ]
    return attrs as CFDictionary
  }

  private func bytes(_ value: Any?) -> Data? {
    if let typed = value as? FlutterStandardTypedData { return typed.data }
    if let data = value as? Data { return data }
    return nil
  }

  // Not named `error`: that is the Unmanaged<CFError>? the callers already
  // hold, and Swift then treats the call as invoking that value.
  private func flutterError(_ code: String, _ cf: CFError?) -> FlutterError {
    FlutterError(code: code, message: cf.map { String(describing: $0) } ?? code, details: nil)
  }

  private func codeForStatus(_ status: OSStatus) -> String {
    switch status {
    case errSecUserCanceled:
      return "cancelled"
    case errSecItemNotFound:
      return "invalidated"
    // An interrupted or refused prompt (app in the background, locked
    // device) is "failed": trying again later can succeed.
    default:
      return "failed"
    }
  }

  private func codeForError(_ error: CFError) -> String {
    let ns = error as Error as NSError
    if ns.domain == LAError.errorDomain, let code = LAError.Code(rawValue: ns.code) {
      switch code {
      case .userCancel, .appCancel, .systemCancel, .userFallback:
        return "cancelled"
      // Biometry not ready at prompt time, an invalidated context, lockout
      // and a failed match are all "failed": the prompt did not complete.
      default:
        return "failed"
      }
    }
    return codeForStatus(OSStatus(ns.code))
  }
}
