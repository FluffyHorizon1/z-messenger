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
/// `seal` builds the replacement key under `pendingTag` and only then
/// retires the previous key, after that new key has decrypted the secret it
/// just sealed. Cancelling the prompt leaves the previous key in place.
/// The prompt itself runs on `workQueue`, not the main thread; the method
/// result is delivered back on the main thread.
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
  /// Staging tag for a key that has not yet replaced [tag]. `open` also
  /// accepts it, so a confirmed key whose rename did not finish still works.
  private static let pendingTag = Data("z_bio_passkey_v2.pending".utf8)
  private static let algorithm = SecKeyAlgorithm.eciesEncryptionCofactorVariableIVX963SHA256AESGCM

  private var channel: FlutterMethodChannel?
  /// Serial so a prompt, a rename and `forget` cannot interleave.
  private let workQueue = DispatchQueue(label: "com.zmessenger.biokey", qos: .userInitiated)

  func attach(messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: BioKey.channelName, binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      guard let self else {
        result(FlutterError(code: "failed", message: "released", details: nil))
        return
      }
      switch call.method {
      case "seal", "open", "forget":
        self.runOffMain(call, result: result)
      default:
        self.runOnMain(call, result: result)
      }
    }
    self.channel = channel
  }

  /// `available` does not show a prompt.
  private func runOnMain(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    if Thread.isMainThread {
      handle(call, result: result)
    } else {
      DispatchQueue.main.async {
        self.handle(call, result: result)
      }
    }
  }

  /// Keychain calls that can present the biometric UI. Flutter requires the
  /// result on the platform thread.
  private func runOffMain(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    workQueue.async {
      self.handle(call, result: { value in
        DispatchQueue.main.async {
          result(value)
        }
      })
    }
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
    // A leftover staging key is not the enrolled key when the live tag
    // exists. When the live tag does not, the pending key IS the enrolled
    // one (its rename never finished) and must not be deleted to make room.
    if keyExists(BioKey.tag) {
      deleteKey(BioKey.pendingTag)
    } else if keyExists(BioKey.pendingTag)
      && retag(from: BioKey.pendingTag, to: BioKey.tag) != errSecSuccess
    {
      result(FlutterError(
        code: "failed",
        message: "could not replace the existing key",
        details: nil))
      return
    }
    var error: Unmanaged<CFError>?
    guard let access = accessControl(),
      let privateKey = SecKeyCreateRandomKey(
        keyAttributes(access: access, tag: BioKey.pendingTag), &error),
      let publicKey = SecKeyCopyPublicKey(privateKey),
      SecKeyIsAlgorithmSupported(publicKey, .encrypt, BioKey.algorithm)
    else {
      deleteKey(BioKey.pendingTag)
      result(flutterError("unavailable", error?.takeRetainedValue()))
      return
    }
    error = nil
    guard let ct = SecKeyCreateEncryptedData(
      publicKey, BioKey.algorithm, secret as CFData, &error) as Data?
    else {
      deleteKey(BioKey.pendingTag)
      result(flutterError("unavailable", error?.takeRetainedValue()))
      return
    }
    // The public-key encrypt does not prompt. Decrypting once does, so seal
    // does not succeed unless the person who turned the feature on was there
    // — the same rule as Android's prompt-on-seal. A cancel deletes only the
    // key just created; the previous one is still the enrolled key.
    switch decrypt(ct, reason: "Confirm to enable biometric unlock", tag: BioKey.pendingTag) {
    case .success(let clear) where clear == secret:
      guard promotePendingKey() else {
        deleteKey(BioKey.pendingTag)
        result(FlutterError(code: "failed", message: "could not keep the new key", details: nil))
        return
      }
      result([
        "iv": FlutterStandardTypedData(bytes: Data(repeating: 0, count: 12)),
        "ct": FlutterStandardTypedData(bytes: ct),
      ])
    case .success(_):
      deleteKey(BioKey.pendingTag)
      result(FlutterError(code: "failed", message: "seal did not round-trip", details: nil))
    case .failure(let code, let message):
      deleteKey(BioKey.pendingTag)
      // The key exists by now, so the confirming prompt not completing is
      // "failed" (or "cancelled"), never "unavailable": that code is kept
      // for a Secure Enclave key that could not be made at all.
      let reported = code == "unavailable" ? "failed" : code
      result(FlutterError(code: reported, message: message, details: nil))
    }
  }

  private func open(_ ct: Data, result: @escaping FlutterResult) {
    switch decrypt(ct, reason: "Unlock Z", tag: nil) {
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

  /// [tag] nil looks up the enrolled key: the live tag, then a confirmed
  /// key still sitting on `pendingTag`. An explicit tag is the seal
  /// round-trip and must not retire the previous key. A live key that
  /// exists but could not be copied (the prompt was cancelled) is not
  /// treated as missing, and a leftover pending key is not used in its place.
  private func decrypt(_ ct: Data, reason: String, tag: Data?) -> Decrypt {
    let context = LAContext()
    context.localizedReason = reason
    context.localizedCancelTitle = "Cancel"
    context.touchIDAuthenticationAllowableReuseDuration = 0
    let privateKey: SecKey
    var repairPending = false
    if let tag {
      let copied = copyKey(tag, context: context)
      guard let key = copied.key else {
        return copyFailure(copied.status)
      }
      privateKey = key
    } else {
      let live = copyKey(BioKey.tag, context: context)
      if let key = live.key {
        privateKey = key
      } else if live.status == errSecItemNotFound {
        let pending = copyKey(BioKey.pendingTag, context: context)
        guard let key = pending.key else {
          return copyFailure(pending.status)
        }
        privateKey = key
        repairPending = true
      } else {
        return copyFailure(live.status)
      }
    }
    var error: Unmanaged<CFError>?
    guard let clear = SecKeyCreateDecryptedData(
      privateKey, BioKey.algorithm, ct as CFData, &error) as Data?
    else {
      let cf = error?.takeRetainedValue()
      let code = cf.map(codeForError) ?? "failed"
      return .failure(code, cf.map { String(describing: $0) } ?? "decrypt failed")
    }
    if repairPending {
      _ = promotePendingKey()
    }
    return .success(clear)
  }

  /// The new key is confirmed. Move it onto the live tag. The previous key
  /// is deleted only when its tag is what blocks that rename, which is after
  /// the round-trip. Any other failure leaves the previous key in place.
  private func promotePendingKey() -> Bool {
    let first = retag(from: BioKey.pendingTag, to: BioKey.tag)
    if first == errSecSuccess { return true }
    if first == errSecDuplicateItem {
      deleteKey(BioKey.tag)
      if retag(from: BioKey.pendingTag, to: BioKey.tag) == errSecSuccess {
        return true
      }
      return keyExists(BioKey.pendingTag)
    }
    return keyExists(BioKey.pendingTag) && !keyExists(BioKey.tag)
  }

  private func retag(from source: Data, to dest: Data) -> OSStatus {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: source,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail,
    ]
    let attrs: [String: Any] = [
      kSecAttrApplicationTag as String: dest,
    ]
    return SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
  }

  private func forget() {
    deleteKey(BioKey.tag)
    deleteKey(BioKey.pendingTag)
  }

  private func deleteKey(_ tag: Data) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
    ]
    SecItemDelete(query as CFDictionary)
  }

  /// Presence only. `kSecUseAuthenticationUIFail` keeps this from presenting
  /// a prompt; a key that exists but needs the user answers
  /// `errSecInteractionNotAllowed`, not "missing".
  private func keyExists(_ tag: Data) -> Bool {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail,
    ]
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    return status == errSecSuccess || status == errSecInteractionNotAllowed
  }

  private func copyKey(_ tag: Data, context: LAContext) -> (key: SecKey?, status: OSStatus) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
      kSecUseAuthenticationContext as String: context,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status != errSecSuccess { return (nil, status) }
    guard let raw = item, CFGetTypeID(raw) == SecKeyGetTypeID() else {
      return (nil, errSecItemNotFound)
    }
    return (raw as! SecKey, errSecSuccess)
  }

  private func copyFailure(_ status: OSStatus) -> Decrypt {
    if status == errSecItemNotFound {
      return .failure("invalidated", "no key")
    }
    return .failure(codeForStatus(status), "SecItemCopyMatching \(status)")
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

  private func keyAttributes(access: SecAccessControl, tag: Data) -> CFDictionary {
    let privateAttrs: [String: Any] = [
      kSecAttrIsPermanent as String: true,
      kSecAttrApplicationTag as String: tag,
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
