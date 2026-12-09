import Flutter
import Foundation
import LocalAuthentication
import Security

/// Clé P-256 non exportable dans la Secure Enclave.
///
/// Chaque appel à `SecKeyCreateSignature` est soumis à l'ACL
/// `.biometryCurrentSet` : Face ID est demandé par le système, et la clé
/// devient invalide si l'utilisateur ré-enrôle ses biométries. Il n'existe
/// aucun chemin vers une clé logicielle dans ce fichier.
final class SecureKeyPlugin: NSObject {
  private static let channelName = "io.linuxmobileunlock/secure_key"
  private static let keyTag = "io.linuxmobileunlock.lmu.secure-enclave-key"
    .data(using: .utf8)!

  static func register(with messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: messenger
    )
    let instance = SecureKeyPlugin()
    channel.setMethodCallHandler { call, result in
      instance.handle(call, result: result)
    }
  }

  private func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "hasKey":
      result(loadPrivateKey() != nil)
    case "generateKey":
      generateKey(result: result)
    case "publicKey":
      publicKey(result: result)
    case "sign":
      sign(call, result: result)
    case "deleteKey":
      deleteKey(result: result)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func generateKey(result: @escaping FlutterResult) {
    if let existing = loadPrivateKey() {
      result(exportPublicKey(existing))
      return
    }

    var accessError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
      nil,
      // L'accès biométrique exige un code d'accès défini sur l'appareil ;
      // cette accessibilité est la plus restrictive et survit seulement sur
      // cet iPhone.
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
      [.privateKeyUsage, .biometryCurrentSet],
      &accessError
    ) else {
      result(
        FlutterError(
          code: "biometry_unavailable",
          message: errorMessage(accessError),
          details: nil
        )
      )
      return
    }

    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: Self.keyTag,
        kSecAttrAccessControl as String: access,
      ],
    ]

    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
      result(
        FlutterError(
          code: "secure_enclave_unavailable",
          message: errorMessage(error),
          details: nil
        )
      )
      return
    }
    result(exportPublicKey(key))
  }

  private func publicKey(result: @escaping FlutterResult) {
    guard let key = loadPrivateKey() else {
      result(nil)
      return
    }
    result(exportPublicKey(key))
  }

  private func sign(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard
      let arguments = call.arguments as? [String: Any],
      let typed = arguments["transcript"] as? FlutterStandardTypedData
    else {
      result(
        FlutterError(
          code: "invalid_arguments",
          message: "Transcript absent ou invalide.",
          details: nil
        )
      )
      return
    }
    guard let key = loadPrivateKey() else {
      result(
        FlutterError(
          code: "no_key",
          message: "Aucune clé Secure Enclave. Créez d'abord l'identité.",
          details: nil
        )
      )
      return
    }
    let algorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256
    guard SecKeyIsAlgorithmSupported(key, .sign, algorithm) else {
      result(
        FlutterError(
          code: "algorithm_unsupported",
          message: "ECDSA P-256/SHA-256 n'est pas supporté par cette clé.",
          details: nil
        )
      )
      return
    }

    // Face ID peut durer plusieurs secondes. Ne pas bloquer le thread
    // principal de Flutter pendant l'invocation de la Secure Enclave ; le
    // résultat est renvoyé explicitement sur la file principale.
    let transcriptData = typed.data
    DispatchQueue.global(qos: .userInitiated).async {
      var error: Unmanaged<CFError>?
      let signature = SecKeyCreateSignature(
        key,
        algorithm,
        transcriptData as CFData,
        &error
      )
      DispatchQueue.main.async {
        guard let signature else {
          let nsError = error?.takeRetainedValue() as Error?
          result(
            FlutterError(
              code: Self.biometricFailureCode(nsError),
              message: nsError?.localizedDescription ?? "Signature refusée.",
              details: nil
            )
          )
          return
        }
        result((signature as Data).base64EncodedString()
          .replacingOccurrences(of: "+", with: "-")
          .replacingOccurrences(of: "/", with: "_")
          .replacingOccurrences(of: "=", with: ""))
      }
    }
  }

  private func deleteKey(result: @escaping FlutterResult) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: Self.keyTag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
    ]
    let status = SecItemDelete(query as CFDictionary)
    if status == errSecSuccess || status == errSecItemNotFound {
      result(nil)
    } else {
      result(
        FlutterError(
          code: "delete_failed",
          message: "Suppression de la clé refusée (OSStatus \(status)).",
          details: nil
        )
      )
    }
  }

  private func loadPrivateKey() -> SecKey? {
    // Le filtre sur le jeton Secure Enclave est volontaire : une clé
    // logicielle portant le même tag ne doit jamais être acceptée comme
    // identité du téléphone. Il n'existe aucun repli logiciel.
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: Self.keyTag,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecReturnRef as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let item else {
      return nil
    }
    // SecKey est un type Core Foundation : un downcast conditionnel est
    // toujours vrai pour le compilateur. Le type ID est vérifié explicitement.
    guard CFGetTypeID(item) == SecKeyGetTypeID() else {
      return nil
    }
    return (item as! SecKey)
  }

  private func exportPublicKey(_ privateKey: SecKey) -> String? {
    guard let publicKey = SecKeyCopyPublicKey(privateKey) else { return nil }
    var error: Unmanaged<CFError>?
    guard let raw = SecKeyCopyExternalRepresentation(publicKey, &error) else {
      return nil
    }
    let data = raw as Data
    return data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  private static func biometricFailureCode(_ error: Error?) -> String {
    guard let error = error as NSError? else { return "signature_failed" }
    if error.domain == NSOSStatusErrorDomain && error.code == Int(errSecUserCanceled) {
      return "biometry_cancelled"
    }
    // LocalAuthentication peut rapporter l'annulation dans son propre domaine.
    if error.domain == "com.apple.LocalAuthentication",
      let code = LAError.Code(rawValue: error.code),
      code == .userCancel || code == .appCancel || code == .systemCancel
    {
      return "biometry_cancelled"
    }
    return "signature_failed"
  }

  private func errorMessage(_ error: Unmanaged<CFError>?) -> String {
    guard let error = error?.takeRetainedValue() as Error? else {
      return "Opération Security refusée."
    }
    return error.localizedDescription
  }
}
