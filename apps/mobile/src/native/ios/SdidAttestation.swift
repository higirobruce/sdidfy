import CryptoKit
import DeviceCheck
import Foundation
import Security

/// `SdidAttestation` — CONTRACT.md §2.2/§2.3. Written against
/// `SdidAttestationNativeModule` in `../contract.ts`; never compiled or run —
/// see `../ios/README.md` for exactly what's missing before it can be.
/// Exported to the bridge by `SdidAttestation.m`.
@objc(SdidAttestation)
class SdidAttestation: NSObject {

  private static let coordinateLength = 32

  @objc static func requiresMainQueueSetup() -> Bool { false }

  // MARK: attest

  /// The App Attest key generated here and the enrolled SIGNING key from
  /// `SdidKeyStore` (§1.2) are deliberately DIFFERENT keys — an App Attest
  /// key can only produce assertions/attestations, never sign an arbitrary
  /// login challenge, and can't be biometry-gated the way §1.2 requires. The
  /// binding between "this attestation" and "that signing key" travels
  /// through `clientData` instead (CONTRACT.md §2.2):
  ///
  ///   clientData     = utf8(nonce) ‖ rawPoint(devicePublicKeyJwk)
  ///   clientDataHash = SHA256(clientData)
  ///
  /// where `rawPoint` is the ENROLLED SIGNING key's point, not the App
  /// Attest key's — getting this backwards is the exact bug already found
  /// and fixed once in this design (commit db8fa4d): it compiles, it runs,
  /// and every enrolment fails `nonce_mismatch` with nothing else to go on.
  @objc(attest:keyAlias:resolve:reject:)
  func attest(
    _ nonce: String,
    keyAlias: String,
    resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    let service = DCAppAttestService.shared
    guard service.isSupported else {
      // No Secure Enclave / no App Attest support — true on every simulator
      // and some older devices. CONTRACT.md ground rule: fail closed, never
      // degrade silently to an unattested enrolment.
      reject("E_ATTESTATION_UNAVAILABLE", "DCAppAttestService.isSupported is false", nil)
      return
    }

    guard let nonceData = nonce.data(using: .utf8) else {
      reject("E_ATTESTATION_UNAVAILABLE", "nonce is not valid UTF-8", nil)
      return
    }
    guard let rawPoint = Self.rawPointForEnrolledKey(alias: keyAlias) else {
      reject("E_KEY_NOT_FOUND", "no enrolled signing key for \(keyAlias) to bind clientData to", nil)
      return
    }

    var clientData = nonceData
    clientData.append(rawPoint)
    let clientDataHash = Data(SHA256.hash(data: clientData))

    // Fresh nonce, fresh key, every attempt (CONTRACT.md §2.3): this module
    // never persists or reuses a keyId across calls, including retries after
    // a failure — a new one is generated and attested every time attest()
    // is invoked.
    service.generateKey { keyId, error in
      guard let keyId = keyId, error == nil else {
        reject(
          "E_ATTESTATION_UNAVAILABLE",
          "generateKey failed: \(error?.localizedDescription ?? "unknown")",
          nil
        )
        return
      }
      service.attestKey(keyId, clientDataHash: clientDataHash) { attestationObject, attestError in
        guard let attestationObject = attestationObject, attestError == nil else {
          reject(
            "E_ATTESTATION_UNAVAILABLE",
            "attestKey failed: \(attestError?.localizedDescription ?? "unknown")",
            nil
          )
          return
        }
        resolve([
          "platform": "ios",
          "token": attestationObject.base64EncodedString(),
          // No "keyAttestation" field — on iOS the CBOR object above IS the
          // key attestation (CONTRACT.md §2.2 step 3).
        ] as [String: Any])
      }
    }
  }

  // MARK: - shared helpers

  /// Uncompressed SEC1 point `0x04 ‖ X(32) ‖ Y(32)` of the ENROLLED SIGNING
  /// key from `SdidKeyStore` (§1.2) — looked up by the same Keychain query
  /// `SdidKeyStore.copyPrivateKey` uses, then the public half is derived from
  /// it. Duplicated rather than shared across the two bridge classes;
  /// identical logic to `SdidKeyStore.rawCoordinates`, so a fix found in one
  /// is worth checking in the other.
  private static func rawPointForEnrolledKey(alias: String) -> Data? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: Data(alias.utf8),
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecReturnRef as String: true,
    ]
    var item: CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
    // SecItemCopyMatching with kSecClassKey + kSecReturnRef always returns a
    // SecKey for this query shape — see SdidKeyStore.copyPrivateKey, which
    // this mirrors.
    let privateKey = item as! SecKey
    guard let publicKey = SecKeyCopyPublicKey(privateKey) else { return nil }
    var error: Unmanaged<CFError>?
    guard let data = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else { return nil }
    guard data.count == 1 + 2 * coordinateLength, data.first == 0x04 else { return nil }
    return data
  }
}
