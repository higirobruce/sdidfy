import Foundation
import LocalAuthentication
import UIKit

/// `SdidBiometrics` — CONTRACT.md §3. Written against
/// `SdidBiometricsNativeModule` in `../contract.ts`; never compiled or run —
/// see `../ios/README.md`. Exported to the bridge by `SdidBiometrics.m`.
@objc(SdidBiometrics)
class SdidBiometrics: NSObject {

  @objc static func requiresMainQueueSetup() -> Bool { false }

  // MARK: capabilities

  @objc(capabilities:reject:)
  func capabilities(
    _ resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    let context = LAContext()
    var evalError: NSError?
    let canStrong = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &evalError)

    var available = canStrong
    var enrolled = canStrong
    // Every biometric LAContext offers (Face ID, Touch ID) is class-3/strong
    // — iOS has no class-2-only biometric hardware, unlike Android.
    var strong = canStrong

    if !canStrong, let laError = evalError as? LAError {
      switch laError.code {
      case .biometryNotEnrolled:
        // Hardware exists and is strong; nothing is enrolled yet (CONTRACT.md
        // §3 distinguishes this from "no hardware" explicitly).
        available = true
        enrolled = false
        strong = true
      default:
        // .biometryNotAvailable, .biometryLockout, or anything else: this
        // capability probe has no separate "temporarily locked out" facet in
        // `BiometricCapabilities`, so it is reported the same as "not
        // available right now" — the TS layer re-probes on the next screen
        // visit rather than caching this.
        available = false
        enrolled = false
        strong = false
      }
    }

    var kinds: [String] = []
    if available {
      switch context.biometryType {
      case .faceID: kinds = ["face"]
      case .touchID: kinds = ["fingerprint"]
      default: break
      }
    }

    resolve([
      "available": available,
      "enrolled": enrolled,
      "strong": strong,
      "kinds": kinds,
    ] as [String: Any])
  }

  // MARK: confirm

  /// Presentation-only (CONTRACT.md §3 / `contract.ts`'s own doc comment): a
  /// fresh `LAContext` evaluates the policy directly, with no `SecKey`
  /// involved anywhere — nothing here authorises a signature. Compare
  /// `SdidKeyStore.sign`, which binds the biometric evaluation to a key
  /// operation via `kSecUseAuthenticationContext` instead of calling
  /// `evaluatePolicy` itself.
  @objc(confirm:subtitle:cancelLabel:resolve:reject:)
  func confirm(
    _ title: String,
    subtitle: String,
    cancelLabel: String,
    resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    let context = LAContext()
    context.localizedCancelTitle = cancelLabel
    let reason = subtitle.isEmpty ? title : subtitle

    context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, _ in
      // Any failure — cancel, lockout, exhausted retries — resolves `false`
      // rather than rejecting: `confirm()` has exactly one meaningful
      // negative outcome for the caller ("not confirmed"), and the contract
      // says a citizen dismissing the prompt is not an error condition.
      resolve(success)
    }
  }

  // MARK: isScreenCompromised

  /// Unlike the Android side, this needs no companion wiring: `isCaptured`
  /// is a live property, accurate at the moment it's read, not a
  /// last-touch-event snapshot — see ../android/README.md for why Android's
  /// answer is structurally different (05 §9).
  @objc(isScreenCompromised:reject:)
  func isScreenCompromised(
    _ resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    DispatchQueue.main.async {
      resolve(UIScreen.main.isCaptured)
    }
  }
}
