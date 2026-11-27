import Foundation
import UIKit

/// `SdidFaceCapture` — CONTRACT.md §4. Written against
/// `SdidFaceCaptureNativeModule` in `../contract.ts`; never compiled or run —
/// see `../ios/README.md`. Exported to the bridge by `SdidFaceCapture.m`.
///
/// This class never touches a camera frame directly — it only presents
/// `SdidFaceCaptureViewController` and reads back what that controller left
/// in `SdidCaptureHolder`, exactly mirroring the Android
/// module/Activity/holder split.
@objc(SdidFaceCapture)
class SdidFaceCapture: NSObject {

  @objc static func requiresMainQueueSetup() -> Bool { true }

  private var presentedController: SdidFaceCaptureViewController?

  // MARK: capture

  @objc(capture:cancelLabel:resolve:reject:)
  func capture(
    _ instruction: String,
    cancelLabel: String,
    resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    guard presentedController == nil else {
      // Mirrors the Android module's single-in-flight-capture guard — two
      // concurrent captures would race on `SdidCaptureHolder`.
      reject("E_CAPTURE_UNAVAILABLE", "a capture is already in progress", nil)
      return
    }
    guard let rootViewController = Self.topViewController() else {
      reject("E_CAPTURE_UNAVAILABLE", "no root view controller to present the capture screen from", nil)
      return
    }

    let controller = SdidFaceCaptureViewController(instruction: instruction, cancelLabel: cancelLabel) { [weak self] outcome in
      DispatchQueue.main.async {
        self?.presentedController?.dismiss(animated: true)
        self?.presentedController = nil
        switch outcome {
        case .captured:
          guard let captured = SdidCaptureHolder.pending else {
            reject("E_CAPTURE_UNAVAILABLE", "controller reported success with no captured frame", nil)
            return
          }
          resolve([
            "data": captured.bytes.base64EncodedString(),
            "livenessMethod": captured.verdict.method,
            "livenessScore": captured.verdict.score,
          ] as [String: Any])
        case .cancelled:
          reject("E_CAPTURE_CANCELLED", "citizen cancelled the capture", nil)
        case .failed(let code, let detail):
          reject(code, detail, nil)
        }
      }
    }
    presentedController = controller
    rootViewController.present(controller, animated: true)
  }

  // MARK: release

  @objc(release:reject:)
  func release(
    _ resolve: @escaping RCTPromiseResolveBlock,
    reject: @escaping RCTPromiseRejectBlock
  ) {
    SdidCaptureHolder.release()
    resolve(NSNull())
  }

  // MARK: - shared helpers

  private static func topViewController() -> UIViewController? {
    let keyWindow = UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .flatMap { $0.windows }
      .first { $0.isKeyWindow }
    var top = keyWindow?.rootViewController
    while let presented = top?.presentedViewController {
      top = presented
    }
    return top
  }
}
