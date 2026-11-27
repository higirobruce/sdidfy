import Foundation

/// The liveness/PAD seam CONTRACT.md §4 marks **OPEN** — see the Kotlin
/// `PadVerifier.kt` doc comment for the full rationale (vendor/procurement
/// decision, ISO/IEC 30107-3 L2 certification, on-device/residency,
/// auditable verdict, device coverage, supply-chain review). This file is
/// the iOS mirror of that same seam: `NotConfiguredPadVerifier` throws rather
/// than fabricate a liveness verdict.
struct LivenessVerdict {
  /// e.g. 'active-blink' — identifies which PAD method produced the score.
  let method: String
  /// 0..1 confidence (ISO/IEC 30107-3 L2, T8).
  let score: Double
}

struct PadNotConfiguredError: Error {
  let message: String
}

protocol PadVerifier {
  /// - Parameter frameJpeg: the single in-memory JPEG frame; never written to disk.
  func verify(frameJpeg: Data) throws -> LivenessVerdict
}

struct NotConfiguredPadVerifier: PadVerifier {
  func verify(frameJpeg: Data) throws -> LivenessVerdict {
    throw PadNotConfiguredError(
      message: "no PAD/liveness SDK is wired in — CONTRACT.md §4 leaves this an " +
        "open vendor decision; see docs/decisions/ once one is made"
    )
  }
}
