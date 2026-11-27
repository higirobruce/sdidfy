package com.sdid.authenticator.facecapture

/**
 * The liveness/PAD (Presentation Attack Detection) seam CONTRACT.md §4 marks
 * **OPEN** — a vendor/procurement decision (ISO/IEC 30107-3 L2 certification,
 * on-device processing or data residency, an auditable verdict, device
 * coverage, supply-chain review), not something this codebase can pick.
 *
 * `SdidFaceCaptureActivity` calls `verify()` on the one in-memory JPEG frame
 * it captures. Until a real SDK is chosen and wired in here,
 * `NotConfiguredPadVerifier` is the only implementation: it throws rather
 * than fabricate a passing (or failing) liveness verdict — exactly the same
 * "declared, throwing seam" the broker already uses for
 * `play-integrity.decoder.ts` pending Play Console provisioning (CONTRACT.md
 * §2.1). A capture module that silently reported liveness as passed with no
 * real check would be worse than one that plainly does not work yet.
 */
data class LivenessVerdict(
  /** e.g. 'active-blink' — identifies which PAD method produced the score. */
  val method: String,
  /** 0..1 confidence (ISO/IEC 30107-3 L2, T8). */
  val score: Double,
)

class PadNotConfiguredException(message: String) : Exception(message)

interface PadVerifier {
  /** @param frameJpeg the single in-memory JPEG frame; never written to disk. */
  fun verify(frameJpeg: ByteArray): LivenessVerdict
}

object NotConfiguredPadVerifier : PadVerifier {
  override fun verify(frameJpeg: ByteArray): LivenessVerdict {
    throw PadNotConfiguredException(
      "no PAD/liveness SDK is wired in — CONTRACT.md §4 leaves this an open " +
        "vendor decision; see docs/decisions/ once one is made",
    )
  }
}
