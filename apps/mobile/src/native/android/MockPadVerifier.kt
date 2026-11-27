package com.sdid.authenticator.facecapture

import com.sdid.authenticator.BuildConfig

/**
 * **TEST-ONLY. Never a substitute for a real PAD/liveness SDK.**
 *
 * `NotConfiguredPadVerifier` (see `PadVerifier.kt`) is the real, honest
 * default: it throws, because no vendor decision has been made yet
 * (CONTRACT.md §4, still **OPEN**). This class exists only so a developer
 * with a physical device and no PAD SDK can exercise the rest of the
 * enrolment flow — camera session, memory discipline, the broker round-trip
 * — end to end, the same way the broker's own `ATTESTATION_MODE=mock` lets
 * enrolment be tested without real Play Integrity/App Attest.
 *
 * It is fixed to a single canned verdict rather than doing any real image
 * analysis: pretending to check liveness while not actually doing so would
 * be worse than plainly not checking it at all.
 *
 * `SdidFaceCaptureActivity` only ever calls this when
 * `PadVerifierConfig.ENABLE_MOCK_LIVENESS` is true, which is wired to a
 * Gradle property that **defaults to false** — see ../android/README.md.
 * There is deliberately no way to flip it from JS/TS: a citizen-facing build
 * must never be able to toggle its own liveness check off.
 */
object MockPadVerifier : PadVerifier {
  override fun verify(frameJpeg: ByteArray): LivenessVerdict =
    LivenessVerdict(method = "mock-manual-capture-TEST-ONLY", score = 0.99)
}

/**
 * Whether `SdidFaceCaptureActivity` may use `MockPadVerifier` instead of
 * `NotConfiguredPadVerifier`. Backed by a Gradle `buildConfigField` (see
 * ../android/README.md for how to set it), not a runtime toggle — flipping
 * it requires rebuilding the app, not calling a native method.
 */
object PadVerifierConfig {
  // A resolved BuildConfig constant, not a runtime lookup — if the
  // buildConfigField in ../android/README.md §6's Gradle wiring is ever
  // removed, this fails to compile rather than silently defaulting at
  // runtime, which is the safer failure mode for a flag that gates a
  // security-relevant check.
  val enableMockLiveness: Boolean get() = BuildConfig.ENABLE_MOCK_LIVENESS
}
