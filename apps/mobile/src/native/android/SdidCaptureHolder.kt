package com.sdid.authenticator.facecapture

import java.util.Arrays

/**
 * The ONE in-memory holder for a captured frame (CONTRACT.md §4: "the image
 * bytes exist in one buffer, in memory"). `SdidFaceCaptureActivity` writes
 * here on a successful capture; `SdidFaceCaptureModule.capture()` reads it
 * once the Activity finishes; `release()` zeroes it. Nothing else in this
 * package may hold a second reference to the byte array.
 */
object SdidCaptureHolder {
  data class Pending(val bytes: ByteArray, val verdict: LivenessVerdict)

  @Volatile
  var pending: Pending? = null

  /**
   * `Arrays.fill`, not a new `ByteArray(0)` assignment — CONTRACT.md §4 is
   * explicit that the buffer itself must be zeroed, not just dereferenced,
   * since the GC's timing for the old array is not something this module
   * controls.
   */
  fun release() {
    pending?.let { Arrays.fill(it.bytes, 0) }
    pending = null
  }
}
