package com.sdid.authenticator.biometrics

/**
 * Shared holder for the approval screen's last-touch obscured flags
 * (CONTRACT.md §3, 05 §9). `MotionEvent.FLAG_WINDOW_IS_OBSCURED`/
 * `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` only exist inside `dispatchTouchEvent`
 * — there is no separate poll-anytime Android API for "is something drawn
 * over me right now" — so the generated `MainActivity` must record them here
 * on every touch (see ../android/README.md) for `SdidBiometricsModule` to
 * read back later. A `Volatile` field, not a lock, is enough: both sides only
 * ever do a single read or a single write of one boolean.
 */
object SdidScreenGuard {
  @Volatile
  var lastTouchObscured: Boolean = false
}
