package com.sdid.authenticator.facecapture

// Package name is a placeholder — see ../android/README.md.

import android.app.Activity
import android.content.Intent
import com.facebook.react.bridge.ActivityEventListener
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.WritableMap
import java.util.Base64

/**
 * `SdidFaceCapture` — CONTRACT.md §4. Written against
 * `SdidFaceCaptureNativeModule` in `../contract.ts`; never compiled or run —
 * see ../android/README.md for exactly what's missing before it can be.
 *
 * This module itself never touches a camera frame — it only launches
 * `SdidFaceCaptureActivity` and reads back what that Activity left in
 * `SdidCaptureHolder`. Base64-encoding the bytes for the bridge (`capture`'s
 * return value) is the one unavoidable copy CONTRACT.md §4 already documents
 * as a known, accepted limitation: once it crosses as a JS string it cannot
 * be zeroed. The NATIVE copy in `SdidCaptureHolder` is what `release()`
 * actually zeroes.
 */
class SdidFaceCaptureModule(
  private val reactContext: ReactApplicationContext,
) : ReactContextBaseJavaModule(reactContext), ActivityEventListener {

  private var pendingPromise: Promise? = null

  private companion object {
    const val REQUEST_CODE = 9101
  }

  init {
    reactContext.addActivityEventListener(this)
  }

  override fun getName(): String = "SdidFaceCapture"

  @ReactMethod
  fun capture(instruction: String, cancelLabel: String, promise: Promise) {
    val activity = reactContext.currentActivity
    if (activity == null) {
      reject(promise, "E_CAPTURE_UNAVAILABLE", "no current Activity to launch the capture screen from")
      return
    }
    if (pendingPromise != null) {
      // Two concurrent capture() calls would race on the single
      // `pendingPromise` slot and on `SdidCaptureHolder` — refuse rather
      // than silently resolving the wrong Promise with the wrong frame.
      reject(promise, "E_CAPTURE_UNAVAILABLE", "a capture is already in progress")
      return
    }
    pendingPromise = promise

    val intent = Intent(activity, SdidFaceCaptureActivity::class.java).apply {
      putExtra(SdidFaceCaptureActivity.EXTRA_INSTRUCTION, instruction)
      putExtra(SdidFaceCaptureActivity.EXTRA_CANCEL_LABEL, cancelLabel)
    }
    activity.startActivityForResult(intent, REQUEST_CODE)
  }

  override fun onActivityResult(activity: Activity, requestCode: Int, resultCode: Int, data: Intent?) {
    if (requestCode != REQUEST_CODE) return
    val promise = pendingPromise ?: return
    pendingPromise = null

    when (resultCode) {
      Activity.RESULT_OK -> {
        val captured = SdidCaptureHolder.pending
        if (captured == null) {
          reject(promise, "E_CAPTURE_UNAVAILABLE", "Activity reported success with no captured frame")
          return
        }
        val result: WritableMap = Arguments.createMap().apply {
          putString("data", Base64.getEncoder().encodeToString(captured.bytes))
          putString("livenessMethod", captured.verdict.method)
          putDouble("livenessScore", captured.verdict.score)
        }
        promise.resolve(result)
      }
      Activity.RESULT_CANCELED -> reject(promise, "E_CAPTURE_CANCELLED", "citizen cancelled the capture")
      else -> {
        val code = data?.getStringExtra(SdidFaceCaptureActivity.RESULT_ERROR_CODE) ?: "E_CAPTURE_UNAVAILABLE"
        val detail = data?.getStringExtra(SdidFaceCaptureActivity.RESULT_ERROR_DETAIL) ?: "unknown capture failure"
        reject(promise, code, detail)
      }
    }
  }

  override fun onNewIntent(intent: Intent) = Unit

  @ReactMethod
  fun release(promise: Promise) {
    SdidCaptureHolder.release()
    promise.resolve(null)
  }

  private fun reject(promise: Promise, code: String, detail: String) {
    promise.reject(code, detail)
  }
}
