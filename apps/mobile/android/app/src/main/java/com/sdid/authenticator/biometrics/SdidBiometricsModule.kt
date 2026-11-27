package com.sdid.authenticator.biometrics

// Package name is a placeholder — see ../android/README.md, same rule as
// the other modules in this directory.

import android.content.pm.PackageManager
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.WritableMap
import java.util.concurrent.Executor

/**
 * `SdidBiometrics` — CONTRACT.md §3. Written against
 * `SdidBiometricsNativeModule` in `../contract.ts`; never compiled or run —
 * see ../android/README.md for exactly what's missing before it can be.
 *
 * NOT wired into any generated Gradle project. See ../android/README.md.
 */
class SdidBiometricsModule(
  private val reactContext: ReactApplicationContext,
) : ReactContextBaseJavaModule(reactContext) {

  override fun getName(): String = "SdidBiometrics"

  // ── capabilities ──────────────────────────────────────────────────────────

  @ReactMethod
  fun capabilities(promise: Promise) {
    val biometricManager = BiometricManager.from(reactContext)
    val strongStatus = biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)

    // CONTRACT.md §3's exact mapping for BIOMETRIC_STRONG, plus a WEAK-only
    // fallback so `available`/`enrolled` are still accurate on a device that
    // only has class-2 hardware — `strong` stays false there either way,
    // since only strong biometry may gate the signing key (05 §3).
    val (available, enrolled, strong) = when (strongStatus) {
      BiometricManager.BIOMETRIC_SUCCESS -> Triple(true, true, true)
      BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Triple(true, false, true)
      else -> {
        val weakStatus = biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK)
        when (weakStatus) {
          BiometricManager.BIOMETRIC_SUCCESS -> Triple(true, true, false)
          BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Triple(true, false, false)
          else -> Triple(false, false, false)
        }
      }
    }

    // Known limitation, stated plainly rather than guessed: Android has no
    // generic, cross-OEM public API for "which kinds of biometric are
    // enrolled" the way iOS's `LAContext.biometryType` does.
    // `FEATURE_FINGERPRINT` is the one stable PackageManager signal; face/iris
    // unlock exist on many devices but are vendor-specific and not reliably
    // queryable here, so this under-reports rather than guesses. `kinds` is
    // documentation-only in the TS layer (05 §3 gates only on `strong`), so
    // under-reporting here does not weaken any security check.
    val kinds = mutableListOf<String>()
    if (available && reactContext.packageManager.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)) {
      kinds.add("fingerprint")
    }

    val result: WritableMap = Arguments.createMap().apply {
      putBoolean("available", available)
      putBoolean("enrolled", enrolled)
      putBoolean("strong", strong)
      putArray("kinds", Arguments.fromList(kinds))
    }
    promise.resolve(result)
  }

  // ── confirm ───────────────────────────────────────────────────────────────

  /**
   * Presentation-only (CONTRACT.md §3 / `contract.ts`'s own doc comment):
   * no `CryptoObject` is involved, unlike `SdidKeyStore.sign`. A `true`
   * result is a UI fact, never a trust fact — nothing here authorises a
   * signature.
   */
  @ReactMethod
  fun confirm(title: String, subtitle: String, cancelLabel: String, promise: Promise) {
    val activity = reactContext.currentActivity as? FragmentActivity
    if (activity == null) {
      reject(promise, "E_KEYSTORE", "no FragmentActivity available to host the prompt")
      return
    }

    val promptInfoBuilder = BiometricPrompt.PromptInfo.Builder()
      .setTitle(title)
      .setNegativeButtonText(cancelLabel)
      .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
    if (subtitle.isNotEmpty()) {
      promptInfoBuilder.setSubtitle(subtitle)
    }

    val mainExecutor: Executor = ContextCompat.getMainExecutor(reactContext)
    val callback = object : BiometricPrompt.AuthenticationCallback() {
      override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
        promise.resolve(true)
      }

      override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
        when (errorCode) {
          BiometricPrompt.ERROR_USER_CANCELED,
          BiometricPrompt.ERROR_NEGATIVE_BUTTON,
          BiometricPrompt.ERROR_CANCELED,
          -> promise.resolve(false)
          else -> reject(promise, "E_BIOMETRIC_FAILED", "onAuthenticationError($errorCode): $errString")
        }
      }

      // One failed attempt must not fail the whole confirm() — the platform
      // itself keeps the prompt open for a retry.
      override fun onAuthenticationFailed() = Unit
    }

    activity.runOnUiThread {
      BiometricPrompt(activity, mainExecutor, callback).authenticate(promptInfoBuilder.build())
    }
  }

  // ── isScreenCompromised ───────────────────────────────────────────────────

  /**
   * Reads the last-touch obscured flags `MainActivity.dispatchTouchEvent`
   * must record into `SdidScreenGuard` (see ../android/README.md) — there is
   * no separate Android API to poll this on demand. This is therefore
   * best-effort and can lag reality (an overlay that appears between two
   * touches reads as `false` until the next touch), which matches CONTRACT.md
   * §3's rule: where the platform can't tell for certain, return `false`
   * rather than fabricate `true`. `FLAG_SECURE` on the approval screen is the
   * actual defence; this is a surfaced warning on top of it.
   */
  @ReactMethod
  fun isScreenCompromised(promise: Promise) {
    promise.resolve(SdidScreenGuard.lastTouchObscured)
  }

  private fun reject(promise: Promise, code: String, detail: String) {
    promise.reject(code, detail)
  }
}
