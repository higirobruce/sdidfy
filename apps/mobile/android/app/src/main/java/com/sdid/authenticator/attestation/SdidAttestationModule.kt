package com.sdid.authenticator.attestation

// Package name is a placeholder — see ../android/README.md. Rename to match
// whatever `android.package` ends up in app.json, same rule as
// SdidKeyStoreModule.kt.

import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.WritableMap
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenProvider
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import java.security.KeyStore
import java.util.Base64

/**
 * `SdidAttestation` — CONTRACT.md §2.1/§2.3. Written against
 * `SdidAttestationNativeModule` in `../contract.ts`; never compiled or run —
 * see ../android/README.md for exactly what's missing before it can be.
 *
 * NOT wired into any generated Gradle project. See ../android/README.md.
 */
class SdidAttestationModule(
  private val reactContext: ReactApplicationContext,
) : ReactContextBaseJavaModule(reactContext) {

  override fun getName(): String = "SdidAttestation"

  private companion object {
    const val KEYSTORE_PROVIDER = "AndroidKeyStore"

    /**
     * Google Cloud project number linked to the Play Console app listing.
     * **OPEN — placeholder.** CONTRACT.md §2.1 already documents that the
     * broker's decoder is a declared, throwing seam pending a GoR Play
     * Console service account (runbook §10); this constant is the mirror
     * gap on the device side. Requesting a token with project number 0
     * fails fast and loud (Play Integrity rejects it), which is preferable
     * to a value that looks plausible but is wrong — replace it with the
     * real number when that provisioning lands, alongside the broker side.
     */
    const val CLOUD_PROJECT_NUMBER = 0L
  }

  @ReactMethod
  fun attest(nonce: String, keyAlias: String, promise: Promise) {
    val integrityManager = IntegrityManagerFactory.createStandard(reactContext)
    val prepareRequest = PrepareIntegrityTokenRequest.builder()
      .setCloudProjectNumber(CLOUD_PROJECT_NUMBER)
      .build()

    integrityManager.prepareIntegrityToken(prepareRequest)
      .addOnSuccessListener { tokenProvider -> requestToken(tokenProvider, nonce, keyAlias, promise) }
      .addOnFailureListener { e ->
        reject(promise, "E_ATTESTATION_UNAVAILABLE", "prepareIntegrityToken failed: ${e.javaClass.simpleName}: ${e.message}")
      }
  }

  private fun requestToken(
    tokenProvider: StandardIntegrityTokenProvider,
    nonce: String,
    keyAlias: String,
    promise: Promise,
  ) {
    // requestHash is the broker's nonce STRING, unmodified (CONTRACT.md
    // §2.1) — not its UTF-8 bytes, not base64url-decoded. The Play Integrity
    // API itself takes a string here, unlike setAttestationChallenge()
    // on the SdidKeyStore side, which wants bytes — do not conflate the two.
    val tokenRequest = StandardIntegrityTokenRequest.builder()
      .setRequestHash(nonce)
      .build()

    tokenProvider.request(tokenRequest)
      .addOnSuccessListener { response ->
        val result: WritableMap = Arguments.createMap().apply {
          putString("platform", "android")
          // Opaque; forwarded verbatim, the broker decodes it server-side
          // (CONTRACT.md §2.1). Never logged.
          putString("token", response.token())
          readKeyAttestationChain(keyAlias)?.let { putString("keyAttestation", it) }
        }
        promise.resolve(result)
      }
      .addOnFailureListener { e ->
        reject(promise, "E_ATTESTATION_UNAVAILABLE", "StandardIntegrityTokenProvider.request failed: ${e.javaClass.simpleName}: ${e.message}")
      }
  }

  /**
   * Re-reads the certificate chain `SdidKeyStore.generate` already produced
   * for `keyAlias` at key-generation time (CONTRACT.md §1.1) — this module
   * never generates a key itself, it only forwards what AndroidKeyStore is
   * already holding, so the broker can check the Play Integrity verdict and
   * the key attestation together and confirm they name the same key
   * (§2.1's `key_mismatch` check).
   *
   * Returns null, not a rejection, if the alias has no chain: `attest()`
   * still resolves with the Play Integrity token alone in that case, and the
   * broker's own key-mismatch check is what actually has to catch a missing
   * or mismatched chain — this module must not guess or fabricate one.
   */
  private fun readKeyAttestationChain(keyAlias: String): String? = try {
    val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    val chain = ks.getCertificateChain(keyAlias)
    // getCertificateChain is leaf-first per the AndroidKeyStore contract —
    // matches SdidKeyStoreModule.generate()'s own chain, no re-ordering.
    chain?.joinToString(prefix = "[", postfix = "]", separator = ",") { cert ->
      "\"${Base64.getEncoder().encodeToString(cert.encoded)}\""
    }
  } catch (e: Exception) {
    null
  }

  private fun reject(promise: Promise, code: String, detail: String) {
    // `message` is developer-only (CONTRACT.md ground rule 2) — never a
    // citizen-facing string, and never logged with argument values.
    promise.reject(code, detail)
  }
}
