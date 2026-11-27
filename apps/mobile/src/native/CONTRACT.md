# Native module contract — what a mobile engineer must implement

> **Status: all four modules have a first Kotlin/Swift implementation** —
> [`android/`](./android/), [`ios/`](./ios/) — written against this contract
> but **never compiled, linked, or run on hardware**; see those directories'
> READMEs for exactly what's missing before that's true. Implementing
> surfaced gaps in this document along the way, fixed in place: §1.1's
> `KeyInfo.getSecurityLevel()` API-level assumption, §1.3's `LAContext` API,
> and §4's liveness trigger, which the PAD SDK itself should own once one is
> chosen — until then both platforms ship a manual capture button as a
> placeholder, not a substitute.
>
> `SdidFaceCapture` (§4) is real camera-session and memory-discipline code,
> but its liveness/PAD verdict is a **declared, throwing seam**
> (`PadVerifier`/`NotConfiguredPadVerifier` on both platforms) — the module
> refuses to fabricate a passing or failing liveness score rather than guess
> at a vendor decision that is still **OPEN**.
>
> Everything below describes native code that must be written, compiled and
> tested on real hardware. It is written as a contract precisely so that the
> TypeScript above it (`src/core`, which *is* tested) can be reviewed and
> trusted independently of the native work.
>
> The one piece of §1 that's pure logic rather than a platform API — the
> DER→raw `r‖s` signature conversion (§1.4) — is verified against 2000+ real
> ECDSA signatures via an independent TypeScript port,
> [`der-signature.spec.ts`](./der-signature.spec.ts), which actually runs
> under `pnpm --filter @sdid/mobile test`. That does not mean the Kotlin or
> Swift transcription of it is correct — only that the algorithm they're
> both transcribing is.
>
> Where a decision is genuinely open, it is marked **OPEN** rather than guessed.

TypeScript declarations for these modules: [`contract.ts`](./contract.ts).
Spec references: `docs/SPEC.md` 05 §3–§5, 06 T1/T2/T3/T5, `docs/runbook.md` §10.

---

## 0. Ground rules for all four modules

| Rule | Why |
|------|-----|
| Arguments and results are JSON-safe primitives; binary crosses as base64 / base64url **strings**, with the encoding named per field | The RN bridge has no binary type; `number[]` is both slow and easy to leak into a log |
| Reject with a stable `code` from `NativeErrorCode`; free text is developer-only | A precise citizen-facing reason tells an attacker which control to defeat (03 §7) |
| Never log arguments or results — not in `NSLog`, `Log.d`, Crashlytics, or a debug build | Nonces, signatures, public keys and samples are all sensitive or fingerprintable (07 §1) |
| No key material, no biometric bytes, and no session token ever enters the JS heap | Anything in the JS heap is in the crash dump, the debugger, and any RN devtools attached |
| Every module compiles for both a real device and a simulator, but **must refuse to produce trust-bearing output on a simulator** | T3: a simulator has no secure element; a module that silently degrades hides that |

---

## 1. `SdidKeyStore` — the device key (05 §3, T1/T2/T3)

The trust chain reduces to this module. If it is wrong, nothing above it can
compensate.

### 1.1 Android (Kotlin) — generation

`KeyPairGenerator.getInstance("EC", "AndroidKeyStore")` with a
`KeyGenParameterSpec.Builder(alias, PURPOSE_SIGN)` carrying, all of them
required:

```
.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
.setDigests(KeyProperties.DIGEST_SHA256)
.setUserAuthenticationRequired(true)
.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)   // API 30+
.setInvalidatedByBiometricEnrollment(true)
.setAttestationChallenge(nonce.toByteArray(Charsets.UTF_8))
.setIsStrongBoxBacked(true)          // retry without it on StrongBoxUnavailableException
```

- **`setUserAuthenticationParameters(0, …)`** — a validity duration of `0`
  means one authentication authorises exactly one crypto operation. A non-zero
  duration would let one unlock cover a window of signatures; that is the
  property T1 forbids.
- **`AUTH_BIOMETRIC_STRONG`, not `AUTH_DEVICE_CREDENTIAL`** — a PIN or pattern
  must not substitute for the biometric on this key.
- **`setInvalidatedByBiometricEnrollment(true)`** — adding a fingerprint must
  destroy the key. Without it, someone who coerces the citizen into enrolling
  their own finger inherits the binding.
- **`setAttestationChallenge(utf8(nonce))`** — the UTF-8 bytes of the nonce
  *string* as received, **not** the base64url-decoded 32 bytes. This is the
  exact byte-level contract in `docs/runbook.md` §10; getting it wrong makes
  every enrolment fail with a uniform `attestation_rejected` whose audit row
  says `nonce_mismatch` and nothing more.
- **Minimum supported API level: 30** (Android 11, 2020) — settled. It is the
  first level with `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`
  used above, and it also gives StrongBox on most Rwanda-market devices in this
  cohort. `setUserAuthenticationValidityDurationSeconds(-1)`, the older spelling
  of "per-operation auth" for pre-30 devices, is out of scope under this floor.

Report `securityLevel` from `KeyInfo.getSecurityLevel()`
(`SECURITY_LEVEL_STRONGBOX` → `strongbox`, `SECURITY_LEVEL_TRUSTED_ENVIRONMENT`
→ `tee`, anything else → `software`). Report honestly: the TS layer refuses to
enrol a `software` key by default, and that refusal is the control.

**Found while implementing this, not obvious from the API docs alone:**
`KeyInfo.getSecurityLevel()` needs **API 31**, one level above the floor this
section settles on (30). On exactly API 30, fall back to the older
`KeyInfo.isInsideSecureHardware` — it can't distinguish StrongBox from TEE, so
report the conservative `tee` rather than guessing `strongbox` when it's true,
and `software` when it's false.

Return the attestation chain as a JSON array of base64 DER certificates,
**leaf first** (runbook §10 — the broker also accepts a PEM bundle or a
comma/whitespace-separated list, but pick one and stay with it).

### 1.2 iOS (Swift) — generation

`SecKeyCreateRandomKey` with:

```
kSecAttrKeyType            = kSecAttrKeyTypeECSECPrimeRandom
kSecAttrKeySizeInBits       = 256
kSecAttrTokenID             = kSecAttrTokenIDSecureEnclave
kSecPrivateKeyAttrs:
  kSecAttrIsPermanent       = true
  kSecAttrApplicationTag    = <alias>
  kSecAttrAccessControl     = SecAccessControlCreateWithFlags(
                                nil,
                                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                [.privateKeyUsage, .biometryCurrentSet],
                                &error)
```

- **`.biometryCurrentSet`** (not `.biometryAny`) — the key is invalidated when
  the enrolled biometric set changes: the iOS analogue of
  `setInvalidatedByBiometricEnrollment`.
- **`…ThisDeviceOnly`** — never syncs to iCloud Keychain, never restores onto
  another device.
- Secure Enclave keys are non-exportable by construction; there is no
  `SecKeyCopyExternalRepresentation` path for the private half.
- The attestation challenge is **not** used here — iOS binds it at App Attest
  time instead (§2.2).

### 1.3 The biometric prompt lives INSIDE `sign`

Both platforms must raise the prompt as part of the key operation:

- **Android**: `BiometricPrompt.authenticate(promptInfo, CryptoObject(signature))`
  where `signature` is a `Signature.getInstance("SHA256withECDSA")` already
  `initSign(privateKey)`-ed. The signature object handed back in
  `onAuthenticationSucceeded` is the *only* one authorised — sign with that
  instance, never re-init afterwards.
- **iOS**: pass an `LAContext` via `kSecUseAuthenticationContext`, and let
  `SecKeyCreateSignature` trigger the evaluation. Do **not** call
  `LAContext.evaluatePolicy` separately and then sign; and never set
  `touchIDAuthenticationAllowableReuseDuration`.

  **Correction found while implementing this, not obvious from the API docs
  alone:** `LAContext` has no settable `localizedReason` property — that
  string only exists as a parameter to `evaluatePolicy(_:localizedReason:reply:)`,
  which this method must not call (see above). The prompt's reason text for
  an *implicit*, `SecKeyCreateSignature`-triggered evaluation instead comes
  from `kSecUseOperationPrompt`, bound — together with
  `kSecUseAuthenticationContext`, for the cancel-button title — to the
  `SecItemCopyMatching` query that fetches the key reference, not to the
  signing call itself. `SecKeyCreateSignature` on the returned reference then
  carries that binding into the evaluation. This is documented Apple
  behaviour, but has not been exercised against Face ID/Touch ID on real
  hardware — verify the actual prompt text and cancel behaviour before
  trusting this.

There is deliberately **no `unlock()` method** on the interface. A separate
"authenticate, then sign" API is a time-of-check/time-of-use hole: malware that
wins the race between the two signs a payload the citizen never saw (T1, T7).
One prompt, one signature, one payload.

The prompt strings (`promptTitle`, `promptSubtitle`) arrive already localised;
the native side must render them verbatim and never substitute an English
default (05 §7). For a CIBA approval the subtitle carries the RP name and the
binding-message code, so the platform sheet is not a context-free "Confirm"
(T7).

### 1.4 Signature encoding — the classic trap

The broker verifies **raw `r||s`, 64 bytes, base64url** (`protocol.ts`, and
`SignatureService` on the broker side, which is WebCrypto-shaped).

Both platforms produce **ASN.1 DER** ECDSA signatures. The native module MUST
convert DER → raw `r||s`, left-padding each of `r` and `s` to exactly 32 bytes
and stripping DER's leading sign byte. A DER signature forwarded as-is fails
verification 100% of the time and looks exactly like a wrong key.

### 1.5 Deletion

Android: `KeyStore.deleteEntry(alias)`. iOS: `SecItemDelete` on the tag.
Must be irreversible and must succeed even when the key was already
invalidated by a biometric re-enrolment.

---

## 2. `SdidAttestation` — genuine app, sound device (05 §4, T2/T3/T4)

### 2.1 Android — Play Integrity

`IntegrityManagerFactory.createStandard(...)` →
`StandardIntegrityTokenProvider.request(StandardIntegrityTokenRequest.builder()
.setRequestHash(nonce).build())`.

- `requestHash` is the broker's nonce **string**, unmodified.
- The returned token is opaque and must be forwarded verbatim; the broker
  decodes it server-side.
- Alongside it, forward the key-attestation chain from §1.1 — the broker checks
  **both**, and specifically checks that the attested key is the same key whose
  public JWK is being enrolled. Attesting a separately generated key fails
  `key_mismatch` (runbook §10).
- ⚠ The broker cannot verify these tokens yet:
  `apps/broker/src/trust/play-integrity.decoder.ts` is a declared, throwing
  seam pending a GoR Play Console service account (runbook §10). Android strict
  mode fails closed with 503 until that lands.

### 2.2 iOS — App Attest

`DCAppAttestService.shared`:

1. `generateKey()` → `keyId`. The App Attest key and the signing key of §1.2
   are **not** the same key, and cannot be: an App Attest key is usable only
   through `generateAssertion()`, can't sign an arbitrary challenge payload
   (which every login does), and can't be biometry-gated, while 05 §3 / T1
   require a fresh biometric unlock for every signature.

   The binding to the enrolled signing key travels through `clientData`
   instead — settled and implemented in
   `packages/attestation/src/app-attest.ts` (commit `db8fa4d`):

   ```
   clientData     = utf8(nonce) ‖ rawPoint(devicePublicKeyJwk)
   clientDataHash = SHA256(clientData)
   ```

   `rawPoint` is the uncompressed SEC1 point of the **enrolled signing key**
   from §1.2 — `0x04 ‖ X(32 bytes) ‖ Y(32 bytes)`, the same X/Y coordinates
   carried in `devicePublicKeyJwk` — **not** the App Attest key.
2. `attestKey(keyId, clientDataHash)` → CBOR object, using the `clientDataHash`
   computed above.
3. Forward it base64-encoded as `token`; no `keyAttestation` field.

Apple binds `SHA256(authData ‖ clientDataHash)` into the credCert extension
`1.2.840.113635.100.8.2`; the verifier recomputes both, so any deviation in the
hash input — including signing with a key other than the one just enrolled —
fails. On iOS that failure surfaces as `nonce_mismatch`, not `key_mismatch`:
the two are indistinguishable by construction here, so check which key was
actually enrolled before assuming a replayed nonce.

`IOS_ATTESTATION_PRODUCTION=true` on the broker means a development-provisioned
build will be rejected — expected, and the reason a dev build cannot be used to
smoke-test strict mode.

### 2.3 Fresh nonce, fresh key, every attempt

The broker consumes the nonce with GETDEL **before** verification and does not
return it on failure. So every enrolment attempt — including a retry after a
failure — needs a new nonce, and on Android a new key (the challenge is baked
in at generation). `ProtocolClient.enrol` already does this; the native side
must not cache either.

---

## 3. `SdidBiometrics` — capability checks and screen hygiene

- **Android**: `BiometricManager.canAuthenticate(BIOMETRIC_STRONG)`.
  `BIOMETRIC_SUCCESS` → available+enrolled+strong;
  `BIOMETRIC_ERROR_NONE_ENROLLED` → available, not enrolled;
  `BIOMETRIC_ERROR_NO_HARDWARE` / `HW_UNAVAILABLE` → not available.
  Report `strong: false` when only `BIOMETRIC_WEAK` succeeds — the TS layer
  refuses enrolment in that case (05 §3).
- **iOS**: `LAContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`
  plus `biometryType`. `LAError.biometryNotEnrolled` distinguishes
  "no biometric set up" from "no hardware".
- **`isScreenCompromised`** (05 §9): iOS `UIScreen.main.isCaptured` plus the
  `capturedDidChangeNotification`; Android `FLAG_WINDOW_IS_OBSCURED` /
  `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` on touch events into the approval screen,
  and `WindowManager` overlay detection where available. Where the platform
  cannot tell, return `false` and document it — a fabricated `true` trains
  citizens to ignore the warning.
- The approval screen must also set `FLAG_SECURE` (Android) and blur the
  snapshot on `applicationWillResignActive` (iOS) so the request does not sit
  in the app switcher.

---

## 4. `SdidFaceCapture` — the only place biometric bytes exist (03 §2, 07 §1, T8)

**This module is the entire data-protection surface of the app.** Every DPIA
claim in `docs/SPEC.md` 08 §3 about in-memory-only handling has to be true here
or it is not true at all.

Requirements:

- Capture with **active liveness / PAD to ISO/IEC 30107 Level 2** (blink,
  head-turn, or an equivalent challenge–response). **OPEN: which SDK** — this is
  a vendor/procurement decision, not an engineering one, and nothing in this
  repo answers it. Whoever decides needs it to satisfy:
  - **ISO/IEC 30107-3 Level 2** certification (or an equivalent independent PAD
    evaluation) for the *specific* liveness method used — a vendor's marketing
    claim of "L2" is not the certification.
  - **On-device inference**, or if cloud-assisted, a documented data flow that
    never persists the frame beyond the single match request (03 §2, 07 §1) —
    the sample must still fit `SdidFaceCapture`'s one-buffer,
    zero-on-`release()` model above.
  - **In-country / GoR-approved data residency** if any part of the SDK phones
    home, matching the broker's own residency posture (`docs/SPEC.md` B2/C2).
  - **An auditable verdict** — a liveness score plus enough evidence to support
    the T18 requirement that match outcomes are logged and tunable by score
    band, never the biometric itself.
  - **Device coverage** matching the Android API 30 floor (§1.1) and whatever
    iOS floor is chosen — an SDK that drops the low end of the Rwanda-market
    device fleet undercuts the inclusion goal in `docs/SPEC.md` 08.
  - **Supply-chain review** (06 §8) before it ships — this SDK sits directly on
    the citizen-authentication path.

  Whatever is chosen is on the security path and must be audited (05 §8), and
  its PAD performance is a pre-prod gate (06 §8, 09 §3).
- The image bytes exist in **one buffer**, in memory. Never a file, never the
  photo library, never a `NSTemporaryDirectory`/`cacheDir` scratch path, never
  a `UIImage` handed to a library that might cache it.
- `release()` **zeroes** the buffer (`memset_s` on iOS — not plain `memset`,
  which the optimiser may elide; `java.util.Arrays.fill` on a `ByteArray`, not
  a `String`) and frees the camera session. The TS layer calls it in a
  `finally`, on every path including failure.
- No frame is retained after the session ends: no preview snapshot, no debug
  overlay, no analytics thumbnail.
- Camera permission prompt text must be localised (05 §7).

**Known limitation, stated plainly:** once the sample crosses the bridge as
base64 it is a JS string, and JS strings are immutable — they cannot be zeroed
and are collected whenever the GC decides. The controls that remain are that
the string is short-lived, is never persisted, and is never logged; the
long-lived native buffer *is* zeroed. If that residual is unacceptable to the
DPIA, the fix is to move the enrolment POST into the native module so the bytes
never enter the JS heap. **OPEN — worth raising with the DPO.**

---

## 5. Certificate pinning (T5) — not a module, but native work

TLS pinning cannot be done from JS `fetch` — it must be enforced inside
OkHttp (Android) and URLSession (iOS). The TypeScript side is already
ready: `src/native/pinnedTransport.rn.ts` exports `PinnedFetchTransport`,
which extends `FetchTransport` and sets `pinned = true`. Pass it to
`createApp()` when both platform-layer pins are wired; `assertPinnedTransport()`
then permits a release build to start.

**Rules that apply on both platforms (not negotiable):**

- Pin the **SPKI SHA-256 of the public key**, never the certificate itself —
  certificate pinning breaks on every CA renewal.
- Ship **at least two pins** (current + next planned key) or a certificate
  renewal bricks every installed app.
- **OPEN:** pin rotation policy and who owns the broker's TLS material
  (relates to decision #5, key custody). Until this is decided the hashes
  below are placeholders — do NOT ship with them.

**How to get the real SHA-256 hash** (run this against the production broker):

```bash
openssl s_client -connect broker.example.gov.rw:443 </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary \
  | base64
```

---

### Android steps

**1. Add the OkHttp CertificatePinner in `MainApplication.kt`.**

Inside `onCreate()`, before `loadReactNative(this)`:

```kotlin
import com.facebook.react.modules.network.OkHttpClientProvider

// In onCreate(), before loadReactNative():
OkHttpClientProvider.setOkHttpClientFactory { builder ->
    // Replace these placeholder hashes with real SHA-256 SPKI digests
    // of the broker's TLS public key (see §5 header for the openssl command).
    // Keep at least two (current + next) — removing pins on cert renewal
    // bricks users who haven't updated. Ship two or don't ship pinning.
    builder.certificatePinner(
        okhttp3.CertificatePinner.Builder()
            .add("broker.example.gov.rw", "sha256/REPLACE_WITH_CURRENT_SPKI_SHA256=")
            .add("broker.example.gov.rw", "sha256/REPLACE_WITH_NEXT_SPKI_SHA256=")
            .build()
    )
}
```

**Gradle dependency** — OkHttp is already on the classpath through the RN
dependency, but to import `CertificatePinner` explicitly:
```gradle
// No extra dependency needed — okhttp3 is provided by react-native.
```

**Verify** the new architecture (Expo 52+, RN 0.76+) still routes
`fetch()` through `OkHttpClientProvider`. If it does not (Expo's new
networking layer may differ), replace the approach above with a custom
`NetworkInterceptorModule` or file a note in `docs/DECISIONS.md` with the
current Expo version and what approach replaced it.

---

### iOS steps

(The iOS project is generated by `expo prebuild --platform ios`, which has
not yet been run; the steps below apply once it exists.)

**1. Create `SdidPinnedURLSessionDelegate.swift`** in the generated Xcode
project (e.g. `ios/RwandaPass/`):

```swift
import Foundation
import CryptoKit

// SPKI SHA-256 hashes for the broker's TLS public key.
// Replace with real values — see CONTRACT.md §5 header for the openssl command.
// Two pins minimum: current and next planned key.
private let pinnedHashes: Set<String> = [
    "REPLACE_WITH_CURRENT_SPKI_SHA256=",
    "REPLACE_WITH_NEXT_SPKI_SHA256=",
]

// ASN.1 DER header for a P-256 SubjectPublicKeyInfo (the most common broker key type).
// If the broker uses RSA-2048 or RSA-4096, replace with the corresponding header.
// P-256 header: SEQUENCE { SEQUENCE { OID 1.2.840.10045.2.1, OID 1.2.840.10045.3.1.7 }, BIT STRING }
private let p256SpkiHeader = Data([
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
])

class SdidPinnedURLSessionDelegate: NSObject, URLSessionDelegate {
    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust
        else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        // Standard chain validation first — only pin on top of a valid chain.
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        // Extract SPKI SHA-256 of the leaf certificate.
        guard let spkiHash = leafSpkiSha256(trust: trust) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        if pinnedHashes.contains(spkiHash) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            // T5: reject any cert whose public key is not in the pin set.
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }

    private func leafSpkiSha256(trust: SecTrust) -> String? {
        guard SecTrustGetCertificateCount(trust) > 0,
              let leaf = SecTrustGetCertificateAtIndex(trust, 0),
              let pubKey = SecCertificateCopyKey(leaf),
              let pubKeyData = SecKeyCopyExternalRepresentation(pubKey, nil) as Data?
        else { return nil }
        // Prepend SPKI header to get the SubjectPublicKeyInfo DER blob.
        // This assumes a P-256 key; adjust header for other key types.
        var spki = p256SpkiHeader
        spki.append(pubKeyData)
        let digest = SHA256.hash(data: spki)
        return Data(digest).base64EncodedString()
    }
}
```

**2. Register the delegate in `AppDelegate.swift`** so React Native's
networking module picks it up:

```swift
// In AppDelegate.swift, add an import and override in didFinishLaunchingWithOptions:
import React

// Inside the class:
override func sourceURL(for bridge: RCTBridge) -> URL? { ... }  // existing

// Register before super.application:
// RN's RCTHTTPRequestHandler is replaced by wiring a URLSession that uses
// SdidPinnedURLSessionDelegate. For Expo Router / new arch, check whether
// RCTSetCustomNSURLSessionConfigurationProvider still applies — the entry
// point may have moved. Document the actual approach used in docs/DECISIONS.md.
```

> **Note:** RN's iOS networking hook for URLSession delegation changes between
> versions. For the exact integration point in the Expo/RN version this project
> uses when iOS is first built, check
> `node_modules/react-native/Libraries/Network/RCTHTTPRequestHandler.mm` —
> that file is the OkHttp counterpart on iOS. The `SdidPinnedURLSessionDelegate`
> above is the validation logic; wiring it in is a one-line session factory
> registration that depends on the RN version.

---

### Wiring in App.tsx

Once both platform layers are wired with real hashes:

```typescript
import { PinnedFetchTransport } from './src/native/pinnedTransport.rn.js';

// In App():
return createApp({
  brokerUrl: BROKER_URL,
  transport: new PinnedFetchTransport(),   // was: new FetchTransport()
  ...
  isRelease: true,                         // was: false
  ...
});
```

`assertPinnedTransport()` will then block any release build that
accidentally reverts to `FetchTransport`.

---

## 6. Push (05 §5, T6) — wake-only

FCM (Android) / APNs (iOS). The payload is **never trusted and never
displayed**: on receipt the app calls `ProtocolClient.pullPending()` and renders
only what came back over the authenticated backchannel. A notification may say
"you have a request waiting" and nothing more — no RP name, no scope, no code
from the push payload, because none of it is authenticated.

Registration token handling is **OPEN**: at the time of writing `PushService.wake`
only logs and there is no device-token registration endpoint (runbook §1), so the
app discovers pending requests by polling `GET /v1/device/ciba/pending`. Check
the broker before implementing — if a registration endpoint has since landed,
add the call to `ProtocolClient` and keep the pull; the payload remains
untrusted either way (T6).

---

## 7. Test plan for the native side (none of it done)

1. Unit: DER → raw `r||s` conversion against known vectors, including
   signatures where `r` or `s` has a leading zero byte (the case that breaks
   naive implementations).
2. On-device: generate → export JWK → sign → verify with the broker's
   `SignatureService`. This is the "ghost login" exit criterion for Phase 2
   (09 §2) and cannot be simulated.
3. On-device: StrongBox present vs TEE-only vs software fallback; assert the
   reported `securityLevel` matches reality on each.
4. On-device: adding a fingerprint invalidates the key (Android) / changing the
   biometric set invalidates it (iOS) — the anti-coercion property of §1.
5. On-device: a rooted / jailbroken / emulated device is refused (T2/T3).
6. Attestation round-trip against a broker in `ATTESTATION_MODE=strict` — blocked
   on the Play Integrity decoder seam and real app identifiers (runbook §10).
7. Pinning: connection fails against a MITM proxy with a trusted-store CA (T5).
