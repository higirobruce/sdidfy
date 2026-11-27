# Android — wiring the native modules into a real project

**Status: compiled, installed, and running on a real device.** `expo
prebuild` has been run; the generated project is committed at
`apps/mobile/android/`, every step below (1–6) is already applied there, and
`pnpm --filter @sdid/mobile android` produces a debug APK that launches.
CONTRACT.md §0's ground rule — every module must compile for a real device
and a simulator — is met for Android debug builds only; release builds and
the simulator are still unexercised, and *compiling* is not *working*:

- `SdidFaceCaptureActivity`: the `onRequestPermissionsResult` crash (cast of
  `android.R.id.content`'s first child to `PreviewView`) is fixed — `previewView`
  is now held as a class field set in `onCreate`. **Not re-verified on device.**
- `SdidAttestation` cannot succeed at all until a Play Console project
  exists (`CLOUD_PROJECT_NUMBER`, §6 and runbook §10), and never from a
  side-loaded debug build regardless.
- `SdidKeyStore` and `SdidBiometrics` are loaded and reachable on the
  device, but no run of either has been recorded as verified here, and
  neither has automated coverage on hardware. Treat them as unproven.

**These files are the single source of record.** The former byte-identical
copies in `apps/mobile/android/app/src/main/java/com/sdid/authenticator/**`
are deleted; `android/app/build.gradle` adds this directory to
`sourceSets.main.java.srcDirs` so Gradle compiles from here directly. If you
run `expo prebuild --clean`, re-add the `sourceSets` block (see §2a below).

Sections 1–5 cover `SdidKeyStore`; §6 covers the other three modules. They
are kept as instructions rather than rewritten as history because
`expo prebuild --clean`, an Expo upgrade, or a fresh clone on another
machine can regenerate that tree and drop every hand edit.

## 1. Generate the project

```bash
pnpm --filter @sdid/mobile exec expo prebuild --platform android
```

This produces `apps/mobile/android/`. Nothing below works before this step.

## 2. Place the modules

**Current state: already done.** `android/app/build.gradle` adds
`src/native/android` as a Gradle source root via `sourceSets.main.java.srcDirs`,
so all files in this directory are compiled directly — no copying or symlinking.
Kotlin does not require the directory tree to match the package name, so the
flat layout here (`*.kt` with their package declarations) compiles correctly.

### 2a. If you re-run `expo prebuild --clean`

`expo prebuild --clean` regenerates `android/app/build.gradle` and loses the
sourceSets entry. After running it, re-add this block inside the `android {}`
closure:

```groovy
// Source of record for the four SDID native modules is
// apps/mobile/src/native/android/ — wired here directly so there is one
// copy. If you run `expo prebuild --clean`, re-add this block.
sourceSets {
    main {
        java.srcDirs += [file('../../src/native/android')]
    }
}
```

**Do not copy or symlink the module files back into the generated tree** —
doing so creates a duplicate class definition that fails compilation.

The package name `com.sdid.authenticator.*` in each file's declaration is a
placeholder — rename all four `package` lines to match whatever
`android.package` ends up in `app.json` once that's decided, **and** keep it
identical to `ANDROID_PACKAGE_NAME` on the broker (`runbook.md` §10) — a
mismatch fails every strict-mode attestation with a uniform rejection and no
other clue.

## 3. Register the package

In the generated `MainApplication.kt`, add `SdidKeyStorePackage()` to the
list returned by `getPackages()`:

```kotlin
override fun getPackages(): List<ReactPackage> =
    PackageList(this).packages.apply {
        add(SdidKeyStorePackage())
    }
```

## 4. Add the Gradle dependency

`SdidKeyStoreModule` uses `androidx.biometric.BiometricPrompt`, which is not
part of the React Native template. Add to `android/app/build.gradle`:

```gradle
dependencies {
    implementation "androidx.biometric:biometric:1.1.0"
}
```

Check that version against whatever's current when this actually gets built
— it's a starting point, not a pin (same caveat `../../docs/rn-dependencies.md`
gives every other package in this repo).

## 5. What's still missing after that

- **`minSdkVersion` must be raised to 30** in `android/build.gradle` — the
  floor CONTRACT.md §1.1 settles on. The Expo template usually defaults lower.
- **The calling `Activity` must be a `FragmentActivity`** — `sign()` casts
  `reactContext.currentActivity`, and rejects with `E_KEYSTORE` if that cast
  fails. React Native's default `MainActivity` already extends
  `ReactActivity`, which extends `AppCompatActivity`, which extends
  `FragmentActivity` — so this should hold without changes, but it's worth
  confirming against whatever Activity class ends up in the generated project.
- **No test has ever run against this file itself.** The DER→raw `r‖s`
  algorithm it implements (CONTRACT.md §7 item 1) has been verified — but as
  an independent TypeScript port, in `../der-signature.spec.ts`, against
  2000+ real P-256 ECDSA signatures including both the leading-zero-byte and
  short-coordinate traps. `derToRawRs` in this Kotlin file mirrors that logic
  exactly; transcribe it faithfully (or better, port the same JUnit-able
  logic and cross-check against the same fixtures) before trusting it, and
  before attempting any of the on-device tests in §7 items 2–5.

## 6. The other three modules

`SdidAttestationModule`/`Package`, `SdidBiometricsModule`/`Package`/
`SdidScreenGuard`, and `SdidFaceCaptureModule`/`Package`/`Activity`/
`SdidCaptureHolder`/`PadVerifier` follow the same "copy into the generated
tree, add to `MainApplication.getPackages()`" pattern as §2–3 above. Beyond
that, each has its own gap:

### `SdidAttestation` (CONTRACT.md §2.1)

- **Gradle dependency**: `com.google.android.play:integrity:1.3.0` (check the
  current version — same caveat as `androidx.biometric` above). This is the
  modern Play Integrity API; do not reach for the older, deprecated
  `com.google.android.play:core` integrity classes.
- **`CLOUD_PROJECT_NUMBER` is a placeholder (`0L`)** in
  `SdidAttestationModule.kt` — replace it with the real Google Cloud project
  number linked to the Play Console listing once that provisioning exists.
  Requesting a token with `0` fails loudly rather than producing a token that
  looks valid and isn't, which is deliberate: CONTRACT.md §2.1 already notes
  the broker's decoder is a declared, throwing seam pending the same
  provisioning, so this constant blocks nothing that isn't already blocked.
- **Untested**: the whole `prepareIntegrityToken`/`request` round-trip needs
  a real Play Console app listing and a signed build installed from Play (or
  internal app sharing) — it does not work from a debug build side-loaded via
  `adb install`.

### `SdidBiometrics` (CONTRACT.md §3)

- **`SdidScreenGuard.lastTouchObscured` needs `MainActivity` wiring** — there
  is no Android API to poll "is something obscuring me right now" on demand;
  the obscured flags only exist inside `MotionEvent`s delivered to
  `dispatchTouchEvent`. Add to the generated `MainActivity.kt`:

  ```kotlin
  override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
      SdidScreenGuard.lastTouchObscured =
          (ev.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED != 0) ||
          (ev.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED != 0)
      return super.dispatchTouchEvent(ev)
  }
  ```

  Without this, `isScreenCompromised()` always resolves `false` — which is
  the fail-safe default CONTRACT.md §3 asks for, but it means the warning
  never fires until this is wired.
- **`FLAG_SECURE` on the approval screen** (CONTRACT.md §3's other
  requirement) is a UI-layer concern, not this module — set it via
  `getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, ...)` when
  the approval screen mounts and clear it when it unmounts, not for the whole
  app (a global `FLAG_SECURE` would also blank screenshots/recents for every
  other screen, which is unnecessary and would be noticed).
- **`kinds` under-reports by design**: only `FEATURE_FINGERPRINT` is checked.
  See the doc comment in `SdidBiometricsModule.capabilities()` for why face/
  iris aren't — no stable cross-OEM API exists for them, and `kinds` is
  documentation-only in the TS layer (05 §3 gates only on `strong`).

### `SdidFaceCapture` (CONTRACT.md §4)

- **`SdidFaceCaptureActivity` must be registered in `AndroidManifest.xml`**:

  ```xml
  <activity android:name=".facecapture.SdidFaceCaptureActivity" android:exported="false" />
  ```

  (adjust the package-relative name to wherever it ends up after the rename
  in §2 above).
- **`android.permission.CAMERA`** must be declared in the manifest.
- **CameraX Gradle dependencies** — `androidx.camera:camera-core`,
  `camera-camera2`, `camera-lifecycle`, `camera-view`, all pinned to the same
  version; check current versions, same caveat as elsewhere in this file.
- **The liveness trigger is a placeholder manual button** — see the doc
  comment atop `SdidFaceCaptureActivity`. It exists so the camera-session and
  memory-discipline halves of this module are exercisable before a PAD SDK
  is chosen; delete it, don't extend it, once one is wired into
  `PadVerifier.kt`.
- **`MockPadVerifier`** exists purely for testing the rest of the enrolment
  flow before a PAD SDK is chosen — gated by `BuildConfig.ENABLE_MOCK_LIVENESS`,
  itself driven by a Gradle property that defaults to `false`
  (`android/app/build.gradle`'s `defaultConfig`). Build with
  `./gradlew assembleDebug -PenableMockLiveness=true` (or the equivalent
  `expo run:android` flag) to exercise it; a plain debug build leaves the real
  `NotConfiguredPadVerifier` wired, so `E_CAPTURE_LIVENESS_FAILED` is still the
  default outcome.
- **`SdidFaceCaptureActivity` extends `ComponentActivity`, not plain
  `Activity`** — found while wiring this into a real Gradle project, not by
  inspection: CameraX's `bindToLifecycle` requires a `LifecycleOwner`, which
  only `ComponentActivity` and its subclasses implement. `ComponentActivity`
  is already on the classpath transitively via `androidx.appcompat`/
  `androidx.fragment` (the same chain `SdidKeyStoreModule`/
  `SdidBiometricsModule` rely on for `FragmentActivity`), so no extra Gradle
  dependency is needed for this specifically.
- **Until a PAD SDK is wired in, every real capture attempt fails** with
  `E_CAPTURE_LIVENESS_FAILED` — `NotConfiguredPadVerifier` in `PadVerifier.kt`
  throws on purpose (see CONTRACT.md §4, and the file's own doc comment).
  This is the expected, honest state of an OPEN decision, not a bug to route
  around.
- **No test has ever run against this file.** Unlike the DER conversion, the
  camera-capture and Activity-result plumbing here has no independent,
  non-native verification path — it needs a real device and a real PAD SDK
  before any of §7's on-device tests are meaningful.
