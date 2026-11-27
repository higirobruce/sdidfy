# iOS — wiring the native modules into a real project

**Status: written, never compiled.** There is no `ios/` directory in this
repo — nobody has run `expo prebuild` (or `npx expo run:ios`) here, because
that needs a working Xcode + CocoaPods toolchain this environment doesn't
have and can't verify. All ten files here are real, complete Swift/Obj-C
against the four `*NativeModule` interfaces in `../contract.ts`, but nothing
has compiled or run them, and CONTRACT.md §0's own ground rule — every
module must compile for a real device and a simulator — is unmet until
someone with a Mac and a device does the following.

This section (1–3) covers `SdidKeyStore`. §4 below covers the other three
modules' additional wiring.

## 1. Generate the project

```bash
pnpm --filter @sdid/mobile exec expo prebuild --platform ios
```

This produces `apps/mobile/ios/`. Nothing below works before this step.

## 2. Add the files to the Xcode project

Drag both files into the generated `.xcodeproj` (or add them to
`ios/<AppName>/` and re-run `pod install` — either way they need to be a
member of the app target, not just present on disk). Since this is a mixed
Swift/Objective-C target, Xcode will prompt to create a bridging header the
first time a Swift file is added — accept that; `SdidKeyStore.m` needs
`#import <React/RCTBridgeModule.h>` to resolve, which comes from the Pods
already set up by `expo prebuild`, not from anything new.

## 3. What's still missing after that

- **`IOS_APP_ID`/team/bundle identifier** need real values before App Attest
  (a separate module, `SdidAttestation`) can work end-to-end, but
  `SdidKeyStore` on its own doesn't depend on them.
- **The `LAContext`/`kSecUseOperationPrompt` mechanism in `sign()` is flagged
  in the code as unverified.** CONTRACT.md §1.3 describes passing
  `localizedReason` via `kSecUseAuthenticationContext`; that property doesn't
  exist on `LAContext` the way the contract implies. What's implemented
  instead — binding `kSecUseAuthenticationContext` and
  `kSecUseOperationPrompt` to the `SecItemCopyMatching` query that fetches
  the key, so the returned `SecKey` carries that context into
  `SecKeyCreateSignature` — is the documented Apple pattern for prompting on
  a biometry-gated Keychain key, but it has never been exercised against
  Face ID or Touch ID on real hardware. **This is exactly the kind of
  byte-level trap `runbook.md` §10 warns about for the other two modules —
  test it first, before anything downstream of it.**
- **`mapSigningError`'s exact `LAError`/`OSStatus` code mapping is a
  best-effort guess**, not something observed from a real cancel/lockout/
  not-enrolled error on a device. Before trusting the citizen-facing error
  messages this maps to (via `NATIVE_ERROR_MAP` in `contract.ts`), deliberately
  trigger each case (cancel the prompt, lock out biometrics, remove all
  enrolled biometrics) and confirm the code that actually comes back matches.
- **No test has ever run against this file itself.** The DER→raw `r‖s`
  algorithm it implements (CONTRACT.md §7 item 1) has been verified — but as
  an independent TypeScript port, in `../der-signature.spec.ts`, against
  2000+ real P-256 ECDSA signatures including both the leading-zero-byte and
  short-coordinate traps. `derToRawRs` in this Swift file mirrors that logic
  exactly (and the Android Kotlin file mirrors it too — a bug found on one
  platform is worth checking for on the other); transcribe it faithfully, or
  port the same XCTest-able logic and cross-check against the same fixtures,
  before trusting it or attempting any of the on-device tests in §7 items 2–5.

## 4. The other three modules

`SdidAttestation`, `SdidBiometrics`, and `SdidFaceCapture`
(+`SdidFaceCaptureViewController`, `SdidCaptureHolder`, `PadVerifier`) follow
the same "add both the `.swift` and `.m` file to the Xcode target" pattern as
§2 above. Beyond that, each has its own gap:

### `SdidAttestation` (CONTRACT.md §2.2)

- **App Attest entitlement**: add
  `com.apple.developer.devicecheck.appattest-environment` (`development` or
  `production`) to the app's entitlements file, and enable "App Attest" under
  Signing & Capabilities in Xcode. Without it, `DCAppAttestService.isSupported`
  is `false` even on real hardware.
- **`DeviceCheck.framework`** must be linked — `import DeviceCheck` alone
  won't resolve at build time otherwise.
- **App Attest does not work on the simulator at all** (`isSupported` is
  always `false` there) — this is Apple's own limitation, not a guard this
  file added; there is no simulator smoke test for this module, full stop.
- **`IOS_ATTESTATION_PRODUCTION=true` on the broker** (already noted in
  CONTRACT.md §2.2) rejects a development-provisioned build outright — a real
  end-to-end test needs a build provisioned the same way the broker expects.
- **`rawPointForEnrolledKey` duplicates `SdidKeyStore`'s Keychain query
  verbatim** — if the alias/tag scheme in `SdidKeyStore.swift` ever changes,
  this file needs the identical change or it silently starts failing every
  attestation with `E_KEY_NOT_FOUND`.

### `SdidBiometrics` (CONTRACT.md §3)

- **No extra entitlement or wiring needed for `isScreenCompromised`** —
  `UIScreen.main.isCaptured` is a live property, unlike Android's
  touch-event-driven approach (see `../android/README.md` §6). This is a
  genuine platform asymmetry, not an oversight on either side.
- **The approval screen must still blur on `applicationWillResignActive`**
  (CONTRACT.md §3's other requirement) — a UI-layer concern in the app
  itself, not this module: snapshot the approval view with a blur overlay in
  `UIApplicationDelegate.applicationWillResignActive` and remove it in
  `applicationDidBecomeActive`, scoped to that screen only.
- **`UIScreen.main` is soft-deprecated in favor of a window scene's
  `screen`** on iOS 16+; this file uses `UIScreen.main` for simplicity, which
  still works but is worth revisiting once a minimum iOS version is settled.

### `SdidFaceCapture` (CONTRACT.md §4)

- **Camera usage description**: `NSCameraUsageDescription` must be set in
  `Info.plist`, with the exact localised strings 05 §7 requires — iOS shows
  this text verbatim in its own permission dialog, so it cannot be
  substituted at runtime the way the in-app instruction text is.
- **The liveness trigger is a placeholder manual button** — see the doc
  comment atop `SdidFaceCaptureViewController`; same caveat as the Android
  Activity.
- **Until a PAD SDK is wired in, every real capture attempt fails** with
  `E_CAPTURE_LIVENESS_FAILED` — `NotConfiguredPadVerifier` in
  `PadVerifier.swift` throws on purpose. Expected, not a bug.
- **`SdidCaptureHolder.release()`'s `memset_s` call assumes the `Data` it
  zeroes is uniquely referenced** — `withUnsafeMutableBytes` mutates in place
  only when that holds; if anything else in a future change ever retains a
  second reference to `pending.bytes` (a log, a cache, a second holder), the
  zeroing silently stops doing anything to the copy that matters. Nothing
  currently does, but this is exactly the kind of "worked in review, didn't
  in fact zero the byte that mattered" trap CONTRACT.md warns about
  elsewhere for the DER conversion — verify it with an actual memory
  inspection on-device before trusting it, not just a read of the code.
- **No test has ever run against this file.** Same caveat as the Android
  side: needs a real device and a real PAD SDK before §7's on-device tests
  are meaningful.
