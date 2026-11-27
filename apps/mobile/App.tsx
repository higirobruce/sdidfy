/**
 * Real production entry point. Not the mock-preview harness under
 * ../mobile-preview (throwaway, gitignored, JS-only fakes) — this file
 * builds the actual app via `createApp()`, which is the one place allowed to
 * choose concrete KeyStore/Attestation/Biometrics/FaceCapture implementations
 * (src/ui/App.tsx's own rule), and always the real native ones here — with
 * one narrow, loudly-flagged exception below for attestation.
 */
import React from 'react';
import { useFonts, PlusJakartaSans_400Regular, PlusJakartaSans_600SemiBold, PlusJakartaSans_700Bold } from '@expo-google-fonts/plus-jakarta-sans';
import { View } from 'react-native';
import { createApp } from './src/ui/App.js';
import type { AttestInput, Attestation, AttestationPlatform } from './src/core/attestation.js';
import { FetchTransport } from './src/core/transport.js';
import type { AttestationPayload } from './src/core/wire.js';
import { SecureStoreBindingStore } from './src/native/bindingStore.rn.js';

// Physical devices can't resolve `localhost`, so set EXPO_PUBLIC_BROKER_URL
// to the LAN address of `pnpm broker:dev` before running (e.g. the output of
// `ipconfig getifaddr en0`). Simulators/emulators work with the default.
// Expo exposes `EXPO_PUBLIC_*` variables at bundle time (not at runtime) —
// set in `.env.local` or via the shell before `pnpm --filter @sdid/mobile android`.
const BROKER_URL = process.env['EXPO_PUBLIC_BROKER_URL'] ?? 'http://localhost:3100';

/**
 * **TEST-ONLY.** Real Play Integrity is blocked on an external, out-of-repo
 * dependency: a GoR Google Play Console project has not been provisioned yet
 * (`SdidAttestationModule.kt`'s `CLOUD_PROJECT_NUMBER` placeholder), so a real
 * device correctly and honestly fails enrolment with `attestation_failed_local`
 * today. This mirrors `MockAttestation` in `src/core/testing/doubles.ts`
 * (that file is Metro-`blockList`ed from every build, so it's reproduced here
 * rather than imported) and emits the same `platform: 'sim'` shape the broker
 * accepts under `ATTESTATION_MODE=mock` — it exists only so the rest of the
 * flow (real key generation, real biometric prompt, real camera capture) is
 * testable on real hardware before that provisioning lands. Wired below only
 * when `__DEV__`, and `createApp()` itself refuses this override outside
 * `__DEV__` regardless of what a caller passes.
 */
class DevOnlyMockAttestation implements Attestation {
  platform(): AttestationPlatform {
    return 'sim';
  }

  async attest(input: AttestInput): Promise<Omit<AttestationPayload, 'nonceId'>> {
    const claims = {
      mock: true,
      deviceIntegrity: true,
      appIntegrity: true,
      hardwareBackedKey: true,
      nonce: input.nonce,
    };
    return {
      platform: 'sim',
      token: base64UrlEncode(JSON.stringify(claims)),
      keyAttestation: input.keyAttestation ?? 'mock-key-attestation-v1',
    };
  }
}

/** `Buffer` isn't available under Hermes; `btoa` is. */
function base64UrlEncode(value: string): string {
  return btoa(value).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export default function App(): React.ReactElement {
  // theme.ts's fonts.regular/semiBold/bold are family-name strings only —
  // this is the one place that registers them for real, same reasoning as
  // mobile-preview/App.tsx.
  const [fontsLoaded] = useFonts({
    PlusJakartaSans_400Regular,
    PlusJakartaSans_600SemiBold,
    PlusJakartaSans_700Bold,
  });
  if (!fontsLoaded) {
    return <View />;
  }

  return createApp({
    brokerUrl: BROKER_URL,
    // Unpinned on purpose for this first on-device smoke test — certificate
    // pinning is native work not yet done (CONTRACT.md §5). `isRelease: false`
    // below is what keeps `assertPinnedTransport` from refusing this.
    //
    // TODO(T5): once OkHttp CertificatePinner is wired in MainApplication.kt
    // (Android) and URLSession delegate is wired for iOS, replace these two
    // lines with:
    //   transport: new PinnedFetchTransport(),   (import from ./src/native/pinnedTransport.rn.js)
    //   isRelease: true,
    transport: new FetchTransport(),
    bindingStore: new SecureStoreBindingStore(),
    platform: 'android',
    deviceLabel: 'Android test device',
    appVersion: '0.1.0-dev',
    isRelease: false,
    attestationOverrideForTesting: __DEV__ ? new DevOnlyMockAttestation() : undefined,
  });
}
