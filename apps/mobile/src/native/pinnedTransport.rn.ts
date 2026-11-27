/**
 * Certificate-pinned HTTP transport (T5, CONTRACT.md §5). RN-only.
 *
 * The actual TLS verification is enforced by the PLATFORM LAYER, not this
 * class:
 * - Android: OkHttp `CertificatePinner` installed in `MainApplication.kt`
 *   (see CONTRACT.md §5 — Android steps).
 * - iOS: a custom `RCTHTTPRequestHandler` subclass whose
 *   `urlSession(_:didReceive:completionHandler:)` does SPKI comparison (see
 *   CONTRACT.md §5 — iOS steps).
 *
 * This class does nothing beyond marking `pinned = true`. That flag is what
 * `assertPinnedTransport()` checks before allowing a release build to start:
 * if you create this class without having wired the native layer, every
 * connection goes through, unpinned — the whole point of the flag is that you
 * cannot accidentally forget to do the native wiring, because the build
 * refuses to start in release mode if you pass an unpinned transport.
 *
 * **Before shipping:** replace the placeholder SPKI hashes in
 * `MainApplication.kt` and in the iOS handler with the real SHA-256 digests
 * of the broker's current and next TLS public key, then set `isRelease: true`
 * and `transport: new PinnedFetchTransport()` in `App.tsx`.
 */
import { FetchTransport } from '../core/transport.js';

export class PinnedFetchTransport extends FetchTransport {
  override readonly pinned = true;
}
