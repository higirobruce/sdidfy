import Foundation

/// The ONE in-memory holder for a captured frame (CONTRACT.md §4). Mirrors
/// the Android `SdidCaptureHolder` object — same reason, same discipline.
enum SdidCaptureHolder {
  struct Pending {
    var bytes: Data
    let verdict: LivenessVerdict
  }

  static var pending: Pending?

  /// `memset_s`, never plain `memset` — CONTRACT.md §4 calls out `memset_s`
  /// by name because the optimiser is free to elide a `memset` whose target
  /// is about to go out of scope, which is exactly what happens here
  /// otherwise. Operates in place on `pending.bytes` before dropping the
  /// reference, rather than on a copy, so the zeroing lands on the same
  /// storage the JPEG bytes actually occupy.
  static func release() {
    if pending != nil {
      pending!.bytes.withUnsafeMutableBytes { raw in
        guard let base = raw.baseAddress else { return }
        _ = memset_s(base, raw.count, 0, raw.count)
      }
    }
    pending = nil
  }
}
