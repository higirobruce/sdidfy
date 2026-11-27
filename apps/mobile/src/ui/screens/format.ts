/**
 * Locale-aware date/time formatting for citizen-facing screens (05 §7:
 * "full localisation … dates"). `Intl` is available in Hermes with the
 * `intl` variant — see apps/mobile/README.md.
 */

/**
 * Formats an ISO-8601 timestamp using the device locale. Returns an empty
 * string rather than "Invalid Date" for a non-parseable input.
 */
export function formatTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
}
