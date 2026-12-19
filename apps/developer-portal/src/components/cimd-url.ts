/**
 * The longest URL the portal sends to the CIMD validator (#604): twice the
 * longest `client_id` QAuth takes, so a URL a little too long still gets its
 * finding.
 */
export const CIMD_URL_MAX_LENGTH = 4096;

/** The URL to validate, trimmed, or `undefined` when `value` is none the portal sends. */
export function cimdUrlOf(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const url = value.trim();
  return url.length > 0 && url.length <= CIMD_URL_MAX_LENGTH ? url : undefined;
}
