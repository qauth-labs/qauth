import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * The check value of the console's own posts (sign-out, the account
 * actions): an HMAC-SHA256 of the session id under the console's session
 * secret, base64url. Only a page the console rendered for that session holds
 * it, so a post another site makes in the person's browser lacks it, whatever
 * the browser sends with it. Every post is also checked for the console's
 * own origin (`handler.ts`); this value is the second wall, and the one that
 * stands where a browser sends no `Origin`.
 *
 * The value is no credential of the account API and opens nothing alone: it is
 * worth something only beside the session cookie, which scripts cannot read.
 */

/** The check value of the session `sessionId`. */
export function csrfValue(secret: string, sessionId: string): string {
  return createHmac('sha256', secret)
    .update(`account-console:csrf:${sessionId}`)
    .digest('base64url');
}

/** Whether `given` is the check value of the session `sessionId`, compared in constant time. */
export function isCsrfValue(
  secret: string,
  sessionId: string,
  given: unknown
): boolean {
  if (typeof given !== 'string' || given.length === 0 || given.length > 128)
    return false;
  const expected = Buffer.from(csrfValue(secret, sessionId));
  const actual = Buffer.from(given);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
