/**
 * HOW RECENT A SIGN-IN MUST BE for a sensitive change of an account (ADR-017
 * Decision 8): the account API's operation guard, the admin API's security
 * operations and the start of a wallet link (#1507) ask it here.
 *
 * It is a module of its own, with no import, so a route that asks how old a
 * browser session is does not reach the token guards
 * (`route-manifest.test.ts`).
 */

/** How old a sign-in may be, in seconds, where an operation asks for fresh authentication. */
export const FRESH_AUTHENTICATION_MAX_AGE_SECONDS = 300;

/**
 * How far, in seconds, a token's `auth_time` may lie ahead of the server's
 * clock and still count: the leeway the server gives a client assertion's
 * `iat` (`CLIENT_ASSERTION_CLOCK_SKEW_LEEWAY_SECONDS`), for nodes whose clocks
 * disagree a little. A time further ahead is one no sign-in had: a node whose
 * clock ran ahead dated it, and taking it would stretch the five minutes by
 * as much as that clock was off. The server's own value, not the contract's.
 */
export const AUTH_TIME_CLOCK_SKEW_LEEWAY_SECONDS = 60;

/**
 * Whether a sign-in at `authTime` (epoch ms: a token's `auth_time`, or a
 * browser session's) is fresh at `now`: at most
 * {@link FRESH_AUTHENTICATION_MAX_AGE_SECONDS} old. One that says nothing of
 * when it happened is not fresh, nor is one dated more than
 * {@link AUTH_TIME_CLOCK_SKEW_LEEWAY_SECONDS} ahead of `now`.
 */
export function isFreshSignIn(
  authTime: number | undefined,
  now: number
): boolean {
  if (typeof authTime !== 'number' || !Number.isFinite(authTime)) return false;
  if (authTime - now > AUTH_TIME_CLOCK_SKEW_LEEWAY_SECONDS * 1000) return false;
  return now - authTime <= FRESH_AUTHENTICATION_MAX_AGE_SECONDS * 1000;
}
