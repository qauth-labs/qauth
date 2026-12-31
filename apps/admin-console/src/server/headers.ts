import { randomBytes } from 'node:crypto';

/**
 * The headers every answer of the console carries (ADR-019 Decision 5,
 * ADR-020 §5). The console sets them itself: no proxy in front of it is
 * assumed to, unlike the ceremony app's `/ui/*`.
 *
 * Its pages hydrate, and Start's hydration writes inline scripts (ADR-020 §6,
 * "Spike result"), so the policy allows script from the console's origin and
 * the inline scripts that carry this answer's nonce, and nothing else: no
 * `'unsafe-inline'`, no `'unsafe-eval'`, no other host.
 */

/** A new nonce for one answer: 128 random bits, base64 (CSP Level 3 §2.3.1). */
export function newNonce(): string {
  return randomBytes(16).toString('base64');
}

/**
 * The Content-Security-Policy of an answer whose inline scripts carry `nonce`.
 * Everything not named here falls to `default-src 'none'`: frames, workers,
 * media, a manifest.
 *
 * `formTargets` are the origins beside the console's own that a form of its
 * pages leads to through a redirect: the realm's, when sign-in is set up.
 * Chromium and WebKit apply `form-action` to the redirects that follow a form
 * submission too (#619, `apps/auth-server/src/app/helpers/form-action.ts`):
 * the signed-out page's sign-in form goes on to the realm's
 * `/oauth/authorize`, and the sign-out's post to its end-session endpoint, so
 * with `'self'` alone both would stop at the console.
 */
export function contentSecurityPolicy(
  nonce: string,
  formTargets: readonly string[] = []
): string {
  return [
    "default-src 'none'",
    `script-src 'self' 'nonce-${nonce}'`,
    "style-src 'self'",
    "img-src 'self'",
    "font-src 'self'",
    "connect-src 'self'",
    `form-action ${["'self'", ...formTargets].join(' ')}`,
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
}

/**
 * What each answer carries, by header. With `hstsMaxAge`, in seconds, a browser
 * keeps to https on the console's host for that long after each answer it got
 * over https (#1855). The rule names no subdomain and asks for no preload
 * list: the console speaks for its own host alone.
 */
export function securityHeaders(
  nonce: string,
  formTargets: readonly string[] = [],
  hstsMaxAge?: number
): Readonly<Record<string, string>> {
  return {
    'content-security-policy': contentSecurityPolicy(nonce, formTargets),
    // For a browser that does not read `frame-ancestors`.
    'x-frame-options': 'DENY',
    // A page another site opened the console from keeps no handle on its
    // window, so it cannot go on navigating it.
    'cross-origin-opener-policy': 'same-origin',
    // No page of the console is the referrer of a request elsewhere: a
    // console URL may name a session, a client or a user.
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    ...(hstsMaxAge === undefined
      ? {}
      : { 'strict-transport-security': `max-age=${hstsMaxAge}` }),
  };
}

/**
 * `response` with `headers` set, replacing any of the same name. They are set
 * on the answer itself, which is never copied: srvx's static middleware
 * answers with a Node stream that breaks the process when another
 * `Response` takes it over. An answer whose headers cannot change
 * (`Response.redirect`, an answer `fetch` returned) is copied instead.
 */
export function withHeaders(
  response: Response,
  headers: Readonly<Record<string, string>>
): Response {
  try {
    for (const [name, value] of Object.entries(headers))
      response.headers.set(name, value);
    return response;
  } catch {
    const copied = new Headers(response.headers);
    for (const [name, value] of Object.entries(headers))
      copied.set(name, value);
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: copied,
    });
  }
}

/** `response` with the security headers set, replacing any of the same name. */
export function withSecurityHeaders(
  response: Response,
  nonce: string,
  formTargets: readonly string[] = [],
  hstsMaxAge?: number
): Response {
  return withHeaders(response, securityHeaders(nonce, formTargets, hstsMaxAge));
}
