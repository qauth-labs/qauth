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
 */
export function contentSecurityPolicy(nonce: string): string {
  return [
    "default-src 'none'",
    `script-src 'self' 'nonce-${nonce}'`,
    "style-src 'self'",
    "img-src 'self'",
    "font-src 'self'",
    "connect-src 'self'",
    "form-action 'self'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
}

/** What each answer carries, by header. */
export function securityHeaders(nonce: string): Readonly<Record<string, string>> {
  return {
    'content-security-policy': contentSecurityPolicy(nonce),
    // No page of the console is the referrer of a request elsewhere: a
    // console URL may name a session, a client or a user.
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
  };
}

/**
 * `response` with the security headers set, replacing any of the same name.
 * The answer is copied, so a response whose headers cannot change (one
 * `fetch` returned) gets them too.
 */
export function withSecurityHeaders(response: Response, nonce: string): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(securityHeaders(nonce))) headers.set(name, value);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
