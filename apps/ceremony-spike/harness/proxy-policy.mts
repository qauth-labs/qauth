/**
 * The header rules the spike's proxy sets on every `/ui/*` response, replacing
 * whatever the app sent (ADR-019 Decision 5). Pure functions, so the unit test
 * holds them without a server.
 */

/**
 * The static policy of ADR-019 Decision 5, as #471 states it: scripts from the
 * realm origin only, with no nonce, so no inline script runs;
 * `frame-ancestors 'none'`. Styles from 'self' only, so an inline `style`
 * attribute is refused too (ADR-020 §6). `report-uri` sends each violation to
 * the proxy, which keeps it for the checks.
 */
export const SPIKE_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  'report-uri /__spike/csp-report',
].join('; ');

/**
 * The same policy with `form-action 'self'`, the directive the reference
 * proxy configuration (#575) adds. The checks run the success redirect under
 * it too.
 */
export const SPIKE_POLICY_WITH_FORM_ACTION = `${SPIKE_POLICY}; form-action 'self'`;

/**
 * A fingerprinted asset the proxy may let browsers keep (ADR-019 Decision 5,
 * "What may be cached"): the pattern the record states, under `/ui/assets/`.
 */
export const HASHED_ASSET_PATH =
  /^\/ui\/assets\/(?:[A-Za-z0-9._-]+-)?[A-Za-z0-9_-]{8,}\.(?:js|mjs|css|woff2|woff|svg|png|jpg|jpeg|gif|webp|avif|ico)$/;

/** What the proxy knows of a `/ui/*` response when it sets its headers. */
export interface UiResponse {
  readonly method: string;
  readonly path: string;
  readonly status: number;
  readonly setsCookie: boolean;
}

/**
 * The `Cache-Control` of a `/ui/*` response: immutable for a hashed asset
 * answered `200` or `304` to a `GET` or `HEAD` that sets no cookie,
 * `no-store` for everything else.
 */
export function cacheControlOf(response: UiResponse): string {
  const cacheable =
    (response.method === 'GET' || response.method === 'HEAD') &&
    (response.status === 200 || response.status === 304) &&
    !response.setsCookie &&
    HASHED_ASSET_PATH.test(response.path);
  return cacheable ? 'public, max-age=31536000, immutable' : 'no-store';
}

/** Every header the proxy sets on a `/ui/*` response, replacing the app's. */
export function uiResponseHeaders(
  response: UiResponse,
  policy: string
): Record<string, string> {
  return {
    'content-security-policy': policy,
    'referrer-policy': 'no-referrer',
    'cache-control': cacheControlOf(response),
  };
}

/** QAuth's cookies, which the proxy strips from every request to `/ui/*`. */
const QAUTH_COOKIE = /^__Host-qauth_/;

/** A `Cookie` header without QAuth's cookies, or `undefined` when none is left. */
export function stripQauthCookies(
  header: string | undefined
): string | undefined {
  if (header === undefined) return undefined;
  const kept = header
    .split(';')
    .map((pair) => pair.trim())
    .filter((pair) => pair !== '' && !QAUTH_COOKIE.test(pair));
  return kept.length > 0 ? kept.join('; ') : undefined;
}

/** Whether a request path belongs to the ceremony app: `/ui` and below. */
export function isUiPath(path: string): boolean {
  return path === '/ui' || path.startsWith('/ui/');
}
