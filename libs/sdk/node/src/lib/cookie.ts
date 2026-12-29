/**
 * The login cookie: it binds a callback to the browser that started the
 * sign-in (#598). Its value is the random key of the pending login, so it
 * holds no state, nonce or verifier itself.
 */

/** A cookie name: an RFC 6265 token. */
const COOKIE_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/** The login cookie's attributes. */
export interface LoginCookie {
  readonly name: string;
  readonly secure: boolean;
}

/** Whether `name` can name a cookie. */
export function isCookieName(name: string): boolean {
  return COOKIE_NAME.test(name);
}

/**
 * A `Set-Cookie` value for the login cookie: host-only, `Path=/`, `HttpOnly`,
 * `SameSite=Lax` (sent on the top-level redirect back from the authorization
 * server, never on a cross-site subrequest) and `Secure` unless the
 * configuration turned it off for plain-http development.
 */
export function serializeLoginCookie(
  cookie: LoginCookie,
  value: string,
  maxAgeSeconds: number
): string {
  const parts = [
    `${cookie.name}=${value}`,
    'Path=/',
    `Max-Age=${maxAgeSeconds}`,
    'HttpOnly',
    'SameSite=Lax',
  ];
  if (cookie.secure) parts.push('Secure');
  return parts.join('; ');
}

/** A `Set-Cookie` value that removes the login cookie. */
export function clearLoginCookie(cookie: LoginCookie): string {
  return serializeLoginCookie(cookie, '', 0);
}

/**
 * `text` without the SP and HTAB a browser strips around a cookie-pair's name
 * and value (RFC 6265 §5.2), and nothing else. Not `String.prototype.trim()`:
 * that also removes U+00A0, which is how Node's latin-1 header decoding
 * delivers the byte 0xA0. A browser keeps that byte as part of the name, so
 * `<A0>__Host-x` does not start with `__Host-` there, and a sibling host may
 * set it with `Domain=`; trimming it would read that cookie as the `__Host-`
 * one. A loop rather than a regex: `[ \t]+$` backtracks quadratically on a
 * long run of spaces.
 */
function stripCookieWhitespace(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && (text[start] === ' ' || text[start] === '\t'))
    start += 1;
  while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t'))
    end -= 1;
  return text.slice(start, end);
}

/**
 * The value of cookie `name` in a `Cookie` header, or `undefined`. When the
 * header names it more than once, as a browser may when cookies of two paths
 * share a name, there is no telling which one is ours: `undefined`. A name is
 * matched as the browser sent it, with only SP and HTAB stripped around it
 * ({@link stripCookieWhitespace}).
 */
export function readCookie(
  header: string | null,
  name: string
): string | undefined {
  if (header === null) return undefined;
  let found: string | undefined;
  let count = 0;
  for (const pair of header.split(';')) {
    const separator = pair.indexOf('=');
    if (separator === -1) continue;
    if (stripCookieWhitespace(pair.slice(0, separator)) !== name) continue;
    count += 1;
    found = stripCookieWhitespace(pair.slice(separator + 1));
  }
  return count === 1 && found !== '' ? found : undefined;
}
