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
 * The value of cookie `name` in a `Cookie` header, or `undefined`. When the
 * header names it more than once, as a browser may when cookies of two paths
 * share a name, there is no telling which one is ours: `undefined`.
 */
export function readCookie(header: string | null, name: string): string | undefined {
  if (header === null) return undefined;
  let found: string | undefined;
  let count = 0;
  for (const pair of header.split(';')) {
    const separator = pair.indexOf('=');
    if (separator === -1) continue;
    if (pair.slice(0, separator).trim() !== name) continue;
    count += 1;
    found = pair.slice(separator + 1).trim();
  }
  return count === 1 && found !== '' ? found : undefined;
}
