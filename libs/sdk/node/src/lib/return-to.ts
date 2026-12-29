/**
 * Where to send the user after the sign-in: a path on this site, never
 * another origin (#598). An absolute URL (`https://evil.example`), a
 * protocol-relative one (`//evil.example`) and the forms a browser reads as
 * one (`/\evil.example`, a tab or newline between the slashes) are refused, so
 * a login link cannot become an open redirect.
 */

/** The longest `returnTo` accepted. */
export const RETURN_TO_MAX_LENGTH = 2048;

/** A placeholder origin to resolve a relative path against; never reached. */
const BASE = 'https://return-to.invalid';

/**
 * `value` as a path on this site, normalised (`/a/../b` becomes `/b`), or
 * `undefined` when it is not one.
 */
export function safeReturnTo(value: string): string | undefined {
  if (value.length === 0 || value.length > RETURN_TO_MAX_LENGTH)
    return undefined;
  if (!value.startsWith('/')) return undefined;
  // Controls, spaces and backslashes: browsers drop tabs and newlines inside
  // a URL and read `\` as `/`, so `/\t/evil.example` and `/\evil.example`
  // would leave the site.
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (unit <= 0x20 || unit === 0x7f || unit === 0x5c) return undefined;
  }
  let resolved: URL;
  try {
    resolved = new URL(value, BASE);
  } catch {
    return undefined;
  }
  if (resolved.origin !== BASE) return undefined;
  const path = `${resolved.pathname}${resolved.search}${resolved.hash}`;
  // `/.//evil.example` resolves to the path `//evil.example`, which a
  // Location header would read as another host.
  if (!path.startsWith('/') || path.startsWith('//')) return undefined;
  return path;
}
