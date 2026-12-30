/**
 * Decoding a test token in the browser (#715): the flow test console shows
 * the header and claims of the access token and the ID token a run got,
 * decoded on the developer's own page. Decoding is reading, not checking: no
 * signature is verified here, and the page says so.
 *
 * A compact JWS (RFC 7515 §7.1) is three base64url parts joined by dots; its
 * header and payload are JSON. A compact JWE has five parts and its payload
 * is encrypted, so only its header is read. Anything else is no JWT, as an
 * opaque access token is.
 */

/** A token decoded for display. */
export type DecodedToken =
  | {
      readonly kind: 'jws';
      readonly header: Readonly<Record<string, unknown>>;
      readonly payload: Readonly<Record<string, unknown>>;
    }
  | { readonly kind: 'jwe'; readonly header: Readonly<Record<string, unknown>> }
  | { readonly kind: 'opaque' };

const BASE64URL = /^[A-Za-z0-9_-]*$/;

/** The bytes of a base64url string (RFC 4648 §5, no padding), or `undefined`. */
function base64urlBytes(part: string): Uint8Array | undefined {
  if (!BASE64URL.test(part) || part.length % 4 === 1) return undefined;
  const base64 = part.replace(/-/g, '+').replace(/_/g, '/');
  try {
    const binary = atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes;
  } catch {
    return undefined;
  }
}

/** The JSON object a base64url part holds, or `undefined`. */
function jsonObject(part: string): Record<string, unknown> | undefined {
  const bytes = base64urlBytes(part);
  if (bytes === undefined) return undefined;
  try {
    const value: unknown = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    );
    return typeof value === 'object' && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

/** Decode `token` for display, without checking its signature. */
export function decodeToken(token: string): DecodedToken {
  const parts = token.split('.');
  if (parts.length === 3) {
    const header = jsonObject(parts[0] ?? '');
    const payload = jsonObject(parts[1] ?? '');
    if (header !== undefined && payload !== undefined)
      return { kind: 'jws', header, payload };
  }
  if (parts.length === 5) {
    const header = jsonObject(parts[0] ?? '');
    if (header !== undefined) return { kind: 'jwe', header };
  }
  return { kind: 'opaque' };
}

/** The claims that are NumericDate times (RFC 7519 §4.1), shown as dates too. */
export const TIME_CLAIMS: readonly string[] = [
  'exp',
  'iat',
  'nbf',
  'auth_time',
];

/** A NumericDate as an ISO 8601 time, or `undefined` when it is not one. */
export function numericDate(value: unknown): string | undefined {
  if (typeof value !== 'number' || !Number.isFinite(value)) return undefined;
  const date = new Date(value * 1000);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}
