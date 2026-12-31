/**
 * The error codes a receiver names a SET invalid with (RFC 8935 §2.4, SSF 1.0
 * §8.1.4.1), in its answer to a push or in a poll's `setErrs`.
 */
const SET_ERROR_CODES = new Set([
  'invalid_request',
  'invalid_key',
  'invalid_issuer',
  'invalid_audience',
  'authentication_failed',
  'access_denied',
  'invalid_state',
]);

/** The error class of a code, `set_<code>`, or `undefined` for a code QAuth does not know. */
export function setErrorClass(code: unknown): string | undefined {
  return typeof code === 'string' && SET_ERROR_CODES.has(code)
    ? `set_${code}`
    : undefined;
}
