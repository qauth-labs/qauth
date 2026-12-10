/**
 * The few names of the Interaction API contract the ceremony app's server
 * code needs, written out so the server bundle does not carry the contract
 * library (which builds the whole OpenAPI document when it loads).
 * `contract.test.ts` holds each equal to `@qauth-labs/shared-interaction-contract`.
 */

/** An interaction id: 43 base64url characters, 32 random bytes (`ceremonyPagePath`'s check). */
export const INTERACTION_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/**
 * `TRACE_ID_PATTERN`: what a `trace_id` may hold, printable ASCII but space,
 * `"`, `<` and `>`. The contract writes it with two ranges across
 * punctuation (`#-;`, `?-~`); here each character is named, so the class
 * reads without counting code points. The test compares the two on every
 * character.
 */
export const TRACE_ID_PATTERN = /^[!#$%&'()*+,\-./0-9:;=?@A-Z[\\\]^_`a-z{|}~]+$/;

/** `TRACE_ID_MAX_LENGTH`. */
export const TRACE_ID_MAX_LENGTH = 128;

/** `isTraceId`: whether a value is one a `trace_id` can carry. */
export function isTraceId(value: unknown): value is string {
  return (
    typeof value === 'string' && value.length <= TRACE_ID_MAX_LENGTH && TRACE_ID_PATTERN.test(value)
  );
}
