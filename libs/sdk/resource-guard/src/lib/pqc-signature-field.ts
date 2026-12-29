/**
 * The `PQC-Signature` request field (ADR-022 §3, #1233).
 *
 * A client that received an access token's detached ML-DSA signature in the
 * token response (`access_token_pqc_signature`) may pass it to the resource
 * server with the token:
 *
 * ```http
 * Authorization: Bearer eyJhbGciOiJFZERTQSIs...
 * PQC-Signature: :g0e4CKA...:
 * ```
 *
 * The value is a Structured Field Byte Sequence (RFC 9651 §3.3.5): the raw
 * signature in standard base64 between colons. It signs the access token in
 * the `Authorization` field of the same request and nothing else. The guard
 * reads it first, in `jwt` mode, for a token that asserts a post-quantum
 * signature (ADR-022 §4), and a field that does not parse or does not verify
 * refuses the request: a client that sends a wrong signature has made an
 * error, and falling back to another source would hide it.
 */

import { InvalidTokenError } from './errors.js';

/** The field's name, lower-cased as Node.js and Fastify key request headers. */
export const PQC_SIGNATURE_FIELD = 'pqc-signature';

/** Why a request is refused when its `PQC-Signature` field does not parse. */
export const PQC_SIGNATURE_FIELD_REFUSAL =
  'PQC-Signature field is not a byte sequence';

/**
 * The longest field value read. An ML-DSA-87 signature is 6174 characters
 * with its colons; anything far longer is refused before it is matched.
 */
const FIELD_MAX_LENGTH = 16 * 1024;

/**
 * A Byte Sequence Item with no parameters, after RFC 9651 §4.2: leading and
 * trailing spaces, a colon, the base64 alphabet with its padding at the end,
 * a colon. QAuth defines no parameters for the field, so one that carries
 * any does not parse. Anchored, over disjoint character classes: linear.
 */
const BYTE_SEQUENCE = /^ *:([A-Za-z0-9+/]*)(={0,2}): *$/;

/**
 * The field as the request carries it, or `undefined` when it has none. A
 * field sent on several lines is combined with `", "` (RFC 9110 §5.3), as
 * Node.js combines it, and then does not parse.
 */
export function presentedPqcSignatureField(
  value: string | readonly string[] | null | undefined
): string | undefined {
  if (value === undefined || value === null) {
    return undefined;
  }
  if (typeof value === 'string') {
    return value;
  }
  return value.length === 0 ? undefined : value.join(', ');
}

/**
 * The signature a field carries, as unpadded base64url, the form the other
 * sources hand it out in. Its length is checked when it is verified.
 *
 * @throws {InvalidTokenError} when the value is not a Byte Sequence.
 */
export function signatureOfPqcSignatureField(value: string): string {
  const match =
    value.length <= FIELD_MAX_LENGTH ? BYTE_SEQUENCE.exec(value) : null;
  const content = match?.[1];
  const padding = match?.[2] ?? '';
  if (
    content === undefined ||
    content.length === 0 ||
    // Padding, when present, completes the last group (RFC 4648 §3.2); a
    // value without it may leave two or three characters in the last group,
    // never one (RFC 9651 §4.2.7 asks parsers to accept missing padding).
    (padding.length > 0
      ? (content.length + padding.length) % 4 !== 0
      : content.length % 4 === 1)
  ) {
    throw new InvalidTokenError(PQC_SIGNATURE_FIELD_REFUSAL);
  }
  return content.replace(/\+/g, '-').replace(/\//g, '_');
}
