import { z } from 'zod';

/**
 * The values a client's `id_token_signed_response_alg` (OpenID Connect
 * Dynamic Client Registration 1.0 §2) takes (#1241): the algorithms QAuth
 * signs ID tokens with.
 *
 * - `RS256`, `ES384` and `EdDSA` sign with the realm's active `token_signing`
 *   key of that algorithm.
 * - `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` sign a plain ML-DSA JWS (RFC
 *   9964, fully specified under RFC 9864) with the realm's
 *   `ml_dsa_token_signing` key of the set: a token with no classical
 *   signature, which the client chose (ADR-022, amended 2026-12-06).
 *
 * A value this schema takes is not yet one a realm signs with: every writer
 * also refuses one outside what the realm can sign ID tokens with now, as its
 * discovery document lists them. Without one (left out, or `null` on the
 * admin API), the client's ID tokens follow the realm's rule.
 */
export const idTokenSignedResponseAlgSchema = z.enum([
  'RS256',
  'ES384',
  'EdDSA',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
]);

/** An algorithm {@link idTokenSignedResponseAlgSchema} takes. */
export type IdTokenSignedResponseAlg = z.infer<
  typeof idTokenSignedResponseAlgSchema
>;

/** The algorithms {@link idTokenSignedResponseAlgSchema} takes, in its order. */
export const ID_TOKEN_SIGNED_RESPONSE_ALGS: readonly IdTokenSignedResponseAlg[] =
  Object.freeze([...idTokenSignedResponseAlgSchema.options]);

/** Whether `value` is one of {@link ID_TOKEN_SIGNED_RESPONSE_ALGS}. */
export function isIdTokenSignedResponseAlg(
  value: unknown
): value is IdTokenSignedResponseAlg {
  return ID_TOKEN_SIGNED_RESPONSE_ALGS.some((candidate) => candidate === value);
}
