import type { IdTokenSigningOptions } from '@qauth-labs/fastify-plugin-jwt';
import { isIdTokenSignedResponseAlg } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { realmHoldsActiveTokenKey } from './access-token-algorithm';
import { withEventReason } from './user-events';

/**
 * THE ALGORITHM OF A CLIENT'S ID TOKENS (#1241, ADR-022 as amended
 * 2026-12-06).
 *
 * A client that registered `id_token_signed_response_alg` (OpenID Connect
 * Dynamic Client Registration 1.0 §2) gets its ID tokens in that algorithm:
 * `RS256`, `ES384` or `EdDSA` with the realm's `token_signing` key of it, or
 * an ML-DSA set as a plain ML-DSA JWS with its `ml_dsa_token_signing` key. A
 * client that registered none gets them by the realm's rule, as before.
 *
 * - **No fallback.** Every writer checked the value against what the realm
 *   signed with then; a key retired since is not replaced by another. A
 *   token request whose ID token the realm cannot sign in the client's
 *   algorithm is refused with `server_error`, before the code is spent, and
 *   the route's catch records `token.request_failed` with the reason
 *   {@link ID_TOKEN_KEY_MISSING_REASON}.
 * - The logout tokens QAuth sends the client follow the same rule (#624):
 *   the back-channel logout route names the same algorithm to the signer.
 */

/** The reason of the failure event of a token request refused for want of its ID token's key. */
export const ID_TOKEN_KEY_MISSING_REASON = 'id_token_signing_key_missing';

/**
 * How the ID token of `client` is signed: in its registered algorithm, or by
 * the realm's rule (`{}`) when it registered none.
 *
 * @throws Error with the event reason {@link ID_TOKEN_KEY_MISSING_REASON}
 *   (`server_error`) when the realm holds no active key of the client's
 *   algorithm, or the stored value is no ID-token algorithm at all
 */
export async function idTokenSigningOf(
  fastify: Pick<FastifyInstance, 'signer' | 'jwtUtils'>,
  realmId: string,
  client: { readonly idTokenSignedResponseAlg?: string | null }
): Promise<IdTokenSigningOptions> {
  const algorithm = client.idTokenSignedResponseAlg;
  if (algorithm === null || algorithm === undefined) return {};
  // The column's CHECK holds the same list; a value outside it signs nothing.
  if (
    !isIdTokenSignedResponseAlg(algorithm) ||
    !(await realmHoldsActiveTokenKey(fastify, realmId, algorithm))
  ) {
    throw withEventReason(
      new Error(
        `The realm holds no active key of ${String(algorithm)}, the algorithm the client registered for its ID tokens`
      ),
      ID_TOKEN_KEY_MISSING_REASON
    );
  }
  return { algorithm };
}

/**
 * What is wrong with `algorithm` as a client's `id_token_signed_response_alg`
 * in `realm` (#1241): `undefined` when it is unset or one the realm signs ID
 * tokens with now (`getIdTokenSigningAlgorithms`, every one of which its
 * discovery document lists), else the description every writer refuses it
 * with. Dynamic registration answers it as `invalid_client_metadata`, the
 * admin API and the realm file as a problem on the member.
 */
export async function idTokenAlgorithmProblem(
  fastify: Pick<FastifyInstance, 'jwtUtils'>,
  realm: { readonly id: string },
  algorithm: string | null | undefined
): Promise<string | undefined> {
  if (algorithm === null || algorithm === undefined) return undefined;
  const signable = await fastify.jwtUtils.getIdTokenSigningAlgorithms(realm);
  if ((signable as readonly string[]).includes(algorithm)) return undefined;
  return `id_token_signed_response_alg must be one of the algorithms this realm signs ID tokens with: ${signable.join(', ')}`;
}
