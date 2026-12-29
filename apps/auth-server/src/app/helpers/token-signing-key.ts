import { isMlDsaAlgorithm } from '@qauth-labs/core-crypto';
import type {
  AccessTokenSigningAlgorithm,
  IdTokenAlgorithm,
} from '@qauth-labs/fastify-plugin-jwt';
import type { FastifyInstance } from 'fastify';

/**
 * WHETHER THE REALM SIGNS A TOKEN IN AN ALGORITHM NOW (#1177, #1241).
 *
 * The check the token endpoint makes before it spends an authorization code
 * on a token in a client's or a resource's own algorithm, and the admin API
 * before it stores a resource's. A file of its own: it reads the jwt plugin,
 * and the routes that import `access-token-algorithm.ts` for its audience
 * rules (the authorization request, upstream sign-in) need no such plugin
 * (`route-manifest.ts`).
 */

/** The caller role the auth server names on the signer, as the JWT plugin does. */
const SIGNER_CALLER = 'local';

/**
 * Whether the realm holds an active key of `algorithm` that signs tokens:
 * its `token_signing` key of a classical algorithm, or its
 * `ml_dsa_token_signing` key of an ML-DSA set (#1241), never the ML-DSA key
 * of a hybrid pair. One the signer would sign a token of it with now.
 *
 * An ML-DSA set counts only while `SIGNING_ALGORITHM_MODE` enables it too:
 * the signer refuses a key of a set the mode no longer names, so the check
 * reads the jwt plugin's list of the sets it signs plain tokens with, the
 * enabled ones it holds an active key of. Without it, a token request
 * would spend its authorization code before the signer refused the token.
 */
export async function realmHoldsActiveTokenKey(
  fastify: Pick<FastifyInstance, 'signer' | 'jwtUtils'>,
  realmId: string,
  algorithm: AccessTokenSigningAlgorithm | IdTokenAlgorithm
): Promise<boolean> {
  if (isMlDsaAlgorithm(algorithm)) {
    const signable: readonly string[] =
      await fastify.jwtUtils.getIdTokenSigningAlgorithms({
        id: realmId,
      });
    return signable.includes(algorithm);
  }
  const keys = await fastify.signer.getVerificationKeys(
    SIGNER_CALLER,
    realmId,
    'token_signing'
  );
  return keys.some(
    (key) => key.status === 'active' && key.algorithm === algorithm
  );
}
