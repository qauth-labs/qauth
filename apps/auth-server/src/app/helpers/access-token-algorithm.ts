import { isMlDsaAlgorithm } from '@qauth-labs/core-crypto';
import type { AccessTokenSigningAlgorithm, IdTokenAlgorithm } from '@qauth-labs/fastify-plugin-jwt';
import { isReservedAudience } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import type { RegisteredResources } from './protected-resources';

/**
 * THE ALGORITHM OF AN ACCESS TOKEN (#1177, ADR-001 as amended 2026-12-06).
 *
 * Every access token is signed with the realm's own algorithm, its classical
 * key's (EdDSA, or ES384 on a realm whose key is P-384, #1245), unless a
 * registered protected resource (#1087) asked for another: `RS256`, signed
 * with the realm's active RS256 `token_signing` key, the key of its ID
 * tokens, for a resource server that verifies RSA signatures only; or
 * (#1241) `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, a plain ML-DSA JWS signed
 * with the realm's `ml_dsa_token_signing` key of the set, for a resource
 * server that verifies ML-DSA: a token with no classical signature.
 *
 * - **Per audience.** A registered resource gives its own algorithm. Every
 *   other audience takes the realm's own: a resource the realm did not
 *   register, a client's default audience, and QAuth's own `urn:qauth:aud:`
 *   audiences, which are never a registered resource, so a token for a QAuth
 *   API is never RS256.
 * - **One algorithm per token.** A token is one credential for every
 *   audience it names. A request whose audiences take different algorithms
 *   is refused (`invalid_target`, at `/oauth/authorize` and at the token
 *   endpoint): QAuth never picks one of them for both.
 * - **Listed clients only.** A resource that asked for RS256 is often a
 *   third party that trusts a token by its issuer and audience alone, as a
 *   workload identity federation does, whichever client it was issued to.
 *   So a token for it is issued only to a client whose operator-set list
 *   names it ({@link unlistedAlgorithmResources}), as a QAuth API audience is
 *   (`unlistedReservedAudiences`); any other client is refused
 *   (`invalid_target`, at `/oauth/authorize` and at the token endpoint).
 * - **No fallback.** A token for a resource that asked for an algorithm is
 *   signed with it or not at all: a realm without an active key of it is
 *   refused the token (`server_error`), never handed one the resource would
 *   refuse.
 *
 * The server's own verifiers take no RS256 access token: it is meant for the
 * resource that asked for it (`accessTokenKeys` in the JWT plugin). They do
 * take a plain ML-DSA one, under a set the operator enabled, so that
 * introspection answers for it (#1241).
 */

/** What signs a token for an audience set: the realm's own algorithm, another, or nothing. */
export type AccessTokenAlgorithmChoice =
  /** The realm's own algorithm: no registered resource among the audiences asked for another. */
  | { readonly kind: 'realm' }
  /** Every audience takes `algorithm`: each a registered resource that asked for it. */
  | { readonly kind: 'algorithm'; readonly algorithm: AccessTokenSigningAlgorithm }
  /** The audiences take different algorithms: no one token serves them all. */
  | { readonly kind: 'conflict' };

/**
 * The algorithm `audience` takes: the one its registration names, or `null`
 * for the realm's own. A QAuth API audience takes the realm's own, whatever
 * a registration that names it says: the writers refuse to register one, and
 * a row written by hand does not change that.
 */
function algorithmOfAudience(
  audience: string,
  registered: RegisteredResources
): AccessTokenSigningAlgorithm | null {
  if (isReservedAudience(audience)) return null;
  const resource = registered.find((candidate) => candidate.resource === audience);
  const algorithm = resource?.accessTokenSigningAlg;
  return algorithm === 'RS256' || isMlDsaAlgorithm(algorithm) ? algorithm : null;
}

/**
 * The algorithm an access token whose `aud` is `aud` is signed with, by the
 * realm's registered resources `registered`.
 */
export function accessTokenAlgorithmOf(
  aud: string | readonly string[],
  registered: RegisteredResources
): AccessTokenAlgorithmChoice {
  const audiences = typeof aud === 'string' ? [aud] : aud;
  const algorithms = new Set(
    audiences.map((audience) => algorithmOfAudience(audience, registered))
  );
  if (algorithms.size > 1) return { kind: 'conflict' };
  const [algorithm] = algorithms;
  return algorithm === undefined || algorithm === null
    ? { kind: 'realm' }
    : { kind: 'algorithm', algorithm };
}

/**
 * Whether the realm's registered resources need to be read to decide the
 * algorithm of a token for `aud`: not when every audience is a QAuth API
 * audience, which always takes the realm's own.
 */
export function needsRegisteredResources(aud: string | readonly string[]): boolean {
  const audiences = typeof aud === 'string' ? [aud] : aud;
  return audiences.some((audience) => !isReservedAudience(audience));
}

/**
 * The audiences of `aud` a client is not issued a token for: each a
 * registered resource that asked for an algorithm of its own, which
 * `listed`, the client's operator-set list, does not name. That list is the
 * client's stored `audience`, never its id, on every grant but the JWT
 * bearer grant, whose list is the client's ID-JAG targets (ADR-011). A
 * dynamically registered client lists nothing, since registration stores no
 * `audience`; a CIMD client lists what its `cimd_clients` entry gives it.
 * Anything but an array lists nothing, so a malformed value never matches.
 */
export function unlistedAlgorithmResources(
  listed: readonly string[] | null | undefined,
  aud: string | readonly string[],
  registered: RegisteredResources
): string[] {
  const named = new Set<string>(Array.isArray(listed) ? listed : []);
  return [aud]
    .flat()
    .filter(
      (audience) => algorithmOfAudience(audience, registered) !== null && !named.has(audience)
    );
}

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
    const signable: readonly string[] = await fastify.jwtUtils.getIdTokenSigningAlgorithms({
      id: realmId,
    });
    return signable.includes(algorithm);
  }
  const keys = await fastify.signer.getVerificationKeys(SIGNER_CALLER, realmId, 'token_signing');
  return keys.some((key) => key.status === 'active' && key.algorithm === algorithm);
}

/** The reason of the failure event of a token refused for want of its key. */
export const ACCESS_TOKEN_KEY_MISSING_REASON = 'access_token_signing_key_missing';

/**
 * The reason of the failure event of a request for a resource with an
 * algorithm of its own that the client does not list: the reason the
 * `client_credentials` grant gives a resource outside the client's audience.
 */
export const RESOURCE_NOT_LISTED_REASON = 'resource_outside_client_audience';

/** What a client is told when it asks for such a resource. */
export const RESOURCE_NOT_LISTED_DESCRIPTION =
  'requested resource is outside the client audience allowlist';

/** The reason of the failure event of a request whose audiences take different algorithms. */
export const AUDIENCE_ALGORITHM_CONFLICT_REASON = 'audience_algorithm_conflict';

/** What a client is told when its audiences take different algorithms. */
export const AUDIENCE_ALGORITHM_CONFLICT_DESCRIPTION =
  'the requested audiences take access tokens signed with different algorithms: request a token for each';
