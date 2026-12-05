import { assertsPqc } from '@qauth-labs/core-crypto';
import type { HybridSignedToken } from '@qauth-labs/fastify-plugin-jwt';
import { PqcSignatureUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import {
  keepPqcSignature,
  type PqcSignatureKeys,
  pqcSignatureKeysOf,
  readPqcSignature,
  type StoredPqcSignature,
} from './pqc-signature-store';
import { withEventReason } from './user-events';

export type { StoredPqcSignature } from './pqc-signature-store';

/**
 * Live hybrid (Ed25519 + ML-DSA-65) access-token issuance and PQC-material
 * delivery (ADR-005, #275; ADR-022).
 *
 * ## Why the PQC signature is stored, not returned
 *
 * A hybrid token's detached ML-DSA-65 signature is a fixed ~4412 base64url
 * bytes — over a 4 KB cookie and a 2 KB URL budget on its own. So the bearer
 * token handed to a client stays the plain ~1 KB Ed25519 compact JWS
 * (`HybridSignedToken.token`), and the PQC component is kept server-side under
 * the digest of the token's JWS Signing Input (ADR-022 §2, #1232,
 * `helpers/pqc-signature-store.ts`). A verifier fetches it by that digest from
 * the reference endpoint `GET /pqc/signature`, with no credentials, or a
 * resource server receives it in RFC 7662 introspection.
 *
 * The store entry carries the SAME TTL as the token, so it self-evicts on
 * expiry and can never outlive the credential it describes.
 */

/**
 * Sign an access token, choosing the hybrid or classical signer according to
 * the server's `HYBRID_SIGNING_ENABLED` posture, and return the compact JWS to
 * put on the wire.
 *
 * The returned string is byte-shaped identically in both modes — a hybrid
 * bearer IS an ordinary Ed25519 JWS — so every caller and every existing client
 * integration is unaffected by the flag. When hybrid is on, the detached PQC
 * signature is kept for delivery (ADR-022) as a side effect.
 *
 * A store failure is deliberately NOT swallowed: issuing a token whose PQC
 * component is unretrievable would silently downgrade the deployment's posture
 * to classical-only, which is exactly what #248 F1 exists to prevent.
 *
 * @param fastify - Server instance (jwtUtils + redis).
 * @param realm - The realm the token is issued in: its keys sign it, and its
 *   issuer is the `iss` (#491).
 * @param payload - Access-token claims, as accepted by `signAccessToken`.
 * @returns The compact Ed25519 JWS to return as `access_token`.
 */
export async function issueAccessToken(
  fastify: FastifyInstance,
  realm: { readonly id: string },
  payload: Parameters<FastifyInstance['jwtUtils']['signAccessToken']>[1]
): Promise<string> {
  if (!fastify.jwtUtils.isHybridSigningEnabled()) {
    return fastify.jwtUtils.signAccessToken(realm, payload);
  }

  const hybrid = await fastify.jwtUtils.signHybridAccessToken(realm, payload);
  await storePqcSignature(fastify, realm, hybrid);
  return hybrid.token;
}

/**
 * Keep the detached PQC signature of a freshly minted hybrid token under the
 * digest of its JWS Signing Input, with a TTL matching the token's remaining
 * lifetime.
 *
 * `jti`/`exp` are read via an unverified decode, which is safe here and ONLY
 * here: the token was produced by this process microseconds earlier, so there
 * is no untrusted input to validate. Nothing on the verification path ever
 * decodes unverified.
 */
async function storePqcSignature(
  fastify: FastifyInstance,
  realm: { readonly id: string },
  hybrid: HybridSignedToken
): Promise<void> {
  const { jti, exp } = fastify.jwtUtils.decodeTokenUnsafe(hybrid.token);
  // #248 F1 made a signed `pqc_alg` binding, so a hybrid token whose detached
  // signature was never stored is not a degraded token — it is an UNVERIFIABLE
  // one at every PQC-aware verifier. Both branches below therefore throw rather
  // than return: handing back a token we know cannot be verified is the silent
  // downgrade this module exists to prevent.
  //
  // The entry is kept under the digest, not the `jti` (#1232), but every hybrid
  // token carries a random `jti` (ADR-022 §2): without one, a party that can
  // guess every claim could compute the digest and learn from the reference
  // endpoint that the token exists. The own check refuses a token without one.
  if (!jti) {
    throw new Error(
      'storePqcSignature: hybrid token has no jti — refusing to issue a token whose digest its claims could predict.'
    );
  }

  const nowSeconds = Date.now() / 1000;
  const expiresAt = exp ?? Math.floor(nowSeconds) + fastify.jwtUtils.getAccessTokenLifespan();
  const ttlSeconds = Math.ceil(expiresAt - nowSeconds);
  if (ttlSeconds <= 0) {
    throw new Error('storePqcSignature: hybrid token is already expired — refusing to issue it.');
  }

  await keepPqcSignature(fastify, realm, hybrid, expiresAt, ttlSeconds);
}

/**
 * Whether a token's protected header makes a PQC assertion: whether it carries
 * `pqc_ver`, `pqc_alg` or `pqc_kid` (#740). A token signed before #740 carries
 * only the last two, so it still finds its stored signature.
 *
 * Only ever called on a token that already passed Ed25519 verification, so the
 * header is authenticated: a member present here was put there by this
 * issuer. Malformed input simply answers `false`.
 */
function advertisesPqc(compactJws: string): boolean {
  try {
    const [encodedHeader] = compactJws.split('.');
    if (!encodedHeader) return false;
    const header: unknown = JSON.parse(Buffer.from(encodedHeader, 'base64url').toString('utf-8'));
    return (
      typeof header === 'object' &&
      header !== null &&
      !Array.isArray(header) &&
      assertsPqc(header as Record<string, unknown>)
    );
  } catch {
    return false;
  }
}

/**
 * Look up the detached PQC signature of a verified token: under its digest,
 * else, for a token issued before #1232, under its `jti`.
 *
 * Returns `undefined` when the token predates hybrid issuance, the entry has
 * expired, or the stored value is unparseable. The caller then simply omits the
 * PQC fields — introspection of the classical component is unaffected, so a
 * lookup miss degrades availability of the PQC material, never the correctness
 * of the `active` decision.
 *
 * ## Retrieval is deliberately NOT gated on `isHybridSigningEnabled()`
 *
 * Gating lookup on the current issuance posture turns `HYBRID_SIGNING_ENABLED`
 * into a one-way door. Since #248 F1 a signed `pqc_alg` is BINDING, so every
 * still-valid token minted while the flag was on would start failing at every
 * PQC-aware verifier the instant the flag flipped off — a hard outage lasting a
 * full access-token lifetime, not a graceful degradation to classical-only.
 *
 * Serving whatever is stored keeps rollback safe: the store is TTL-bounded, so
 * it self-drains one token lifetime after issuance stops, and a deployment that
 * never issued hybrid tokens simply has no entries to serve.
 *
 * The lookup is instead gated on the TOKEN itself: only a token whose (already
 * Ed25519-verified) protected header advertises `pqc_alg` can have stored PQC
 * material, so a classical token costs no store round-trip. That gate is a
 * per-token fact, not a per-deployment posture, which is what makes it safe
 * across a flag flip.
 *
 * @param verifiedToken - The compact JWS that ALREADY passed
 *   `verifyAccessToken`. Its header is read only after that verification, so
 *   this is authenticated input, not an unsafe decode of attacker-controlled
 *   data.
 * @param jti - The verified token's `jti`, under which a signature kept
 *   before #1232 is found until it expires.
 */
export async function getPqcSignature(
  fastify: FastifyInstance,
  verifiedToken: string,
  jti: string | undefined
): Promise<StoredPqcSignature | undefined> {
  if (!advertisesPqc(verifiedToken)) return undefined;

  try {
    // The store READ is inside the try alongside the parse: a Redis outage
    // must degrade exactly like a miss, not surface as a 500 from
    // /oauth/introspect. Swallowing here does not weaken anything — since
    // #248 F1 a token whose signed header advertises `pqc_alg` is REJECTED by
    // a PQC-aware verifier when the detached signature is absent, so the
    // failure still lands closed at the resource server. With hybrid signing
    // on, introspection has read the store once already to decide `active`
    // (#1187, {@link lookupPqcSignature}), which fails closed on an outage;
    // this second read only hands the signature out.
    return await readPqcSignature(fastify, pqcSignatureKeysOf(verifiedToken, jti));
  } catch {
    // An unreachable store — treat it exactly as a miss.
  }
  return undefined;
}

/**
 * The event name of the log line a signature store outage writes (#1187).
 * Operators alert on it: while it lasts, hybrid mode refuses every token of
 * the server's own.
 */
export const PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT = 'pqc_signature_store_unavailable';

/**
 * The stored ML-DSA-65 signature of one of this server's hybrid tokens, by its
 * digest (and, for a token issued before #1232, its `jti`), for the JWT
 * plugin's own-token check (`pqcSignatureLookup`, #1187).
 *
 * Unlike {@link getPqcSignature}, which only hands the signature out and
 * treats an outage as a miss, this one decides whether a token is accepted, so
 * it fails CLOSED: an unreachable store throws
 * {@link PqcSignatureUnavailableError} (tagged `pqc_signature_unavailable`
 * for the routes' failure events), after an error-level log line named
 * {@link PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT}. It never answers as if the
 * token were classical. A missing or unparseable entry is `undefined`: the
 * plugin refuses that token.
 *
 * Not gated on the token's header (unlike {@link getPqcSignature}): the plugin
 * calls it only with hybrid signing on and only after the Ed25519 half
 * verified, and a token with no `pqc_alg` must be refused, not skipped.
 */
export async function lookupPqcSignature(
  fastify: FastifyInstance,
  keys: PqcSignatureKeys
): Promise<StoredPqcSignature | undefined> {
  try {
    return await readPqcSignature(fastify, keys);
  } catch (error) {
    fastify.log.error(
      { event: PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT, err: error },
      'the ML-DSA-65 signature store cannot be read: tokens of this server are refused until it answers'
    );
    throw withEventReason(
      new PqcSignatureUnavailableError({ cause: error }),
      'pqc_signature_unavailable'
    );
  }
}
