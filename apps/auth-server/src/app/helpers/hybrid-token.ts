import {
  assertsPqc,
  isMlDsaAlgorithm,
  type PqcHbsSignatureMemberOf,
  pqcHbsSignatureMemberOf,
  type PqcSignatureMemberOf,
  pqcSignatureMemberOf,
} from '@qauth-labs/core-crypto';
import type {
  AccessTokenSigningOptions,
  HybridSignedToken,
  IdTokenPayload,
  IdTokenSigningOptions,
} from '@qauth-labs/fastify-plugin-jwt';
import { PqcSignatureUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';

import {
  keepPqcSignature,
  PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT,
  type PqcSignatureKeys,
  pqcSignatureKeysOf,
  readPqcSignature,
  type StoredPqcSignature,
} from './pqc-signature-store';
import { withEventReason } from './user-events';

export {
  PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT,
  type StoredPqcSignature,
} from './pqc-signature-store';

/**
 * Live hybrid (Ed25519 + ML-DSA-65 or ML-DSA-87) access-token issuance and PQC-material
 * delivery (ADR-005, #275; ADR-022).
 *
 * ## Why the PQC signature travels beside the token, never inside it
 *
 * A hybrid token's detached ML-DSA signature is a fixed 4412 base64url
 * bytes for ML-DSA-65, 6170 for ML-DSA-87 (#1198) — over a 4 KB cookie and a
 * 2 KB URL budget on its own. So the bearer
 * token handed to a client stays the plain ~1 KB Ed25519 compact JWS
 * (`HybridSignedToken.token`), and the PQC component is kept server-side under
 * the digest of the token's JWS Signing Input (ADR-022 §2, #1232,
 * `helpers/pqc-signature-store.ts`). A verifier fetches it by that digest from
 * the reference endpoint `GET /pqc/signature`, with no credentials, or a
 * resource server receives it in RFC 7662 introspection. The body that hands
 * the token out carries it too, beside the token (ADR-022 §3, #1233,
 * {@link tokenMembers}), so the client can pass it on.
 *
 * The store entry carries the SAME TTL as the token, so it self-evicts on
 * expiry and can never outlive the credential it describes.
 */

/**
 * A token as a body hands it out: the compact JWS, and its detached ML-DSA
 * signature when the token is hybrid (ADR-022 §3, #1233).
 */
export interface IssuedToken {
  /** The compact JWS, the body's token member. */
  readonly token: string;
  /**
   * The token's detached ML-DSA signature, base64url without padding: present
   * exactly when the token is hybrid.
   */
  readonly pqcSignature?: string;
  /**
   * Its hash-based (SLH-DSA) signature, base64url without padding: present
   * when the token's set has an SLH-DSA key (ADR-022, the 2026-12-05
   * amendment). Only a body whose receiver verifies the token hands it out
   * ({@link tokenMembers}).
   */
  readonly pqcHbsSignature?: string;
}

/** The members a body hands a token out in: the token, and its signature when it is hybrid. */
export type TokenMembers<M extends string> = { [K in M]: string } & {
  [K in PqcSignatureMemberOf<M>]?: string;
} & { [K in PqcHbsSignatureMemberOf<M>]?: string };

/**
 * Sign an access token, choosing the hybrid or classical signer according to
 * the server's `HYBRID_SIGNING_ENABLED` posture, and return the compact JWS to
 * put on the wire with, for a hybrid token, its detached signature.
 *
 * The compact JWS is byte-shaped identically in both modes — a hybrid bearer IS
 * an ordinary Ed25519 JWS — so every caller and every existing client
 * integration is unaffected by the flag. When hybrid is on, the detached PQC
 * signature is also kept for delivery by reference and introspection
 * (ADR-022 §2) as a side effect, and returned for the body that hands the
 * token out ({@link tokenMembers}, ADR-022 §3).
 *
 * A store failure is deliberately NOT swallowed: issuing a token whose PQC
 * component is unretrievable would silently downgrade the deployment's posture
 * to classical-only, which is exactly what #248 F1 exists to prevent.
 *
 * A token for a registered resource that asked for RS256 (#1177,
 * `signing.algorithm`) is signed with the realm's RS256 key, hybrid while
 * hybrid signing is on (ADR-022 §5, #1235): the RS256 key leads a set of its
 * own, and a resource that verifies RSA signatures only reads the classical
 * half and ignores the rest. One that asked for an ML-DSA set (#1241) gets a
 * plain ML-DSA JWS, which carries no detached signature.
 *
 * @param fastify - Server instance (jwtUtils + redis).
 * @param realm - The realm the token is issued in: its keys sign it, and its
 *   issuer is the `iss` (#491).
 * @param payload - Access-token claims, as accepted by `signAccessToken`.
 * @param signing - The algorithm, when it is not the realm's own (#1177).
 * @returns The compact JWS to return as `access_token`, and its signature
 *   when it is hybrid.
 */
export async function issueAccessTokenWithSignature(
  fastify: FastifyInstance,
  realm: { readonly id: string },
  payload: Parameters<FastifyInstance['jwtUtils']['signAccessToken']>[1],
  signing?: AccessTokenSigningOptions
): Promise<IssuedToken> {
  // The signing options only when the resource named an algorithm (#1177),
  // so every other call is the realm's own, as before.
  const classical = () =>
    signing === undefined
      ? fastify.jwtUtils.signAccessToken(realm, payload)
      : fastify.jwtUtils.signAccessToken(realm, payload, signing);
  if (
    !fastify.jwtUtils.isHybridSigningEnabled() ||
    isMlDsaAlgorithm(signing?.algorithm)
  ) {
    return { token: await classical() };
  }

  let hybrid: HybridSignedToken;
  try {
    hybrid =
      signing === undefined
        ? await fastify.jwtUtils.signHybridAccessToken(realm, payload)
        : await fastify.jwtUtils.signHybridAccessToken(realm, payload, signing);
  } catch (error) {
    // The realm's token key has no hybrid set yet: it moves to one (#1195),
    // and signs classical access tokens until the switch. The server's own
    // check and the guard require of a token what its key's set makes, so
    // they accept these, and only these, without a post-quantum signature.
    if (!isNoHybridSetRefusal(error)) throw error;
    return { token: await classical() };
  }
  await storePqcSignature(fastify, realm, hybrid);
  return { token: hybrid.token, pqcSignature: hybrid.pqcSignature };
}

/**
 * Sign an OIDC ID token, hybrid while hybrid signing is on (ADR-022 §5,
 * #1235), and keep its detached signatures under the digest of its signing
 * input until its `exp`, as {@link issueAccessTokenWithSignature} keeps an
 * access token's. The ID token is signed with the realm's key of its
 * algorithm (RS256 when the realm has one, #309), each with its own set.
 *
 * Classical, with no signature kept or handed out, when hybrid signing is
 * off, when the client registered an ML-DSA `id_token_signed_response_alg`
 * (#1241, a plain ML-DSA token), and while the key has no set yet: it moves
 * to one (#1195), and signs classical ID tokens until the switch.
 *
 * Every ID token carries a random `jti` (ADR-022 §2), so its digest cannot be
 * computed from guessed claims.
 *
 * @returns The compact JWS for `id_token`, with its ML-DSA signature and, for
 *   a set with an SLH-DSA key, its hash-based one.
 */
export async function issueIdTokenWithSignature(
  fastify: FastifyInstance,
  realm: { readonly id: string },
  payload: IdTokenPayload,
  signing?: IdTokenSigningOptions
): Promise<IssuedToken> {
  if (
    !fastify.jwtUtils.isHybridSigningEnabled() ||
    isMlDsaAlgorithm(signing?.algorithm)
  ) {
    return {
      token: await fastify.jwtUtils.signIdToken(realm, payload, signing),
    };
  }
  let hybrid: HybridSignedToken;
  try {
    hybrid = await fastify.jwtUtils.signHybridIdToken(realm, payload, signing);
  } catch (error) {
    if (!isNoHybridSetRefusal(error)) throw error;
    return {
      token: await fastify.jwtUtils.signIdToken(realm, payload, signing),
    };
  }
  await storePqcSignature(fastify, realm, hybrid);
  return {
    token: hybrid.token,
    pqcSignature: hybrid.pqcSignature,
    ...(hybrid.pqcHbsSignature === undefined
      ? {}
      : { pqcHbsSignature: hybrid.pqcHbsSignature }),
  };
}

/**
 * Whether `error` is the signer's refusal of a hybrid token for a realm whose
 * token key has no hybrid set yet (`NO_HYBRID_SET`, #1195), from this
 * process's signer or a remote one.
 */
export function isNoHybridSetRefusal(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false;
  const { code, reason } = error as {
    readonly code?: unknown;
    readonly reason?: unknown;
  };
  return code === 'SIGNER_REQUEST_REFUSED' && reason === 'NO_HYBRID_SET';
}

/**
 * {@link issueAccessTokenWithSignature} for a caller that hands the token out
 * in no OAuth body, and so has no use for its signature: the compact JWS
 * alone. A verifier still gets the signature by reference or introspection.
 *
 * @returns The compact Ed25519 JWS.
 */
export async function issueAccessToken(
  fastify: FastifyInstance,
  realm: { readonly id: string },
  payload: Parameters<FastifyInstance['jwtUtils']['signAccessToken']>[1]
): Promise<string> {
  return (await issueAccessTokenWithSignature(fastify, realm, payload)).token;
}

/**
 * The members of a JSON or form body that hands out `issued` in `member`
 * (ADR-022 §3, #1233): the token under `member`, and for a hybrid token its
 * detached signature beside it, under the member {@link pqcSignatureMemberOf}
 * names (`access_token` → `access_token_pqc_signature`). A classical token
 * gets no signature member at all, not an empty one.
 *
 * A client that does not know the signature member ignores it (RFC 6749
 * §5.1). It may pass the access token's signature to a resource server in the
 * `PQC-Signature` request header.
 *
 * For a body only: the signature is over 4 KB, so the server never sets it in
 * a cookie, a URL or a response header.
 */
export function tokenMembers<M extends string>(
  member: M,
  issued: IssuedToken,
  options: { readonly hashBased?: boolean } = {}
): TokenMembers<M> {
  const members: Record<string, string> = { [member]: issued.token };
  if (issued.pqcSignature !== undefined) {
    members[pqcSignatureMemberOf(member)] = issued.pqcSignature;
  }
  // The hash-based signature only where the body's receiver verifies the
  // token, the ID token's and the logout token's (ADR-022, the 2026-12-05
  // amendment): `id_token_pqc_hbs_signature`, `logout_token_pqc_hbs_signature`.
  if (options.hashBased === true && issued.pqcHbsSignature !== undefined) {
    members[pqcHbsSignatureMemberOf(member)] = issued.pqcHbsSignature;
  }
  return members as TokenMembers<M>;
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
export async function storePqcSignature(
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
  const expiresAt =
    exp ?? Math.floor(nowSeconds) + fastify.jwtUtils.getAccessTokenLifespan();
  const ttlSeconds = Math.ceil(expiresAt - nowSeconds);
  if (ttlSeconds <= 0) {
    throw new Error(
      'storePqcSignature: hybrid token is already expired — refusing to issue it.'
    );
  }

  await keepPqcSignature(fastify, realm, hybrid, expiresAt, ttlSeconds);
}

/**
 * Whether a token's protected header makes a PQC assertion: whether it carries
 * `pqc_ver`, `pqc_alg` or `pqc_kid` (#740), or `pqc_hbs_alg` or `pqc_hbs_kid`
 * (#1247). A token signed before #740 carries only `pqc_alg` and `pqc_kid`,
 * so it still finds its stored signature.
 *
 * Only ever called on a token that already passed Ed25519 verification, so the
 * header is authenticated: a member present here was put there by this
 * issuer. Malformed input simply answers `false`.
 */
function advertisesPqc(compactJws: string): boolean {
  try {
    const [encodedHeader] = compactJws.split('.');
    if (!encodedHeader) return false;
    const header: unknown = JSON.parse(
      Buffer.from(encodedHeader, 'base64url').toString('utf-8')
    );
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
    return await readPqcSignature(
      fastify,
      pqcSignatureKeysOf(verifiedToken, jti)
    );
  } catch {
    // An unreachable store — treat it exactly as a miss.
  }
  return undefined;
}

/**
 * The stored ML-DSA signature of one of this server's hybrid tokens, by its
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
