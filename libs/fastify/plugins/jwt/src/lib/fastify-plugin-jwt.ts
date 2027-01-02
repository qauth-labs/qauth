import {
  CryptoVerificationError,
  getSignatureBackend,
  type HybridSignedToken,
  importPublicMlDsaJwk,
  importPublicSigningJwk,
  isMlDsaAlgorithm,
  isPqcAlgorithm,
  isPqcHbsAlgorithm,
  jwsSigningInputDigest,
  ML_DSA_ALGORITHMS,
  type MlDsaAlgorithm,
  type MlDsaKey,
  PQC_ALG_ML_DSA_65,
  type PqcAlgorithm,
  type PqcBackendSelection,
  type PqcHbsAlgorithm,
  type SigningKey,
  type SlhDsaKey,
  verifyHybrid,
} from '@qauth-labs/core-crypto';
import {
  ACCESS_TOKEN_TYP,
  buildAccessTokenClaims,
  buildIdTokenClaims,
  decodeJwtUnsafe,
  decodeProtectedHeaderUnsafe,
  extractAccessTokenCredential,
  extractJWTFromHeader,
  generateRefreshToken,
  hashRefreshToken,
  ID_TOKEN_TYP,
  isAccessTokenAlgorithm,
  type PublishedJwk,
  selectJwksKey,
  type TokenVerificationKey,
  verifyAccessToken,
  verifyHybridAccessToken,
  verifyIdTokenHint,
} from '@qauth-labs/server-jwt';
import {
  ID_TOKEN_ALGORITHMS,
  idTokenAlgorithm,
  isIdTokenAlgorithm,
  type VerificationKey,
} from '@qauth-labs/server-keys';
import {
  JWTExpiredError,
  JWTInvalidError,
  JWTKeyUncheckedError,
  MissingAccessTokenError,
  PqcSignatureUnavailableError,
  ResourceRegistrationsUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import fp from 'fastify-plugin';

import packageJson from '../../package.json';
import type {
  AccessTokenCheckPolicy,
  IdTokenAlgorithm,
  IdTokenHint,
  JWTPayload,
  JwtPluginOptions,
  JwtUtils,
  StoredPqcSignature,
  TokenRealm,
} from '../types';

declare module 'fastify' {
  interface FastifyInstance {
    jwtUtils: JwtUtils;
    requireJwt: (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
    /**
     * Verify the access token of a request's `Authorization` header and return
     * its claims, as `requireJwt` does, under a route's own
     * {@link AccessTokenCheckPolicy} (#509). It does not set
     * `request.jwtPayload`: the caller does, once its own checks pass.
     */
    verifyRequestAccessToken: (
      request: FastifyRequest,
      policy?: AccessTokenCheckPolicy
    ) => Promise<JWTPayload>;
  }

  interface FastifyRequest {
    jwtPayload?: JWTPayload;
  }
}

/**
 * Refuse a DPoP-bound access token presented as a Bearer token (RFC 9449
 * §7.2). Its `cnf.jkt` names the one key whose proofs may accompany it, so
 * accepting it without a proof would let anyone who copied it use it.
 *
 * Applied whether or not this server verifies DPoP proofs: a token minted while
 * `DPOP_ENABLED` was on stays bound after the switch goes off. `requireJwt`
 * calls it for every Bearer credential; a route that reads a Bearer token by
 * hand calls it after verification.
 *
 * @throws JWTInvalidError when the claims carry `cnf`
 */
export function refuseBoundTokenAsBearer(claims: { cnf?: unknown }): void {
  if (claims.cnf !== undefined) {
    throw new JWTInvalidError(
      'A DPoP-bound access token cannot be used as a Bearer token'
    );
  }
}

/**
 * The role the plugin names on each signer call. In a single deployment every
 * role shares the signer's process (ADR-019 Decision 9); the remote signer
 * (#497) takes the caller's role from its client certificate instead.
 */
const SIGNER_CALLER = 'local';

/** The most imported public keys the plugin keeps, across realms. */
const MAX_IMPORTED_KEYS = 256;

/** A key that may verify a token, with the `kid` the realm publishes it under. */
interface VerifyingKey<K extends TokenVerificationKey = TokenVerificationKey> {
  readonly kid: string;
  readonly key: K;
}

/**
 * The purpose whose verification keys verify a token of `alg`: the realm's
 * `token_signing` keys, or for a plain ML-DSA token (#1241) its
 * `ml_dsa_token_signing` keys, never the ML-DSA key of a hybrid pair.
 */
function purposeOfAlgorithm(
  alg: string
): 'token_signing' | 'ml_dsa_token_signing' {
  return isMlDsaAlgorithm(alg) ? 'ml_dsa_token_signing' : 'token_signing';
}

/**
 * The refusal a failed check of both halves of one of the server's own tokens
 * answers with (#1187), in the vocabulary every route already reads: an expiry
 * stays an expiry, and any other verification failure, the ML-DSA half's
 * included, is an invalid token. Anything that is not a verification failure
 * (the key store unreachable) is the server's, and passes unchanged.
 */
function ownTokenRefusal(error: unknown): unknown {
  if (error instanceof JWTInvalidError || error instanceof JWTExpiredError)
    return error;
  // By name as well: a test's module registry can load a second copy.
  const isVerificationFailure =
    error instanceof CryptoVerificationError ||
    (error instanceof Error && error.name === 'CryptoVerificationError');
  if (!isVerificationFailure) return error;
  return (error as CryptoVerificationError).reason === 'expired'
    ? new JWTExpiredError()
    : new JWTInvalidError(
        'Invalid token: its ML-DSA signature does not verify'
      );
}

/**
 * The key of a realm's verification set that `(kid, alg)` names, or
 * `undefined` (#492, #248 F9).
 *
 * The set is what the signer lists for verification: the realm's `active`
 * keys, and its `retired` keys still inside their publication window, which
 * is their retention. `next` and `compromised` keys are never in it. The key
 * is resolved with `selectJwksKey` over the keys' public JWKs, so both the
 * `kid` and the algorithm must match, and the JWK's key type must be the
 * algorithm's; the stored algorithm must agree as well. A `kid` that names a
 * key of another algorithm, such as the realm's ML-DSA-65 or RS256 key asked
 * for as EdDSA, resolves to nothing, and the token fails.
 */
function verificationKeyFor(
  keys: readonly VerificationKey[],
  selector: { readonly kid: string; readonly alg: string }
): VerificationKey | undefined {
  // `selectJwksKey` reads `kty`, `alg` and `kid`. `publicJwkOf` stamps the
  // row's `kid`; the `realm_public_keys` CHECK requires a `kty`; `alg` is set
  // by the key writers (`key-generation.ts`, `environment-keys.ts`), and a JWK
  // without it matches no selector, so its token fails.
  const jwk = selectJwksKey(
    keys.map((key) => key.publicJwk as PublishedJwk),
    selector
  );
  if (jwk === undefined) return undefined;
  const key = keys.find((candidate) => candidate.publicJwk === jwk);
  return key?.algorithm === selector.alg ? key : undefined;
}

/**
 * The registered claims the plugin adds to a token's claims: `aud`, `iat` and
 * `exp`. `notAfter`, in epoch seconds, caps `exp`: the clock is read here, at
 * signing, so a cap the caller computed earlier from a lifetime in seconds
 * cannot drift past it.
 */
function withLifetime(
  claims: Record<string, unknown>,
  audience: string | string[],
  expiresIn: number,
  notAfter?: number
): Record<string, unknown> {
  const issuedAt = Math.floor(Date.now() / 1000);
  const exp =
    notAfter === undefined
      ? issuedAt + expiresIn
      : Math.min(issuedAt + expiresIn, notAfter);
  return { ...claims, aud: audience, iat: issuedAt, exp };
}

/**
 * Fastify plugin for JWT operations
 * Decorates fastify instance with jwtUtils
 *
 * The plugin holds no key (ADR-019 Decision 9, #491). Every token is signed
 * through the signer for its realm, which sets `iss` from the realm row and
 * `kid` from the realm's active key; every token is verified with the realm's
 * published keys, which the signer lists. So a realm's tokens verify only with
 * that realm's keys and only under its issuer.
 *
 * @example
 * ```typescript
 * await fastify.register(jwtPlugin, {
 *   signer: fastify.signer,
 *   requestRealm: (request) => tokenRealm(requestRealm(request)),
 *   accessTokenLifespan: env.ACCESS_TOKEN_LIFESPAN,
 *   refreshTokenLifespan: env.REFRESH_TOKEN_LIFESPAN,
 * });
 *
 * // Use in routes. email/email_verified MUST come from the trust-ordered
 * // resolver (ADR-002/#229) — never from the users row — and only under the
 * // `email` scope; both are omitted entirely without it, or when the user has
 * // no verified email.
 * const token = await fastify.jwtUtils.signAccessToken(requestRealm(request), {
 *   sub: user.id,
 *   ...(await resolveEmailClaimsForScopes(fastify, user, grantedScopes)),
 * });
 * ```
 */
export const jwtPlugin = fp<JwtPluginOptions>(
  async (fastify: FastifyInstance, options: JwtPluginOptions) => {
    const { signer } = options;

    // Hybrid issuance needs the operator to have enabled ML-DSA-65, or the
    // server could sign hybrid tokens it cannot verify. Fail fast: a
    // half-configured hybrid deployment must never silently fall back to
    // classical-only issuance. The realm's pair itself is the key boot step's
    // to check, which refuses to start with half a pair.
    const hybridSigningEnabled = options.hybridSigningEnabled === true;
    // #248 F7/F11: the ML-DSA backend is resolved through the OPERATOR's
    // allowlist, never a literal. Without one that enables ML-DSA-65, no hybrid
    // token verifies here.
    const pqcBackend: PqcBackendSelection | undefined =
      options.enabledSignatureAlgorithms?.includes(PQC_ALG_ML_DSA_65) === true
        ? { enabledSignatureAlgorithms: options.enabledSignatureAlgorithms }
        : undefined;
    if (hybridSigningEnabled && pqcBackend === undefined) {
      throw new Error(
        'jwtPlugin: hybridSigningEnabled requires enabledSignatureAlgorithms with ML-DSA-65 (a SIGNING_ALGORITHM_MODE that names an ML-DSA set).'
      );
    }
    // #1187: with hybrid signing on, the server checks the ML-DSA half of
    // every token of its own, and finds it in the store. Without the store it
    // could check the Ed25519 half only, which is no protection at all.
    const pqcSignatureLookup = options.pqcSignatureLookup;
    if (hybridSigningEnabled && pqcSignatureLookup === undefined) {
      throw new Error(
        'jwtPlugin: hybridSigningEnabled requires pqcSignatureLookup, to check the ML-DSA half of its own tokens.'
      );
    }

    /**
     * The ML-DSA parameter sets a plain ML-DSA token (#1241) may be verified
     * under: those the operator enabled. Empty: no plain ML-DSA token
     * verifies here, and the realm signs no ML-DSA ID token.
     */
    const plainMlDsaAlgorithms: readonly MlDsaAlgorithm[] =
      ML_DSA_ALGORITHMS.filter(
        (algorithm) =>
          options.enabledSignatureAlgorithms?.includes(algorithm) === true
      );
    const isEnabledMlDsa = (alg: unknown): alg is MlDsaAlgorithm =>
      plainMlDsaAlgorithms.some((candidate) => candidate === alg);

    /** The keys a token without a `kid` may be tried against (#491), by `kid`. */
    const kidlessKeyIds: ReadonlySet<string> = new Set(
      options.kidlessKeyIds ?? []
    );

    /**
     * The public keys imported for verification, by realm and key. Public
     * material only, and bounded: the oldest entry goes first.
     */
    const importedKeys = new Map<string, Promise<TokenVerificationKey>>();

    function importVerifyingKey(
      realmId: string,
      key: VerificationKey,
      alg: IdTokenAlgorithm
    ): Promise<TokenVerificationKey> {
      // The public value (`x` of an OKP key, `x` and `y` of an EC key, `n` of
      // an RSA key, `pub` of an AKP key) is part of the key, so a kid a realm
      // ever reused for another key would not find the old one.
      const publicValue =
        alg === 'RS256'
          ? String(key.publicJwk.n)
          : alg === 'ES384'
            ? `${String(key.publicJwk.x)}.${String(key.publicJwk.y)}`
            : isMlDsaAlgorithm(alg)
              ? String(key.publicJwk['pub'])
              : String(key.publicJwk.x);
      const cacheKey = `${realmId}\u0000${alg}\u0000${key.kid}\u0000${publicValue}`;
      let imported = importedKeys.get(cacheKey);
      if (imported === undefined) {
        // A plain ML-DSA token's key (#1241) imports through the operator's
        // allowlist, pinned to the token's parameter set.
        imported = isMlDsaAlgorithm(alg)
          ? Promise.resolve().then(() =>
              importPublicMlDsaJwk(
                key.publicJwk as Record<string, unknown>,
                alg,
                {
                  enabledSignatureAlgorithms: plainMlDsaAlgorithms,
                }
              )
            )
          : importPublicSigningJwk(key.publicJwk, alg);
        // A failed import is not kept, so a later call tries again.
        imported.catch(() => importedKeys.delete(cacheKey));
        if (importedKeys.size >= MAX_IMPORTED_KEYS) {
          const [oldest] = importedKeys.keys();
          if (oldest !== undefined) importedKeys.delete(oldest);
        }
        importedKeys.set(cacheKey, imported);
      }
      return imported;
    }

    /**
     * The realm's classical keys (EdDSA or, since #1245, ES384) that may have
     * signed `token`, from its
     * verification set ({@link verificationKeyFor}), so a token a retired key
     * signed still verifies until that key's retention ends (#492): the one
     * key its `(kid, alg)` names or, for a token issued before tokens named
     * their key (#491), the keys of the set that
     * {@link JwtPluginOptions.kidlessKeyIds} names, the key imported from the
     * key variable, whether it is still active or retired since. The header is
     * read unverified, only to pick the key; the signature check with that key
     * comes next.
     *
     * A plain ML-DSA access token (#1241), which the server signs for a
     * registered resource that asked for it, verifies with the realm's
     * `ml_dsa_token_signing` key its `(kid, alg)` names, under a parameter
     * set the operator enabled, when `plainMlDsa` lets it: never as the
     * classical half of a hybrid token, and never without the check of its
     * audiences ({@link refuseUnaskedMlDsa}, #1850), which the caller makes
     * once the signature verified.
     *
     * @throws JWTInvalidError when the token is malformed, is neither EdDSA
     *   nor ES384 (nor a plain ML-DSA token where one is let in), or names a
     *   key the realm does not list for verification. An RS256 access token,
     *   which the server signs only for a registered resource that asked for
     *   it (#1177), is refused here: it is for that resource, never for the
     *   server's own APIs.
     */
    async function accessTokenKeys(
      realm: Pick<TokenRealm, 'id'>,
      token: string,
      plainMlDsa: boolean
    ): Promise<{
      keys: VerifyingKey[];
      verificationKeys: readonly VerificationKey[];
    }> {
      const header = decodeProtectedHeaderUnsafe(token);
      const alg = header['alg'];
      if (
        !isAccessTokenAlgorithm(alg) &&
        !(plainMlDsa && isEnabledMlDsa(alg))
      ) {
        throw new JWTInvalidError(
          'Invalid JWT token: an access token is signed with EdDSA or ES384'
        );
      }
      const kid = header['kid'];
      if (kid !== undefined && typeof kid !== 'string') {
        throw new JWTInvalidError('Invalid JWT token: kid is not a string');
      }
      // The key `(kid, alg)` names must be of that algorithm, so the header's
      // `alg` picks no key of the other type (verificationKeyFor).
      const found = await realmKeysFor(realm, alg, kid);
      if (found.keys.length === 0) {
        throw new JWTInvalidError(
          'Invalid JWT token: no key of this realm verifies it'
        );
      }
      return found;
    }

    /**
     * The realm's verification keys `(kid, alg)` names, imported. A token
     * without a `kid` may use the keys {@link JwtPluginOptions.kidlessKeyIds}
     * names, and only under EdDSA: they are Ed25519 keys (#491). Empty when
     * none matches; the caller refuses the token then.
     */
    async function realmKeysFor(
      realm: Pick<TokenRealm, 'id'>,
      alg: IdTokenAlgorithm,
      kid: string | undefined
    ): Promise<{
      keys: VerifyingKey[];
      verificationKeys: readonly VerificationKey[];
    }> {
      const verificationKeys = await signer.getVerificationKeys(
        SIGNER_CALLER,
        realm.id,
        purposeOfAlgorithm(alg)
      );
      const namedKids =
        kid !== undefined
          ? [kid]
          : alg === 'EdDSA'
            ? verificationKeys
                .map((key) => key.kid)
                .filter((keyId) => kidlessKeyIds.has(keyId))
            : [];
      const candidates = namedKids.flatMap(
        (keyId) =>
          verificationKeyFor(verificationKeys, { kid: keyId, alg }) ?? []
      );
      return {
        keys: await Promise.all(
          candidates.map(async (key) => ({
            kid: key.kid,
            key: await importVerifyingKey(realm.id, key, alg),
          }))
        ),
        verificationKeys,
      };
    }

    const keyDenylist = options.keyDenylist;

    /**
     * Refuse a token whose signature `kid`'s key gave, when an emergency
     * retirement denied that key (#551), or when this node cannot tell: its
     * copy of the denylist is not current. Checked after the signature, so
     * the `kid` is the verifying key's, a token without one included.
     *
     * @throws JWTInvalidError for a denied key
     * @throws JWTKeyUncheckedError, one of those, when this node cannot tell
     */
    function refuseDeniedKey(realm: Pick<TokenRealm, 'id'>, kid: string): void {
      if (keyDenylist === undefined) return;
      if (!keyDenylist.isCurrent()) {
        throw new JWTKeyUncheckedError();
      }
      if (keyDenylist.isDenied(realm.id, kid)) {
        throw new JWTInvalidError('Invalid token: its signing key was retired');
      }
    }

    /**
     * Run `verify` with each key that may have signed the token, and return
     * the first answer, once the `kid` of the key that gave it passed the
     * denylist ({@link refuseDeniedKey}), a token without a `kid` included.
     * Only the key that made the signature gets past it to the expiry check,
     * so an expiry is that key's answer and ends the search: it too passes the
     * denylist first, so a caller that reads an expired token's claims (a
     * logout) never reads a denied key's as merely expired.
     */
    async function withEachKey<T, K extends TokenVerificationKey>(
      realm: Pick<TokenRealm, 'id'>,
      keys: readonly VerifyingKey<K>[],
      verify: (key: K) => Promise<T>
    ): Promise<T> {
      let failure: unknown;
      for (const { kid, key } of keys) {
        let value: T;
        try {
          value = await verify(key);
        } catch (error) {
          if (error instanceof JWTExpiredError) {
            refuseDeniedKey(realm, kid);
            throw error;
          }
          failure ??= error;
          continue;
        }
        refuseDeniedKey(realm, kid);
        return value;
      }
      throw failure;
    }

    const { audiencesTakeAlgorithm } = options;

    /**
     * Refuse a plain ML-DSA access token (#1241) unless every audience of it
     * is a registered resource that asked for its algorithm (#1850, ADR-022 as
     * amended 2026-12-06), as {@link JwtPluginOptions.audiencesTakeAlgorithm}
     * answers. It is the one access token that rests on a single key: whoever
     * holds that key could otherwise make a token for every API of the server.
     * Any other token passes with nothing asked. `claims` are the verified
     * ones, so an unsigned token never reaches the registrations.
     *
     * @throws JWTInvalidError when an audience did not ask for it, or the
     *   token names none
     * @throws ResourceRegistrationsUnavailableError when that cannot be read
     */
    async function refuseUnaskedMlDsa(
      realm: Pick<TokenRealm, 'id'>,
      token: string,
      claims: JWTPayload
    ): Promise<void> {
      const alg = decodeProtectedHeaderUnsafe(token)['alg'];
      if (!isMlDsaAlgorithm(alg)) return;
      const audiences = claims.aud === undefined ? [] : [claims.aud].flat();
      let asked = false;
      if (audiences.length > 0 && audiencesTakeAlgorithm !== undefined) {
        try {
          asked = await audiencesTakeAlgorithm(realm, audiences, alg);
        } catch (error) {
          throw error instanceof ResourceRegistrationsUnavailableError
            ? error
            : new ResourceRegistrationsUnavailableError({ cause: error });
        }
      }
      if (asked !== true) {
        throw new JWTInvalidError(
          'Invalid token: an audience of it did not ask for a token signed with ML-DSA alone'
        );
      }
    }

    /**
     * Verify an access token of `realm`: its keys, its issuer unless
     * `pinIssuer` is false, and for a plain ML-DSA token, that its audiences
     * asked for one ({@link refuseUnaskedMlDsa}). With no
     * {@link JwtPluginOptions.audiencesTakeAlgorithm}, no such token gets as
     * far as a key.
     */
    async function verifyRealmAccessToken(
      realm: TokenRealm,
      token: string,
      verifyOptions: {
        audience?: string | string[];
        pinIssuer: boolean;
        requireTyp: boolean;
      }
    ): Promise<JWTPayload> {
      const { keys } = await accessTokenKeys(
        realm,
        token,
        audiencesTakeAlgorithm !== undefined
      );
      const claims = await withEachKey(realm, keys, (key) =>
        verifyAccessToken(token, key, {
          ...(verifyOptions.pinIssuer ? { issuer: realm.issuer } : {}),
          ...(verifyOptions.audience !== undefined
            ? { audience: verifyOptions.audience }
            : {}),
          requireTyp: verifyOptions.requireTyp,
          enabledSignatureAlgorithms: plainMlDsaAlgorithms,
        })
      );
      await refuseUnaskedMlDsa(realm, token, claims);
      return claims;
    }

    /**
     * The resolvers of a hybrid token's post-quantum keys among a realm's
     * `verificationKeys`: the ML-DSA key its classically signed `pqc_kid` and
     * `pqc_alg` name, and the SLH-DSA key its `pqc_hbs_kid` and `pqc_hbs_alg`
     * name (#248 F5, #1198, #1248).
     */
    function pqcKeyResolversOf(
      verificationKeys: readonly VerificationKey[],
      pqcBackend: PqcBackendSelection
    ): {
      mlDsa: (
        signedPqcKid: string | undefined,
        signedPqcAlg: PqcAlgorithm
      ) => MlDsaKey | undefined;
      slhDsa: (
        signedHbsKid: string,
        signedHbsAlg: PqcHbsAlgorithm
      ) => SlhDsaKey | undefined;
    } {
      // The ML-DSA key is resolved from the Ed25519-SIGNED `pqc_kid` (#248
      // F5) and `pqc_alg` (#1198) by `(pqc_kid, pqc_alg)` among the realm's
      // verification keys, active and retired (#492), so the ML-DSA half of
      // a token signed before a rotation of the pair verifies too, whichever
      // parameter set the realm's pair had then. A kid the set does not hold,
      // one naming a key of another algorithm, or a parameter set the
      // operator did not enable, resolves to nothing and verification fails
      // closed. A token without a `pqc_kid`, from before the ML-DSA key had a
      // configured kid, takes the realm's only ML-DSA key of its `pqc_alg`,
      // and nothing once a rotation leaves two.
      const mlDsa = (
        signedPqcKid: string | undefined,
        signedPqcAlg: PqcAlgorithm
      ): MlDsaKey | undefined => {
        if (!pqcBackend.enabledSignatureAlgorithms.includes(signedPqcAlg))
          return undefined;
        const ofAlg = verificationKeys.filter(
          (key) => key.algorithm === signedPqcAlg && key.publicJwk.kty === 'AKP'
        );
        const key =
          signedPqcKid === undefined
            ? ofAlg.length === 1
              ? ofAlg[0]
              : undefined
            : verificationKeyFor(verificationKeys, {
                kid: signedPqcKid,
                alg: signedPqcAlg,
              });
        const pub = key?.publicJwk['pub'];
        if (typeof pub !== 'string') return undefined;
        return getSignatureBackend(
          signedPqcAlg,
          pqcBackend.enabledSignatureAlgorithms
        ).importKey(pub, 'public');
      };
      // The SLH-DSA key (#1248) is resolved the same way, from the signed
      // `pqc_hbs_kid` and `pqc_hbs_alg`, among the realm's verification keys,
      // as an AKP key of that algorithm: any other resolves to nothing, and
      // verification fails closed.
      const slhDsa = (
        signedHbsKid: string,
        signedHbsAlg: PqcHbsAlgorithm
      ): SlhDsaKey | undefined => {
        if (!pqcBackend.enabledSignatureAlgorithms.includes(signedHbsAlg))
          return undefined;
        const key = verificationKeyFor(verificationKeys, {
          kid: signedHbsKid,
          alg: signedHbsAlg,
        });
        const pub = key?.publicJwk['pub'];
        if (key?.publicJwk.kty !== 'AKP' || typeof pub !== 'string')
          return undefined;
        return getSignatureBackend(
          signedHbsAlg,
          pqcBackend.enabledSignatureAlgorithms
        ).importKey(pub, 'public');
      };
      return { mlDsa, slhDsa };
    }

    /**
     * Verify both halves of a hybrid access token of `realm`: the Ed25519
     * signature with the key its `kid` names, and the ML-DSA signature with
     * the key its Ed25519-signed `pqc_kid` names, of the parameter set its
     * Ed25519-signed `pqc_alg` names (ML-DSA-65 or ML-DSA-87, #1198), both
     * among the realm's verification keys; its issuer unless `pinIssuer` is
     * false.
     *
     * @throws CryptoVerificationError on a verification failure of either half
     */
    async function verifyRealmHybridToken(
      realm: TokenRealm,
      hybrid: HybridSignedToken,
      verifyOptions: {
        audience?: string | string[];
        pinIssuer: boolean;
        requirePqc: boolean;
        /** Require the hash-based signature too (#1248): the token's set has an SLH-DSA key. */
        requirePqcHbs?: boolean;
        requireTyp: boolean;
      }
    ): Promise<JWTPayload> {
      if (pqcBackend === undefined) {
        throw new JWTInvalidError(
          'PQC verification is not configured on this server'
        );
      }
      // The classical half only: a plain ML-DSA token is no hybrid carrier.
      const { keys: anyKeys, verificationKeys } = await accessTokenKeys(
        realm,
        hybrid.token,
        false
      );
      const keys = anyKeys.filter(
        (candidate): candidate is VerifyingKey<SigningKey> =>
          !isMlDsaAlgorithm((candidate.key as { readonly alg?: unknown }).alg)
      );
      const { mlDsa, slhDsa } = pqcKeyResolversOf(verificationKeys, pqcBackend);
      // `requirePqc` is a FLOOR, not the downgrade control: verifyHybrid
      // treats the issuer-signed `pqc_alg` as binding on its own (#248 F1).
      // Both keys of a hybrid pair retire together, so the Ed25519 key's
      // `kid` stands for the pair; a denied ML-DSA key is out of the
      // verification set already.
      const claims = await withEachKey(realm, keys, (ed) =>
        verifyHybridAccessToken(
          hybrid,
          { ed, mlDsa, slhDsa },
          {
            ...(verifyOptions.pinIssuer ? { issuer: realm.issuer } : {}),
            requirePqc: verifyOptions.requirePqc,
            ...(verifyOptions.requirePqcHbs === true
              ? { requirePqcHbs: true }
              : {}),
            // RFC 9068 `typ`, under the same rollout switch as the classical
            // path (#283): never a hybrid ID token.
            requireTyp: verifyOptions.requireTyp,
            ...(verifyOptions.audience !== undefined
              ? { audience: verifyOptions.audience }
              : {}),
            ...pqcBackend,
          }
        )
      );
      return claims as unknown as JWTPayload;
    }

    /**
     * Verify an access token of `realm` as the server checks its own tokens
     * (#1187): {@link verifyRealmAccessToken}, and with hybrid signing on, the
     * ML-DSA half as well, with the signature stored under the token's
     * digest (ADR-022 §2) and `requirePqc`. Never an Ed25519-only answer while hybrid
     * signing is on: a token with nothing stored is refused, and a store that
     * cannot be read fails the check closed. A plain ML-DSA token has no such
     * half: {@link verifyRealmAccessToken} takes it only for resources that
     * asked for it (#1850).
     *
     * @throws JWTExpiredError, JWTInvalidError, PqcSignatureUnavailableError or
     *   ResourceRegistrationsUnavailableError
     */
    async function verifyOwnRealmAccessToken(
      realm: TokenRealm,
      token: string,
      verifyOptions: {
        audience?: string | string[];
        pinIssuer: boolean;
        requireTyp: boolean;
      }
    ): Promise<JWTPayload> {
      // The Ed25519 half first: the store is read only for a token whose
      // signature, expiry, issuer and key already verified, so an unsigned
      // token never reaches it, and an expired token is refused as expired.
      const claims = await verifyRealmAccessToken(realm, token, verifyOptions);
      if (!hybridSigningEnabled || pqcSignatureLookup === undefined)
        return claims;
      // A plain ML-DSA token (#1241) is post-quantum-signed itself, by its
      // ML-DSA key, which just verified it under the alg its signed header
      // names: no detached signature applies to it. Each audience of it is a
      // resource that asked for a token on that one key (#1850), checked with
      // the signature above; for any other audience it was refused there.
      if (isMlDsaAlgorithm(decodeProtectedHeaderUnsafe(token)['alg']))
        return claims;
      // Every signature the key set that signed the token makes is required
      // (ADR-022): a classical token key with no set makes none beside its
      // own. Such a key signs while its realm moves to a set (#1195), and
      // stays published only as long as its tokens live after the switch.
      if (await signedByKeyWithoutSet(realm, token)) return claims;

      // Every hybrid token of this server carries a random `jti` (ADR-022
      // §2), and a token signed before #1232 has its signature under it.
      const jti = claims.jti;
      if (typeof jti !== 'string' || jti.length === 0) {
        throw new JWTInvalidError(
          'Invalid token: it carries no jti, which every hybrid token of this server carries'
        );
      }
      let stored: StoredPqcSignature | undefined;
      try {
        stored = await pqcSignatureLookup({
          digest: jwsSigningInputDigest(token),
          jti,
        });
      } catch (error) {
        throw error instanceof PqcSignatureUnavailableError
          ? error
          : new PqcSignatureUnavailableError({ cause: error });
      }
      if (stored === undefined) {
        // A token this server issued with hybrid signing on always has its
        // signature stored for as long as it lives; one with none was signed
        // with Ed25519 alone, before the switch or by whoever forged it.
        throw new JWTInvalidError(
          'Invalid token: no ML-DSA signature is stored for it'
        );
      }
      // A parameter set this server knows: the token's signed `pqc_alg` must
      // name the same one, and the key of its `pqc_kid` be of it (#1198).
      const storedAlg = stored.pqcAlg;
      if (!isPqcAlgorithm(storedAlg)) {
        throw new JWTInvalidError(
          'Invalid token: its stored signature is of no ML-DSA parameter set this server verifies'
        );
      }
      // The hash-based signature (#1248), where the entry keeps one, of an
      // algorithm this server knows; the token's signed `pqc_hbs_alg` must
      // name the same.
      const storedHbsAlg = stored.pqcHbsAlg;
      if (storedHbsAlg !== undefined && !isPqcHbsAlgorithm(storedHbsAlg)) {
        throw new JWTInvalidError(
          'Invalid token: its stored hash-based signature is of no SLH-DSA parameter set this server verifies'
        );
      }
      // Every signature the key set that signed the token makes is required
      // (ADR-022, the 2026-12-05 amendment): the set is found from the
      // token's `kid`, so a token whose set has an SLH-DSA key is refused
      // without a valid hash-based signature, whatever its header says.
      const requirePqcHbs = await setHasHashBasedKey(realm, token);
      try {
        // The stored signature is over the signing input it is kept under,
        // or, before #1232, of the token issued under this `jti`: one stored
        // for another token, or a token altered since, does not verify.
        await verifyRealmHybridToken(
          realm,
          {
            token,
            pqcSignature: stored.pqcSignature,
            pqcAlg: storedAlg,
            ...(stored.pqcHbsSignature === undefined ||
            storedHbsAlg === undefined
              ? {}
              : {
                  pqcHbsSignature: stored.pqcHbsSignature,
                  pqcHbsAlg: storedHbsAlg,
                }),
          },
          { ...verifyOptions, requirePqc: true, requirePqcHbs }
        );
      } catch (error) {
        throw ownTokenRefusal(error);
      }
      // Both halves verified the same token. The claims are the classical
      // check's, shaped as every caller reads them (`clientId`, `scope`,
      // `cnf`, ...); the hybrid verifier answers the raw JWT payload.
      return claims;
    }

    /**
     * Whether every signature this server makes for an `id_token_hint`
     * verified (ADR-022 §5, #1235), once its classical signature verified
     * with `key`, which the realm publishes under its `kid`. Always `true`
     * while hybrid signing is off, and for a plain ML-DSA hint (#1241),
     * which is post-quantum signed itself. `true` as well, expired or not, for a hint whose key
     * belongs to no set, RS256 included: that key makes no signature beside
     * its own, so the classical one is every signature there is, as the
     * realm JWKS says of it (`pqc_algs: []`) and as an access token of such
     * a key is accepted (#1195). Otherwise the hint's post-quantum half must
     * verify: the signature kept under the digest of its signing input until
     * `exp`, with the ML-DSA key its signed `pqc_kid` names, and the
     * hash-based one when its set has an SLH-DSA key. `false` for an expired
     * hint of a set (nothing is kept for it), one of a key of a set with no
     * signature kept, one whose signature does not verify, and when the store
     * cannot be read: such a hint names its client, and nothing a quantum
     * computer could forge decides more.
     */
    async function idTokenHintPqcVerified(
      realm: TokenRealm,
      token: string,
      alg: IdTokenAlgorithm,
      key: VerifyingKey,
      verificationKeys: readonly VerificationKey[],
      hint: IdTokenHint
    ): Promise<boolean> {
      if (
        !hybridSigningEnabled ||
        pqcSignatureLookup === undefined ||
        pqcBackend === undefined
      ) {
        return true;
      }
      if (isMlDsaAlgorithm(alg)) return true;
      // Only a known `null` set counts: a key this node cannot find among the
      // realm's is no key without a set.
      if (
        verificationKeyFor(verificationKeys, { kid: key.kid, alg })?.pairId ===
        null
      ) {
        return true;
      }
      if (hint.expired) return false;
      // The signature verified: the payload is the realm's. Every hybrid ID
      // token carries a random `jti` (#1235).
      const jti = decodeJwtUnsafe(token)['jti'];
      if (typeof jti !== 'string' || jti.length === 0) return false;
      let stored: StoredPqcSignature | undefined;
      try {
        stored = await pqcSignatureLookup({
          digest: jwsSigningInputDigest(token),
          jti,
        });
      } catch {
        // Fails closed: the hint names its client only.
        return false;
      }
      if (stored === undefined) return false;
      const storedAlg = stored.pqcAlg;
      const storedHbsAlg = stored.pqcHbsAlg;
      if (
        !isPqcAlgorithm(storedAlg) ||
        (storedHbsAlg !== undefined && !isPqcHbsAlgorithm(storedHbsAlg))
      ) {
        return false;
      }
      const { mlDsa, slhDsa } = pqcKeyResolversOf(verificationKeys, pqcBackend);
      const requirePqcHbs = await setHasHashBasedKey(realm, token);
      try {
        await verifyHybrid(
          {
            token,
            pqcSignature: stored.pqcSignature,
            pqcAlg: storedAlg,
            ...(stored.pqcHbsSignature === undefined ||
            storedHbsAlg === undefined
              ? {}
              : {
                  pqcHbsSignature: stored.pqcHbsSignature,
                  pqcHbsAlg: storedHbsAlg,
                }),
          },
          // Not an ML-DSA key: the hint's alg is classical here.
          { ed: key.key as SigningKey, mlDsa, slhDsa },
          {
            issuer: realm.issuer,
            // Overridden by `classicalAlgorithms`: the hint's own alg only.
            algorithms: [],
            classicalAlgorithms: [alg],
            requirePqc: true,
            requirePqcHbs,
            ...pqcBackend,
          }
        );
        return true;
      } catch {
        return false;
      }
    }

    /**
     * Whether the key set whose classical key the token's `kid` names holds
     * an SLH-DSA key (#1248): a key of `token_signing` with the same `pairId`
     * among the realm's verification keys. `false` for a token without a
     * `kid`, a key outside a set, or one this node cannot find; the
     * signature that key made has verified already, so the key is the
     * realm's.
     */
    async function setHasHashBasedKey(
      realm: Pick<TokenRealm, 'id'>,
      token: string
    ): Promise<boolean> {
      const { kid, alg } = decodeProtectedHeaderUnsafe(token);
      if (typeof kid !== 'string' || typeof alg !== 'string') return false;
      const keys = await signer.getVerificationKeys(
        SIGNER_CALLER,
        realm.id,
        'token_signing'
      );
      const classical = verificationKeyFor(keys, { kid, alg });
      const pairId = classical?.pairId;
      if (pairId === undefined || pairId === null) return false;
      return keys.some(
        (key) => key.pairId === pairId && isPqcHbsAlgorithm(key.algorithm)
      );
    }

    /**
     * Whether the token's `kid` names one of the realm's classical
     * `token_signing` keys, EdDSA or ES384, that belongs to no hybrid set
     * (#1195). The signature that key made has verified already, so the key
     * is the realm's. `false` for an RS256 key, which a hybrid token never
     * leads, for a key of a set, for a key this node cannot find, and for one
     * whose set the store did not read: only a known `null` set counts.
     */
    async function signedByKeyWithoutSet(
      realm: Pick<TokenRealm, 'id'>,
      token: string
    ): Promise<boolean> {
      const { kid, alg } = decodeProtectedHeaderUnsafe(token);
      if (typeof kid !== 'string' || (alg !== 'EdDSA' && alg !== 'ES384'))
        return false;
      const keys = await signer.getVerificationKeys(
        SIGNER_CALLER,
        realm.id,
        'token_signing'
      );
      const key = verificationKeyFor(keys, { kid, alg });
      return key !== undefined && key.pairId === null;
    }

    /** The algorithms of the realm's active `token_signing` keys. */
    async function activeTokenAlgorithms(
      realm: Pick<TokenRealm, 'id'>
    ): Promise<Set<string>> {
      const keys = await signer.getVerificationKeys(
        SIGNER_CALLER,
        realm.id,
        'token_signing'
      );
      return new Set(
        keys
          .filter((key) => key.status === 'active')
          .map((key) => key.algorithm)
      );
    }

    /**
     * The ML-DSA parameter sets the realm signs plain ML-DSA tokens with now
     * (#1241): those it holds an active `ml_dsa_token_signing` key of, among
     * the ones the operator enabled, smallest first.
     */
    async function activePlainMlDsaAlgorithms(
      realm: Pick<TokenRealm, 'id'>
    ): Promise<MlDsaAlgorithm[]> {
      if (plainMlDsaAlgorithms.length === 0) return [];
      const keys = await signer.getVerificationKeys(
        SIGNER_CALLER,
        realm.id,
        'ml_dsa_token_signing'
      );
      const active = new Set(
        keys
          .filter((key) => key.status === 'active')
          .map((key) => key.algorithm)
      );
      return plainMlDsaAlgorithms.filter((algorithm) => active.has(algorithm));
    }

    /**
     * A realm's classical token algorithms (#1245): ID tokens and access
     * tokens are signed with one of them when the realm has no RS256 key.
     */
    const CLASSICAL_TOKEN_ALGORITHMS = ['EdDSA', 'ES384'] as const;

    const jwtUtils: JwtUtils = {
      async signAccessToken(realm, payload, signingOptions = {}) {
        // `expiresInOverride` replaces the configured lifespan, verbatim: the
        // token endpoint passes the lifetime of the token's realm (#527), or
        // a shorter one it computed (RFC 8693 token-exchange clamps to the
        // subject token's remaining lifetime). The configured lifespan is the
        // fallback for a caller that passes none.
        const { expiresInOverride, expiresNotAfter, ...fields } = payload;
        const { claims, audience } = buildAccessTokenClaims(fields);
        // #1177: a registered resource that asked for RS256 gets its token
        // signed with the realm's RS256 key, the one that signs its ID
        // tokens; `typ: at+jwt` tells the two apart. #1241: one that asked
        // for an ML-DSA parameter set gets a plain ML-DSA token from the
        // realm's ml_dsa_token_signing key of it. Named only then: with no
        // algorithm the signer takes the realm's classical key (#1245). A
        // realm with no active key of the algorithm is refused by the signer,
        // never signed with another key.
        const named = signingOptions.algorithm;
        const algorithm =
          named === 'RS256' || isMlDsaAlgorithm(named) ? named : undefined;
        return signer.signJws(SIGNER_CALLER, {
          realmId: realm.id,
          purpose: 'token_signing',
          typ: ACCESS_TOKEN_TYP,
          ...(algorithm === undefined ? {} : { algorithm }),
          claims: withLifetime(
            claims,
            audience,
            expiresInOverride ?? options.accessTokenLifespan,
            expiresNotAfter
          ),
        });
      },
      isHybridSigningEnabled() {
        return hybridSigningEnabled;
      },
      async signHybridAccessToken(realm, payload, signingOptions = {}) {
        if (!hybridSigningEnabled) {
          throw new Error('Hybrid signing is not enabled on this server.');
        }
        // A resource that registered RS256 (#1177) gets a token of the realm's
        // RS256 key, signed by that key's own set (ADR-022 §5, #1235). A
        // plain ML-DSA access token (#1241) is never a hybrid carrier.
        const named = signingOptions.algorithm;
        if (named !== undefined && named !== 'RS256') {
          throw new Error(
            `signHybridAccessToken: ${String(named)} signs no hybrid access token`
          );
        }
        // Same lifespan semantics as the classical signer: `expiresInOverride`
        // replaces the configured lifespan (the realm's, or an RFC 8693
        // clamp). The claims are shaped by the same `buildAccessTokenClaims`,
        // so the bearer token is indistinguishable from a classical one.
        const { expiresInOverride, expiresNotAfter, ...fields } = payload;
        const { claims, audience } = buildAccessTokenClaims(fields);
        return signer.signHybrid(SIGNER_CALLER, {
          realmId: realm.id,
          typ: ACCESS_TOKEN_TYP,
          ...(named === undefined ? {} : { algorithm: named }),
          claims: withLifetime(
            claims,
            audience,
            expiresInOverride ?? options.accessTokenLifespan,
            expiresNotAfter
          ),
        });
      },
      async verifyHybridAccessToken(realm, hybrid, verifyOptions) {
        return verifyRealmHybridToken(realm, hybrid, {
          ...(verifyOptions.audience !== undefined
            ? { audience: verifyOptions.audience }
            : {}),
          pinIssuer: true,
          requirePqc: verifyOptions.requirePqc,
          requireTyp: options.requireAccessTokenTyp === true,
        });
      },
      async signIdToken(realm, payload, signingOptions = {}) {
        // OIDC ID tokens share the lifespan of access tokens: the token
        // endpoint passes its realm's access token lifetime as
        // `expiresInOverride` (#527), and the configured lifespan is the
        // fallback. `aud` is the client_id; identity claims + nonce are
        // passed through verbatim.
        //
        // #309: a realm with an active RS256 key signs its ID tokens with
        // RS256 (what the OIDC Basic/Config certification suite, #286,
        // requires to verify); otherwise with its classical key, EdDSA or
        // ES384 (#1245). Access tokens take the classical key, unless a
        // registered resource asked for RS256 (#1177). Either
        // way the signer stamps the key's `kid`, so the ID token resolves
        // unambiguously against the realm's JWKS.
        //
        // #1241: a client that registered `id_token_signed_response_alg` gets
        // its ID tokens in that algorithm, a plain ML-DSA JWS for an ML-DSA
        // value, or none at all: the signer refuses when the realm holds no
        // active key of it, and nothing signs with another key instead.
        const { expiresInOverride, ...fields } = payload;
        const { claims, audience } = buildIdTokenClaims(fields);
        const named = signingOptions.algorithm;
        if (named !== undefined && !isIdTokenAlgorithm(named)) {
          throw new Error(
            `signIdToken: ${String(named)} is no ID-token algorithm`
          );
        }
        // The signer signs logout tokens by the same rule (#624).
        const algorithm =
          named ?? idTokenAlgorithm(await activeTokenAlgorithms(realm));
        return signer.signJws(SIGNER_CALLER, {
          realmId: realm.id,
          purpose: 'token_signing',
          typ: ID_TOKEN_TYP,
          algorithm,
          claims: withLifetime(
            claims,
            audience,
            expiresInOverride ?? options.accessTokenLifespan
          ),
        });
      },
      async signHybridIdToken(realm, payload, signingOptions = {}) {
        if (!hybridSigningEnabled) {
          throw new Error('Hybrid signing is not enabled on this server.');
        }
        // The claims, lifetime and algorithm of signIdToken (#309, #1245),
        // signed by the set of the realm's key of that algorithm, RS256
        // included (ADR-022 §5, #1235). A plain ML-DSA ID token (#1241) is
        // never a hybrid carrier: a client that registered one gets it from
        // signIdToken.
        const { expiresInOverride, ...fields } = payload;
        const { claims, audience } = buildIdTokenClaims(fields);
        const named = signingOptions.algorithm;
        if (
          named !== undefined &&
          (!isIdTokenAlgorithm(named) || isMlDsaAlgorithm(named))
        ) {
          throw new Error(
            `signHybridIdToken: ${String(named)} signs no hybrid ID token`
          );
        }
        const algorithm =
          named ?? idTokenAlgorithm(await activeTokenAlgorithms(realm));
        return signer.signHybrid(SIGNER_CALLER, {
          realmId: realm.id,
          typ: ID_TOKEN_TYP,
          algorithm,
          claims: withLifetime(
            claims,
            audience,
            expiresInOverride ?? options.accessTokenLifespan
          ),
        });
      },
      generateRefreshToken() {
        return generateRefreshToken();
      },
      hashRefreshToken(token) {
        return hashRefreshToken(token);
      },
      async verifyIdTokenHint(realm, token) {
        // RP-Initiated Logout 1.0 §2 (#675): an ID token the realm issued,
        // expired or not. The key is picked as for an access token, by the
        // header's `(kid, alg)` among the realm's verification keys, so a
        // retired key verifies within its retention (#492); but an ID token
        // may be RS256 as well as EdDSA or ES384 (#309, #1245). The header is
        // read unverified
        // only to pick the key; the lib verifies the signature, the issuer
        // and the signed `typ` with it.
        // A plain ML-DSA ID token (#1241) verifies under a parameter set the
        // operator enabled, with the realm's ml_dsa_token_signing key.
        const header = decodeProtectedHeaderUnsafe(token);
        const alg = header['alg'];
        if (
          !isIdTokenAlgorithm(alg) ||
          (isMlDsaAlgorithm(alg) && !isEnabledMlDsa(alg))
        ) {
          throw new JWTInvalidError(
            'Invalid ID token hint: an ID token is signed with RS256, EdDSA or ES384, or an ML-DSA set this server enables'
          );
        }
        const kid = header['kid'];
        if (kid !== undefined && typeof kid !== 'string') {
          throw new JWTInvalidError(
            'Invalid ID token hint: kid is not a string'
          );
        }
        const { keys, verificationKeys } = await realmKeysFor(realm, alg, kid);
        if (keys.length === 0) {
          throw new JWTInvalidError(
            'Invalid ID token hint: no key of this realm verifies it'
          );
        }
        let verifiedWith: VerifyingKey | undefined;
        const hint = await withEachKey(realm, keys, async (key) => {
          const verified = await verifyIdTokenHint(token, key, {
            issuer: realm.issuer,
            algorithms: [alg],
            enabledSignatureAlgorithms: plainMlDsaAlgorithms,
          });
          verifiedWith = keys.find((candidate) => candidate.key === key);
          return verified;
        });
        // The classical check is done, and the key passed the denylist: the
        // post-quantum half decides only what the hint may name (#1235).
        const fullyVerified =
          verifiedWith === undefined
            ? false
            : await idTokenHintPqcVerified(
                realm,
                token,
                alg,
                verifiedWith,
                verificationKeys,
                hint
              );
        return { ...hint, fullyVerified };
      },
      async verifyAccessToken(realm, token, verifyOptions = {}) {
        return verifyRealmAccessToken(realm, token, {
          ...(verifyOptions.audience !== undefined
            ? { audience: verifyOptions.audience }
            : {}),
          pinIssuer: true,
          // #283: the operator's rollout switch is applied HERE, not left to
          // each call site, so no route can accidentally verify with a weaker
          // `typ` policy than the deployment was configured for.
          requireTyp: options.requireAccessTokenTyp === true,
        });
      },
      async verifyOwnAccessToken(realm, token, verifyOptions = {}) {
        return verifyOwnRealmAccessToken(realm, token, {
          ...(verifyOptions.audience !== undefined
            ? { audience: verifyOptions.audience }
            : {}),
          pinIssuer: true,
          requireTyp: options.requireAccessTokenTyp === true,
        });
      },
      extractFromHeader(authHeader) {
        return extractJWTFromHeader(authHeader);
      },
      extractCredentialFromHeader(authHeader) {
        return extractAccessTokenCredential(authHeader, {
          allowDpop: options.verifyDpopProof !== undefined,
        });
      },
      decodeTokenUnsafe(token) {
        return decodeJwtUnsafe(token);
      },
      getAccessTokenLifespan() {
        return options.accessTokenLifespan;
      },
      getRefreshTokenLifespan() {
        return options.refreshTokenLifespan;
      },
      async getIdTokenSigningAlgValuesSupported(realm) {
        // #309: RS256 is advertised FIRST and is the default ID-token signature
        // when the realm has an active RS256 key (what OIDC Basic/Config
        // certification, #286, requires). Then the classical algorithms the
        // realm has a verification key for (#1245): the one its active key
        // signs with first, then the other while a retired key of it still
        // verifies. Discovery names only algorithms the realm's JWKS has a
        // key for, so a realm that holds no P-384 key does not advertise
        // ES384 and an Ed25519 realm's document is what it was. EdDSA is the
        // fallback of a realm with no classical key, as it always was.
        const keys = await signer.getVerificationKeys(
          SIGNER_CALLER,
          realm.id,
          'token_signing'
        );
        const active = new Set(
          keys
            .filter((key) => key.status === 'active')
            .map((key) => key.algorithm)
        );
        const published = new Set(keys.map((key) => key.algorithm));
        const classical = CLASSICAL_TOKEN_ALGORITHMS.filter((algorithm) =>
          published.has(algorithm)
        ).sort(
          (left, right) => Number(active.has(right)) - Number(active.has(left))
        );
        const listed = classical.length > 0 ? classical : ['EdDSA'];
        // #1241: then each ML-DSA set a client may register, smallest first.
        const mlDsa = await activePlainMlDsaAlgorithms(realm);
        return [...(active.has('RS256') ? ['RS256'] : []), ...listed, ...mlDsa];
      },
      async getIdTokenSigningAlgorithms(realm) {
        const active = await activeTokenAlgorithms(realm);
        const classical = ID_TOKEN_ALGORITHMS.filter(
          (algorithm): algorithm is IdTokenAlgorithm =>
            !isMlDsaAlgorithm(algorithm) && active.has(algorithm)
        );
        return [...classical, ...(await activePlainMlDsaAlgorithms(realm))];
      },
      async getJwks(realm) {
        // The realm's published `token_signing` keys in their window: the
        // active keys, `next` keys before they sign, and retired keys that may
        // still verify, each under its own `kid`, in a fixed order. ML-DSA
        // `AKP` entries sit beside the `OKP` and `RSA` ones (#246); classical
        // verifiers ignore the key types they do not understand.
        return signer.getJwks(SIGNER_CALLER, realm.id);
      },
    };

    fastify.decorate('jwtUtils', jwtUtils);

    /**
     * The checks every bearer-protected route shares: the credential, the
     * signature and expiry, the issuer, revocation and the DPoP binding.
     * `policy` changes only what it names; with none, this is `requireJwt`.
     */
    async function verifyRequestAccessToken(
      request: FastifyRequest,
      policy: AccessTokenCheckPolicy = {}
    ): Promise<JWTPayload> {
      // `Bearer`, or `DPoP` only when the host app verifies DPoP proofs: without
      // `verifyDpopProof` a `DPoP` header is no credential, as before DPoP. A
      // route that checks its own proofs (`requireDpop`) reads it either way.
      const routeProof = policy.requireDpop;
      const credential =
        routeProof === undefined
          ? jwtUtils.extractCredentialFromHeader(request.headers.authorization)
          : extractAccessTokenCredential(request.headers.authorization, {
              allowDpop: true,
            });
      if (!credential) {
        // No credential at all, an empty token or a scheme this server does
        // not take: the request "lacks any authentication information" (RFC
        // 6750 §3.1), which is not a refused token.
        throw new MissingAccessTokenError(
          'Missing or malformed Authorization header'
        );
      }
      const { scheme, token } = credential;
      const { acceptIssuer } = policy;
      // RFC 9700 mix-up defence: every bearer-protected route MUST only accept
      // tokens its realm issued. The token verifies only with the keys of the
      // request's realm (ADR-019 Decision 1, #491), and its issuer is pinned
      // to that realm's here, so a token minted in another realm is refused
      // outright. A route with its own issuer rule (#509) decides after the
      // signature check instead, below. `requireTyp` can only tighten the
      // operator's rollout switch (#283), never loosen it. With hybrid signing
      // on, the token's ML-DSA half is checked as well (#1187): this is the
      // server checking a token of its own.
      const payload = await verifyOwnRealmAccessToken(
        options.requestRealm(request),
        token,
        {
          pinIssuer: acceptIssuer === undefined,
          requireTyp:
            options.requireAccessTokenTyp === true ||
            policy.requireTyp === true,
        }
      );
      if (acceptIssuer !== undefined) {
        // A token that names no issuer is refused before the rule sees it.
        if (
          payload.iss === undefined ||
          !(await acceptIssuer(payload.iss, request))
        ) {
          throw new JWTInvalidError('Access token issuer is not accepted here');
        }
      }

      // RFC 7009 revocation: reject a signature-valid but explicitly revoked
      // token. The denylist check runs only AFTER verification (so an attacker
      // cannot probe the store with unsigned tokens) and only when the host app
      // wired a denylist; otherwise behaviour is unchanged. A route that sets
      // `routeChecksRevocation` asks it after this.
      if (
        policy.routeChecksRevocation !== true &&
        options.isTokenRevoked &&
        (await options.isTokenRevoked(payload.jti))
      ) {
        throw new JWTInvalidError('Token has been revoked');
      }

      if (routeProof !== undefined) {
        // A route that takes DPoP-bound tokens only (#520): never a Bearer
        // token, never a token bound to no key, and the proof is checked
        // against the route's own URL.
        if (scheme !== 'DPoP') {
          throw new JWTInvalidError(
            'This resource takes a DPoP-bound access token only'
          );
        }
        if (payload.cnf === undefined) {
          throw new JWTInvalidError(
            'The access token is not bound to a DPoP key'
          );
        }
        await routeProof(request, token, payload);
      } else if (scheme === 'DPoP' && options.verifyDpopProof !== undefined) {
        // RFC 9449 §7.1: the DPoP scheme carries a DPoP-bound token, checked
        // against the proof's key. A token bound to no key has nothing to
        // check the proof against.
        if (payload.cnf === undefined) {
          throw new JWTInvalidError(
            'The access token is not bound to a DPoP key'
          );
        }
        await options.verifyDpopProof(request, token, payload);
      } else {
        refuseBoundTokenAsBearer(payload);
      }

      return payload;
    }

    fastify.decorate('verifyRequestAccessToken', verifyRequestAccessToken);

    async function requireJwt(request: FastifyRequest): Promise<void> {
      request.jwtPayload = await verifyRequestAccessToken(request);
    }

    fastify.decorate('requireJwt', requireJwt);

    fastify.log.debug('JWT plugin registered');
  },
  {
    name: packageJson.name,
  }
);
