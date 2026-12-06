/**
 * JWT validation against the QAuth AS JWKS.
 *
 * This is the recommended, offline validation path. It verifies the bearer's
 * signature with the AS public keys (RFC 7517 JWKS), pins the algorithm to
 * defend against algorithm-confusion, and enforces `iss` and — the core
 * no-passthrough control — that `aud` contains THIS resource (RFC 8707).
 *
 * QAuth contract (auth-server): tokens are EdDSA- or ES384-signed (#1245) compact JWTs with
 * claims `sub`, `client_id`, `scope` (space-separated), `aud` (string or
 * array), `iss`, `iat`, `exp`; JWKS is served at
 * `${authorizationServer}/.well-known/jwks.json`.
 */

import {
  errors as joseErrors,
  type JWSHeaderParameters,
  type JWTPayload as JoseJWTPayload,
  jwtVerify,
} from 'jose';

import type { FetchLike, ValidatedToken } from '../types.js';
import { InvalidTokenError } from './errors.js';
import { DeniedKidError, JwksCache, resolveJwksCacheTiming } from './jwks-cache.js';
import { KidDenylist } from './kid-denylist.js';
import { parseScopes } from './scope.js';
import { refuseNonBearerToken } from './sender-constraint.js';

/**
 * The algorithms a QAuth access token is signed with, the guard's default
 * `allowedAlgorithms`: a realm's classical key is Ed25519 (`EdDSA`) or, since
 * #1245, P-384 (`ES384`). A resource registered to take RS256 access tokens
 * (#1177) passes `allowedAlgorithms: ['RS256']`: the default takes none.
 */
export const DEFAULT_TOKEN_ALGORITHMS: readonly string[] = Object.freeze(['EdDSA', 'ES384']);

export interface JwtValidatorOptions {
  /** JWKS document URL. */
  jwksUri: string;
  /** Expected issuer (`iss`) — the AS identifier. */
  issuer: string;
  /** Resource identifier that MUST appear in `aud`. */
  audience: string;
  /** Permitted signature algorithms. Defaults to {@link DEFAULT_TOKEN_ALGORITHMS}. */
  allowedAlgorithms?: string[];
  /**
   * Require the RFC 9068 `typ: at+jwt` protected header to be PRESENT (#283).
   * Defaults to `false`. See {@link ACCESS_TOKEN_TYP} for why a WRONG `typ` is
   * rejected unconditionally while a MISSING one is gated on this flag.
   */
  requireAccessTokenTyp?: boolean;
  /**
   * How long a fetched JWKS is used, in ms. Defaults to 300_000 (5 minutes),
   * the most the JWKS cache rule allows (ADR-019 Decision 9); a lower value is
   * allowed, a higher one only with
   * {@link JwtValidatorOptions.dangerouslyAllowJwksCacheAboveFiveMinutes}.
   */
  cacheTtlMs?: number;
  /**
   * The least time, in ms, between a JWKS fetch and a fetch for a token whose
   * `kid` the cached set lacks. Defaults to 60_000 (1 minute), the rule's.
   */
  unknownKidCooldownMs?: number;
  /**
   * Allow a {@link JwtValidatorOptions.cacheTtlMs} above 5 minutes. A key the
   * authorization server retires keeps verifying tokens here for as long as
   * the cache lives, so this breaks QAuth's JWKS cache rule.
   */
  dangerouslyAllowJwksCacheAboveFiveMinutes?: boolean;
  /**
   * The deny-list to honour: a token whose header names a `kid` on it (or a
   * hybrid token's `pqc_kid`) is refused, and the key verifies nothing.
   * Defaults to an empty list of the validator's own.
   */
  denylist?: KidDenylist;
  /** Injectable fetch for the JWKS. Defaults to the global `fetch`. */
  fetch?: FetchLike;
}

/**
 * RFC 9068 §2.1 `typ` of a JWT OAuth 2.0 access token.
 *
 * A resource server is the party this defends: the AS signs access tokens AND
 * OIDC ID tokens with the SAME key, so both resolve to the same JWKS entry and
 * both pass signature verification here. `typ` is the standard structural
 * discriminator between them, checked before any claim is read.
 *
 * Duplicated as a literal rather than imported from `@qauth-labs/server-jwt`
 * on purpose: `resource-guard` is the resource-server-side library and depends only
 * on `jose`. Its value is fixed by RFC 9068, not by QAuth.
 */
const ACCESS_TOKEN_TYP = 'at+jwt';

/**
 * Normalise a jose payload to {@link ValidatedToken}. `aud` is guaranteed
 * present and matching by the time we get here (jose checked it).
 */
function toValidatedToken(payload: JoseJWTPayload): ValidatedToken {
  const aud = payload.aud;
  const audience = aud == null ? [] : Array.isArray(aud) ? aud : [aud];
  return {
    sub: payload.sub,
    clientId: typeof payload['client_id'] === 'string' ? payload['client_id'] : undefined,
    scopes: parseScopes(payload['scope'] as string | undefined),
    audience,
    issuer: payload.iss,
    expiresAt: payload.exp,
    issuedAt: payload.iat,
    raw: payload as Record<string, unknown>,
    pqcVerified: false,
  };
}

/** A token that passed the classical checks, with the header its signature covers. */
export interface VerifiedAccessToken {
  /** The normalised claims; `pqcVerified` is `false`, as no post-quantum check ran. */
  readonly token: ValidatedToken;
  /** The protected header the verified Ed25519 signature covers. */
  readonly protectedHeader: Readonly<Record<string, unknown>>;
}

/**
 * The classical checks of a bearer token, and the key set they use. Internal:
 * {@link JwtValidator} is its public face, and the guard's post-quantum check
 * (#741) reads the verified header and shares the key set, so the ML-DSA key
 * follows the same cache rule and deny-list as the Ed25519 key.
 */
export class AccessTokenVerifier {
  /** The AS JWKS, every key it publishes, classical and ML-DSA alike. */
  readonly jwks: JwksCache;
  private readonly denylist: KidDenylist;
  private readonly issuer: string;
  private readonly audience: string;
  private readonly algorithms: string[];
  private readonly requireAccessTokenTyp: boolean;

  /**
   * @throws {ResourceGuardConfigError} for a cache timing the rule refuses: a
   *   value that is not a positive integer, or a cache lifetime above 5
   *   minutes without `dangerouslyAllowJwksCacheAboveFiveMinutes`.
   */
  constructor(options: JwtValidatorOptions) {
    this.issuer = options.issuer;
    this.audience = options.audience;
    this.algorithms = options.allowedAlgorithms ?? [...DEFAULT_TOKEN_ALGORITHMS];
    this.requireAccessTokenTyp = options.requireAccessTokenTyp === true;
    this.denylist = options.denylist ?? new KidDenylist();
    this.jwks = new JwksCache({
      url: new URL(options.jwksUri).href,
      timing: resolveJwksCacheTiming(
        {
          cacheTtlMs: options.cacheTtlMs,
          unknownKidCooldownMs: options.unknownKidCooldownMs,
          allowCacheAboveRule: options.dangerouslyAllowJwksCacheAboveFiveMinutes,
        },
        {
          cacheTtlMs: 'cacheTtlMs',
          unknownKidCooldownMs: 'unknownKidCooldownMs',
          allowCacheAboveRule: 'dangerouslyAllowJwksCacheAboveFiveMinutes',
        }
      ),
      denylist: this.denylist,
      fetch: options.fetch,
    });
  }

  /**
   * The key for a token's protected header. A hybrid token names its ML-DSA
   * key in `pqc_kid` as well (#741): a token naming a denied key there is
   * refused too, since the two keys of a hybrid pair retire together and
   * their two retirement events may arrive apart. It is checked before the
   * lookup, so a denied key fetches nothing, and again after it, since a
   * retirement event may land while the lookup waits on a fetch (the cache
   * checks `kid` again itself).
   */
  private readonly getKey = async (header: JWSHeaderParameters) => {
    const pqcKid = header['pqc_kid'];
    const refuseDeniedPqcKid = (): void => {
      if (typeof pqcKid === 'string' && this.denylist.has(pqcKid)) {
        throw new DeniedKidError(pqcKid);
      }
    };
    refuseDeniedPqcKid();
    let key: Awaited<ReturnType<JwksCache['getKey']>>;
    try {
      key = await this.jwks.getKey(header);
    } catch (error) {
      refuseDeniedPqcKid();
      throw error;
    }
    refuseDeniedPqcKid();
    return key;
  };

  /**
   * Verify a bearer token. Resolves to the normalised claims, and the
   * protected header the signature covers, on success.
   *
   * @throws {InvalidTokenError} for any verification failure — bad signature,
   * expiry, wrong issuer, wrong/absent audience, disallowed algorithm, an
   * unknown or denied signing key (#668), a
   * `typ` that is not `at+jwt` (#283), or a sender-constrained token (one
   * carrying `cnf`, such as a DPoP-bound token), which needs a proof this SDK
   * does not verify. The reason is short and non-sensitive (safe for
   * `error_description`/logs); the token is never included.
   */
  async verify(token: string): Promise<VerifiedAccessToken> {
    let payload: JoseJWTPayload;
    let protectedHeader: Record<string, unknown>;
    try {
      ({ payload, protectedHeader } = await jwtVerify(token, this.getKey, {
        algorithms: this.algorithms,
        issuer: this.issuer,
        // jose enforces audience membership: the token's `aud` (string or
        // array) MUST contain this resource. This is the RFC 8707 binding
        // that prevents accepting tokens minted for another audience.
        audience: this.audience,
      }));
    } catch (error) {
      throw new InvalidTokenError(describeJoseError(error), {
        jwksUnavailable: isJwksUnavailable(error),
      });
    }
    // #283 RFC 9068 §2.1. `protectedHeader` is the header the verified
    // SIGNATURE covers — never `decodeProtectedHeader`, whose output an
    // attacker rewrites at will. Outside the try/catch above so this rejection
    // is not laundered into a generic jose-error string.
    this.assertAccessTokenTyp(protectedHeader['typ']);
    // RFC 9449 §7.2: a token bound to a key (`cnf`) needs a proof of
    // possession, and this SDK verifies none, so it is refused rather than
    // accepted as a plain bearer. Read from the verified payload only.
    refuseNonBearerToken(payload['cnf']);
    return { token: toValidatedToken(payload), protectedHeader };
  }

  /**
   * Reject a token that is not an RFC 9068 access token (#283).
   *
   * Two cases, gated differently because only one is a rollout hazard:
   *
   * - `typ` present but not `at+jwt` → ALWAYS rejected. This is the control
   *   that stops an ID token (`typ: JWT`, same signing key, same JWKS entry)
   *   being replayed as a bearer token, and it is safe to enforce immediately
   *   because no token issued before #283 carries any `typ`.
   * - `typ` absent → accepted unless `requireAccessTokenTyp` is set. An AS that
   *   has not yet deployed #283, or one still draining tokens minted by its
   *   previous build, emits `typ`-less access tokens that are otherwise
   *   entirely valid; rejecting them by default would break every such
   *   deployment on upgrade of THIS library.
   */
  private assertAccessTokenTyp(signedTyp: unknown): void {
    if (signedTyp === undefined) {
      if (this.requireAccessTokenTyp) {
        throw new InvalidTokenError('token is missing the required at+jwt type');
      }
      return;
    }
    if (signedTyp !== ACCESS_TOKEN_TYP) {
      throw new InvalidTokenError('token is not an access token (typ is not at+jwt)');
    }
  }
}

/**
 * A reusable JWT validator. Construct once and call
 * {@link JwtValidator.validate} per request: the JWKS is cached by QAuth's
 * JWKS cache rule (see `jwks-cache.ts`). It checks the Ed25519 signature
 * alone, so its tokens carry `pqcVerified: false`; `ResourceGuard` adds the
 * post-quantum check of a hybrid token (#741).
 */
export class JwtValidator {
  private readonly verifier: AccessTokenVerifier;

  /**
   * @throws {ResourceGuardConfigError} for a cache timing the rule refuses: a
   *   value that is not a positive integer, or a cache lifetime above 5
   *   minutes without `dangerouslyAllowJwksCacheAboveFiveMinutes`.
   */
  constructor(options: JwtValidatorOptions) {
    this.verifier = new AccessTokenVerifier(options);
  }

  /**
   * Verify a bearer token. Resolves to the normalised claims on success.
   *
   * @throws {InvalidTokenError} for any verification failure — bad signature,
   * expiry, wrong issuer, wrong/absent audience, disallowed algorithm, an
   * unknown or denied signing key (#668), a
   * `typ` that is not `at+jwt` (#283), or a sender-constrained token (one
   * carrying `cnf`, such as a DPoP-bound token), which needs a proof this SDK
   * does not verify. The reason is short and non-sensitive (safe for
   * `error_description`/logs); the token is never included.
   */
  async validate(token: string): Promise<ValidatedToken> {
    return (await this.verifier.verify(token)).token;
  }
}

/**
 * Whether a verification error means the key set could not be obtained, as
 * opposed to a verdict on the token: a JWKS fetch timeout, a malformed key set,
 * jose's generic error for a non-2xx JWKS response, or a transport error that
 * is not a jose error at all.
 */
export function isJwksUnavailable(error: unknown): boolean {
  if (error instanceof DeniedKidError) {
    return false;
  }
  if (error instanceof joseErrors.JWKSTimeout || error instanceof joseErrors.JWKSInvalid) {
    return true;
  }
  if (error instanceof joseErrors.JOSEError) {
    return error.code === 'ERR_JOSE_GENERIC';
  }
  return true;
}

/**
 * Map a jose verification error to a short, non-sensitive reason string.
 * Deliberately coarse — we do not want to give an attacker a precise oracle,
 * but the categories below are standard and safe to surface.
 */
function describeJoseError(error: unknown): string {
  if (error instanceof DeniedKidError) {
    return 'signing key is denied';
  }
  if (error instanceof joseErrors.JWTExpired) {
    return 'token expired';
  }
  if (error instanceof joseErrors.JWTClaimValidationFailed) {
    // Covers issuer/audience mismatch — the no-passthrough rejection lands here.
    if (error.claim === 'aud') {
      return 'token audience does not match this resource';
    }
    if (error.claim === 'iss') {
      return 'token issuer not trusted';
    }
    return 'token claim validation failed';
  }
  if (error instanceof joseErrors.JWSSignatureVerificationFailed) {
    return 'signature verification failed';
  }
  if (error instanceof joseErrors.JOSEAlgNotAllowed) {
    return 'token algorithm not allowed';
  }
  if (error instanceof joseErrors.JWKSNoMatchingKey) {
    return 'no matching signing key';
  }
  if (error instanceof joseErrors.JOSEError) {
    return 'token verification failed';
  }
  return 'token verification failed';
}
