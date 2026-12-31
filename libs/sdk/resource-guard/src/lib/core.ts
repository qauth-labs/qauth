/**
 * Framework-agnostic core of `resource-guard`.
 *
 * `ResourceGuard` encapsulates everything that does not depend on a web framework:
 * config resolution, validator selection (JWT vs introspection), the
 * post-quantum check of a hybrid token (`pqc.ts`), bearer extraction, the
 * DPoP proof check of a DPoP-bound token and the delegation chain (#667), the
 * RFC 9728 metadata document, and scope enforcement / step-up.
 * The Fastify plugin is a thin adapter over this; other frameworks can wrap it
 * identically.
 *
 * No-passthrough guarantee: this core only ever *validates* an inbound token
 * and returns its claims. It never returns or forwards the raw token to an
 * upstream call site, and audience binding is enforced by both validators, so
 * a token minted for another resource cannot be replayed here.
 */

import { decodeJwt } from 'jose';

import type {
  AuthenticateRequest,
  DpopMode,
  IntrospectionClientCredentials,
  PqcMode,
  ResourceGuardConfig,
  ResourceGuardLogger,
  TokenActor,
  ValidatedToken,
  ValidationMode,
} from '../types.js';
import {
  checkedActors,
  DEFAULT_MAX_ACT_DEPTH,
  type DelegationPolicy,
} from './act-chain.js';
import { challengeForError, type DpopChallengeOptions } from './challenge.js';
import { DpopProofVerifier, dpopRequestUrl } from './dpop-proof.js';
import {
  InsufficientScopeError,
  InvalidTokenError,
  MissingTokenError,
  ResourceGuardConfigError,
  type ResourceGuardError,
} from './errors.js';
import {
  resolveIntrospectionCacheMaxAge,
  TokenIntrospection,
} from './introspection-validator.js';
import {
  JwksCache,
  type JwksCacheTiming,
  resolveJwksCacheTiming,
} from './jwks-cache.js';
import {
  AccessTokenVerifier,
  type TokenClaims,
  type VerifiedAccessToken,
} from './jwt-validator.js';
import { KidDenylist } from './kid-denylist.js';
import {
  buildProtectedResourceMetadata,
  metadataPathForResource,
  metadataUrlForResource,
  type ProtectedResourceMetadata,
} from './metadata.js';
import { warnOfPlainHttp } from './plain-http.js';
import {
  carriesSignatures,
  checkDetachedSignatures,
  configuredPqcMode,
  PqcPolicy,
  type SignatureAnswer,
  SignatureCheckCache,
  signaturesOf,
} from './pqc.js';
import {
  presentedPqcSignatureField,
  signatureOfPqcSignatureField,
} from './pqc-signature-field.js';
import { PqcSignatureReference } from './pqc-signature-reference.js';
import { hasRequiredScopes, missingScopes } from './scope.js';
import {
  type ReceivedSecurityEvent,
  type SecurityEventPushRequest,
  type SecurityEventPushResponse,
  SecurityEventReceiver,
} from './security-events.js';
import {
  BINDING_MISMATCH_REASON,
  boundThumbprint,
} from './sender-constraint.js';

function stripTrailingSlash(value: string): string {
  return value.length > 1 && value.endsWith('/') ? value.slice(0, -1) : value;
}

/** The scheme a token was presented under. */
type Scheme = 'Bearer' | 'DPoP';

/**
 * A token the validator accepted: its claims, the thumbprint of the key it is
 * bound to (`cnf.jkt`, only under the `DPoP` scheme) and its actors, both
 * checked by the guard's policy. The DPoP proof is not checked yet.
 */
interface AdmittedToken {
  readonly claims: TokenClaims;
  readonly jkt: string | undefined;
  readonly actors: TokenActor[];
}

/** What the guard's own check of a verified token admitted, and the `act` it read. */
interface OwnAdmission {
  readonly jkt: string | undefined;
  readonly actors: TokenActor[];
  readonly act: unknown;
}

/** The `act` claim of a token that is a compact JWS, unverified; `undefined` for any other token. */
function actCarriedBy(token: string): unknown {
  try {
    return decodeJwt(token)['act'];
  } catch {
    return undefined;
  }
}

/** Whether two lists name the same actors, in the same order. */
function sameActors(
  a: readonly TokenActor[],
  b: readonly TokenActor[]
): boolean {
  return (
    a.length === b.length &&
    a.every((actor, i) => actor.sub === b[i]?.sub && actor.iss === b[i]?.iss)
  );
}

/**
 * A token validator: JWT-backed or introspection-backed. `request` is what
 * else of the request the validator may read: the `PQC-Signature` field, in
 * `jwt` mode only. `scheme` decides which binding the token may have.
 */
interface TokenValidator {
  validate(
    token: string,
    request: AuthenticateRequest,
    scheme: Scheme
  ): Promise<AdmittedToken>;
}

/** `Bearer` plus the spaces after it; anchored, one quantifier, so matching is linear. */
const BEARER_SCHEME = /^Bearer +/i;

/** Line terminators, which a credential may not contain (RFC 6750 §2.1 b64token). */
const LINE_TERMINATOR = /[\n\r\u2028\u2029]/;

/**
 * The RFC 9449 §7.1 `DPoP` scheme, matched case-insensitively (RFC 9110
 * §11.1), accepted with `dpop: 'accept'` or `'required'` (#667).
 */
const DPOP_SCHEME = /^DPoP +/i;

/**
 * Why a request under the `DPoP` scheme is refused with `dpop: 'off'`: the
 * guard then checks no DPoP proof, so it accepts only the `Bearer` scheme,
 * and a sender-constrained token is refused under that scheme too.
 */
const DPOP_SCHEME_UNSUPPORTED =
  'The DPoP authorization scheme is not supported; this resource accepts unbound Bearer tokens only';

/** Why a request under the `Bearer` scheme is refused with `dpop: 'required'`. */
const BEARER_SCHEME_UNSUPPORTED =
  'The Bearer authorization scheme is not accepted; this resource requires DPoP-bound tokens';

/** Why a token's introspection answer names another delegation chain than the token. */
const ACT_MISMATCH_REASON =
  'introspection reports another delegation chain than the token carries';

/**
 * The credential after `scheme` in an `Authorization` value, or `null`. The
 * scheme match is case-insensitive; the credential is returned verbatim.
 *
 * Parsed by slicing after a linear scheme match rather than with one
 * `/^Bearer[ ]+(.+)$/i`: that pattern backtracks polynomially when many spaces
 * precede a line terminator.
 */
function credentialAfter(
  scheme: RegExp,
  authorization: string | undefined | null
): string | null {
  if (!authorization) {
    return null;
  }
  const value = authorization.trim();
  const match = scheme.exec(value);
  if (!match) {
    return null;
  }
  // Checked before trimming: `trim()` would strip a leading line terminator
  // and let `"Bearer \nx"` through, which the regex form never accepted.
  const rest = value.slice(match[0].length);
  if (LINE_TERMINATOR.test(rest)) {
    return null;
  }
  const token = rest.trim();
  return token.length > 0 ? token : null;
}

/**
 * The algorithms of a QAuth realm's `event_signing` keys, the guard's default
 * `securityEvents.allowedAlgorithms`: EdDSA, RS256 and, since #1245, ES384.
 */
export const DEFAULT_SET_ALGORITHMS: readonly string[] = Object.freeze([
  'EdDSA',
  'RS256',
  'ES384',
]);

/**
 * Extract a bearer token from an `Authorization` header value (RFC 6750 §2.1).
 * The scheme match is case-insensitive; the credential is returned verbatim.
 * Returns `null` when the header is absent or not a non-empty Bearer.
 *
 * Parsed by slicing after a linear scheme match rather than with one
 * `/^Bearer[ ]+(.+)$/i`: that pattern backtracks polynomially when many spaces
 * precede a line terminator, and this function is exported for callers that
 * may not have an HTTP parser's header rules in front of it.
 */
export function extractBearerToken(
  authorization: string | undefined | null
): string | null {
  return credentialAfter(BEARER_SCHEME, authorization);
}

export class ResourceGuard {
  /** Canonical resource identifier (`aud` tokens must carry). */
  readonly resource: string;
  /** Canonical AS issuer identifier. */
  readonly authorizationServer: string;
  /** Default scopes required for any access. */
  readonly requiredScopes: string[];
  readonly validationMode: ValidationMode;

  /**
   * Every scope the resource understands: advertised in its metadata and on
   * the credential-absent 401 of a call with no per-operation scopes, never
   * required of a token. `requiredScopes` unless the config lists them.
   * Private, so no caller can reach `requiredScopes` through it: trimming
   * what is advertised must never change what is enforced.
   */
  private readonly scopesSupported: readonly string[];
  private readonly validator: TokenValidator;
  private readonly metadata: ProtectedResourceMetadata;
  /** The `kid`s no key set of this guard may verify with (#668). */
  private readonly denylist: KidDenylist;
  /** How every JWKS of this guard is cached: QAuth's rule unless lowered. */
  private readonly jwksTiming: JwksCacheTiming;
  /**
   * The issuer's reference endpoint of detached post-quantum signatures
   * (ADR-022 §2), which needs no credentials: the last source of a token's
   * signature in `jwt` mode, and the source of a SET's.
   */
  private readonly pqcReference: PqcSignatureReference;
  private readonly securityEventReceiver: SecurityEventReceiver | undefined;
  private readonly logger: ResourceGuardLogger;
  /** Whether DPoP-bound tokens are accepted (#667). */
  private readonly dpopMode: DpopMode;
  /** The proof verifier, with `dpop` on. */
  private readonly dpopVerifier: DpopProofVerifier | undefined;
  /** The resource's origin, which a proof's `htu` must name. */
  private readonly resourceOrigin: string | undefined;
  /** The delegation chains accepted (#667). */
  private readonly delegation: DelegationPolicy;

  constructor(config: ResourceGuardConfig) {
    if (!config.resource) {
      throw new ResourceGuardConfigError('`resource` is required');
    }
    if (!config.authorizationServer) {
      throw new ResourceGuardConfigError('`authorizationServer` is required');
    }

    this.resource = stripTrailingSlash(config.resource);
    this.authorizationServer = stripTrailingSlash(config.authorizationServer);
    this.requiredScopes = config.requiredScopes ?? [];
    this.scopesSupported = resolveScopesSupported(
      config.scopesSupported,
      this.requiredScopes
    );
    this.validationMode = config.validationMode ?? 'jwt';
    this.logger = config.logger ?? console;

    this.jwksTiming = resolveJwksCacheTiming(
      {
        cacheTtlMs: config.jwksCacheTtlMs,
        unknownKidCooldownMs: config.jwksUnknownKidCooldownMs,
        allowCacheAboveRule: config.dangerouslyAllowJwksCacheAboveFiveMinutes,
      },
      {
        cacheTtlMs: 'jwksCacheTtlMs',
        unknownKidCooldownMs: 'jwksUnknownKidCooldownMs',
        allowCacheAboveRule: 'dangerouslyAllowJwksCacheAboveFiveMinutes',
      }
    );
    if (config.deniedKids !== undefined && !Array.isArray(config.deniedKids)) {
      throw new ResourceGuardConfigError(
        '`deniedKids` must be an array of kid strings'
      );
    }
    try {
      this.denylist = new KidDenylist(config.deniedKids ?? []);
    } catch {
      throw new ResourceGuardConfigError(
        '`deniedKids` must hold non-empty strings'
      );
    }
    this.pqcReference = new PqcSignatureReference({
      issuer: this.authorizationServer,
      // The endpoint the metadata names is read again as often as the JWKS,
      // and after a failed read as soon as an unknown `kid` may fetch again.
      metadataMaxAgeMs: this.jwksTiming.maxAgeMs,
      metadataRetryMs: this.jwksTiming.unknownKidCooldownMs,
      allowPlainHttp: config.dangerouslyAllowPlainHttp === true,
      fetch: config.fetch,
    });
    this.dpopMode = resolveDpopMode(config);
    this.delegation = resolveDelegationPolicy(config);
    if (this.dpopMode !== 'off') {
      this.resourceOrigin = resourceOriginOf(this.resource);
      this.dpopVerifier = new DpopProofVerifier({
        algorithms: config.dpopAlgorithms,
        replayStore: config.dpopReplayStore,
        nonces: config.dpopNonces,
      });
    }
    this.validator = this.buildValidator(config);
    this.securityEventReceiver = this.buildSecurityEventReceiver(config);

    this.metadata = buildProtectedResourceMetadata({
      resource: this.resource,
      authorizationServer: this.authorizationServer,
      scopesSupported:
        this.scopesSupported.length > 0 ? [...this.scopesSupported] : undefined,
      dpopSigningAlgValuesSupported: this.dpopVerifier
        ? [...this.dpopVerifier.algorithms]
        : undefined,
      dpopBoundAccessTokensRequired: this.dpopMode === 'required',
    });

    // `resource` is an identifier the guard never calls, so it is not checked.
    warnOfPlainHttp(
      {
        authorizationServer: config.authorizationServer,
        jwksUri: config.jwksUri,
        introspectionEndpoint: config.introspectionEndpoint,
        'securityEvents.jwksUri': config.securityEvents?.jwksUri,
      },
      config
    );
  }

  /**
   * What binds a verified token presented under `scheme`, and its actors, by
   * this guard's policy: `cnf` first, as the guard did before #667, then
   * `act`.
   *
   * @throws {InvalidTokenError} when either is refused.
   */
  private admit(
    claims: TokenClaims,
    scheme: Scheme,
    tokenType?: unknown
  ): { jkt: string | undefined; actors: TokenActor[] } {
    const jkt = boundThumbprint(
      { cnf: claims.raw['cnf'], tokenType },
      this.dpopMode,
      scheme
    );
    return { jkt, actors: checkedActors(claims.raw['act'], this.delegation) };
  }

  /** {@link admit} for an introspection answer, whose `token_type` counts too. */
  private admitAnswer(
    claims: TokenClaims,
    scheme: Scheme
  ): { jkt: string | undefined; actors: TokenActor[] } {
    return this.admit(claims, scheme, claims.raw['token_type']);
  }

  /**
   * {@link admitAnswer} where the answer is all the guard has: with
   * `introspectionLocalCheck: false`, or when the JWKS could not be fetched.
   * QAuth's answer names no actors, so a token that is a JWS has its chain
   * read from the token itself, and checked as the local check would: the
   * authorization server answered active for exactly this token, having
   * verified its signature, so the chain is the one it issued. Without this,
   * a delegated token would pass as not delegated, past `allowDelegation`
   * and `maxActDepth`. An answer that names a chain must name the same one.
   */
  private admitAnswerAlone(
    token: string,
    claims: TokenClaims,
    scheme: Scheme
  ): { jkt: string | undefined; actors: TokenActor[] } {
    const answer = this.admitAnswer(claims, scheme);
    const carried = actCarriedBy(token);
    if (carried === undefined) {
      return answer;
    }
    const actors = checkedActors(carried, this.delegation);
    if (claims.raw['act'] !== undefined && !sameActors(answer.actors, actors)) {
      throw new InvalidTokenError(ACT_MISMATCH_REASON);
    }
    return { jkt: answer.jkt, actors };
  }

  /**
   * {@link admitAnswer} for a token the guard verified itself: the answer must
   * bind it to the key the token names, and name the same actors when it
   * names any. A chain only the answer names is taken from it.
   *
   * @throws {InvalidTokenError} when the answer is refused or disagrees.
   */
  private admitAgreeingAnswer(
    claims: TokenClaims,
    scheme: Scheme,
    own: OwnAdmission
  ): { jkt: string | undefined; actors: TokenActor[] } {
    const answer = this.admitAnswer(claims, scheme);
    if (answer.jkt !== own.jkt) {
      throw new InvalidTokenError(BINDING_MISMATCH_REASON);
    }
    if (
      claims.raw['act'] !== undefined &&
      !sameActors(answer.actors, own.actors)
    ) {
      throw new InvalidTokenError(ACT_MISMATCH_REASON);
    }
    return {
      jkt: answer.jkt,
      actors: own.act === undefined ? answer.actors : own.actors,
    };
  }

  private buildValidator(config: ResourceGuardConfig): TokenValidator {
    const pqcMode = configuredPqcMode(config.pqc);
    if (this.validationMode === 'introspection') {
      if (!config.introspectionClient) {
        throw new ResourceGuardConfigError(
          'introspection mode requires `introspectionClient` credentials (RFC 7662 client auth)'
        );
      }
      const introspection = this.buildIntrospection(
        config,
        config.introspectionClient
      );
      // Verify locally BEFORE introspecting. The AS only ever reports a token
      // active after verifying it as a JWT it signed, so a bearer the JWKS
      // cannot verify can never be active and is refused here without an
      // introspection call. Without this gate every inbound bearer, made-up
      // ones included, costs one call against this RS's introspection
      // budget at the AS (QAuth's: 600 a minute per client by default, #750)
      // — anyone able to reach this RS could empty that budget and have every
      // valid token answered with an upstream 429 for the rest of the window.
      // A token that passes is asked about once per cache age (60 seconds by
      // default, `introspectionCacheTtlMs`), not once per request. The introspection
      // verdict stays authoritative: it reflects revocation and carries the
      // detached PQC signature, neither of which the local check can see.
      //
      // `introspectionLocalCheck: false` turns the gate off for an AS that
      // issues opaque tokens. A JWKS outage is not a verdict on the token, so
      // it falls through to the authoritative introspection call rather than
      // answering 401 for every caller — while the guard checks Ed25519
      // alone: a post-quantum check needs the verified header and the ML-DSA
      // key, and the outage gives neither (#741).
      if (config.introspectionLocalCheck === false) {
        if (pqcMode !== undefined && pqcMode !== 'off') {
          throw new ResourceGuardConfigError(
            `\`pqc: '${pqcMode}'\` needs the local check: it verifies a hybrid token's post-quantum ` +
              'signature against its verified header and the AS JWKS, which ' +
              '`introspectionLocalCheck: false` leaves unread'
          );
        }
        // The answer says what binds the token; its actors are read from the
        // token when it is a JWS.
        return {
          validate: async (token, _request, scheme) => {
            const claims = await introspection.claims(token);
            return { claims, ...this.admitAnswerAlone(token, claims, scheme) };
          },
        };
      }
      const local = this.buildAccessTokenVerifier(config);
      const pqc = this.buildPqcPolicy(pqcMode, local);
      // The signatures come in the introspection answer the guard asks for on
      // every request; the `PQC-Signature` field is not read (ADR-022 §4).
      // They are checked once per token: the outcome is kept until it
      // expires (ADR-022, the 2026-12-05 amendment), but only from an answer
      // that carries every signature the token asserts. One that lacks one,
      // as when the AS's signature store did not answer, is checked and not
      // kept, so the next answer decides again.
      const checks = new SignatureCheckCache();
      // The token's own binding and chain are checked before the call, so a
      // token they refuse spends none; the answer's must then agree with
      // them, and a chain only the answer names is taken from it (QAuth's
      // answer names none).
      const introspectAdmitted = async (
        token: string,
        scheme: Scheme,
        own: OwnAdmission
      ): Promise<AdmittedToken> => {
        const claims = await introspection.claims(token, true);
        return { claims, ...this.admitAgreeingAnswer(claims, scheme, own) };
      };
      return {
        validate: async (token, _request, scheme) => {
          let verified: VerifiedAccessToken;
          try {
            verified = await local.verify(token);
          } catch (error) {
            if (
              !(error instanceof InvalidTokenError && error.jwksUnavailable) ||
              !pqc.allowsUnverifiedFallthrough()
            ) {
              throw error;
            }
            const claims = await introspection.claims(token);
            return { claims, ...this.admitAnswerAlone(token, claims, scheme) };
          }
          const own = {
            ...this.admit(verified.token, scheme),
            act: verified.token.raw['act'],
          };
          // A plain ML-DSA token (#1241) is post-quantum-signed itself: no
          // detached signature applies to it, and the policy is met.
          if (verified.plainMlDsa) {
            const admitted = await introspectAdmitted(token, scheme, own);
            return {
              ...admitted,
              claims: { ...admitted.claims, pqcVerified: true },
            };
          }
          // Steps the header alone decides come first, so a token they refuse
          // spends no introspection call.
          const assertion = pqc.assess(verified.protectedHeader);
          const admitted = await introspectAdmitted(token, scheme, own);
          const introspected = admitted.claims;
          if (assertion === null) {
            return admitted;
          }
          await checkDetachedSignatures(
            pqc,
            checks,
            token,
            assertion,
            verified.token.expiresAt,
            {
              fetch: async () => {
                const lasting = carriesSignatures(
                  introspected.raw,
                  assertion.hbs !== undefined
                );
                // An answer that lacks a signature is not kept either (#750):
                // the next request asks the AS again rather than reading the
                // same gap from the cache.
                if (!lasting) {
                  await introspection.forget(token, true);
                }
                return { transport: introspected.raw, lasting };
              },
            }
          );
          return {
            ...admitted,
            claims: { ...introspected, pqcVerified: true },
          };
        },
      };
    }

    // Default: local JWT verification against the AS JWKS.
    const local = this.buildAccessTokenVerifier(config);
    if (pqcMode === 'off') {
      // The classical signature alone, exactly as before #741.
      return {
        validate: async (token, _request, scheme) => {
          const { token: claims } = await local.verify(token);
          return { claims, ...this.admit(claims, scheme) };
        },
      };
    }
    // ADR-022 §4 and its 2026-12-05 amendment: for a token that asserts a
    // post-quantum signature, each signature comes from the first of these
    // that has it, so a guard needs no credentials to check them:
    //
    // 1. the request's `PQC-Signature` field, for the ML-DSA signature only,
    //    which it alone decides: a field that does not parse or does not
    //    verify refuses the request;
    // 2. the outcome kept for the token: that it verified, with the key it
    //    verified with, or why it was refused;
    // 3. introspection, when `introspectionClient` is set;
    // 4. the issuer's reference endpoint.
    //
    // No request field carries the hash-based signature, so a guard that
    // received the ML-DSA one in the field still asks 3 or 4 for it. Sources
    // 3 and 4 are asked once per token: what their answer comes to is kept
    // until the token expires, and concurrent requests with a new token
    // share one call. The claims stay those of the verified JWT.
    const introspection = config.introspectionClient
      ? this.buildIntrospection(config, config.introspectionClient)
      : undefined;
    const reference = this.pqcReference;
    const checks = new SignatureCheckCache();
    const pqc = this.buildPqcPolicy(pqcMode, local);
    // Sources 3 and 4: introspection first, and the reference endpoint for
    // what its answer lacks; each signature from the first that has it.
    const fetchSignatures = async (
      token: string,
      digest: string,
      hashBased: boolean,
      scheme: Scheme,
      own: OwnAdmission
    ): Promise<SignatureAnswer> => {
      let introspected: Readonly<Record<string, unknown>> | undefined;
      if (introspection !== undefined) {
        // A token introspection reports inactive is refused here, without
        // asking the reference endpoint; so is one whose answer binds it
        // otherwise than the token does, as before #667 an answer that
        // reported any binding was.
        const claims = await introspection.claims(token, true);
        this.admitAgreeingAnswer(claims, scheme, own);
        introspected = claims.raw;
        if (carriesSignatures(introspected, hashBased)) {
          return { transport: introspected, lasting: true };
        }
      }
      const answer = await reference.fetch(digest);
      return {
        transport: signaturesOf([introspected, answer.transport]),
        lasting: answer.lasting,
      };
    };
    return {
      validate: async (token, request, scheme) => {
        const verified = await local.verify(token);
        // Binding and chain first, as before #667 the binding was: a token
        // they refuse fetches no signature.
        const admitted = {
          claims: verified.token,
          ...this.admit(verified.token, scheme),
        };
        const own = {
          jkt: admitted.jkt,
          actors: admitted.actors,
          act: verified.token.raw['act'],
        };
        // A plain ML-DSA token (#1241) verified with its ML-DSA key: no
        // detached signature applies to it, and it meets every mode.
        if (verified.plainMlDsa) {
          return admitted;
        }
        const assertion = pqc.assess(verified.protectedHeader);
        if (assertion === null) {
          return admitted;
        }
        const field = presentedPqcSignatureField(request.pqcSignature);
        await checkDetachedSignatures(
          pqc,
          checks,
          token,
          assertion,
          verified.token.expiresAt,
          {
            presented:
              field === undefined
                ? undefined
                : { pqc_signature: signatureOfPqcSignatureField(field) },
            fetch: (digest) =>
              fetchSignatures(
                token,
                digest,
                assertion.hbs !== undefined,
                scheme,
                own
              ),
          }
        );
        return {
          ...admitted,
          claims: { ...verified.token, pqcVerified: true },
        };
      },
    };
  }

  private buildIntrospection(
    config: ResourceGuardConfig,
    client: IntrospectionClientCredentials
  ): TokenIntrospection {
    return new TokenIntrospection({
      endpoint:
        config.introspectionEndpoint ??
        `${this.authorizationServer}/oauth/introspect`,
      audience: this.resource,
      client,
      fetch: config.fetch,
      // Checked under the config's own name: at most 60 seconds (#750).
      cacheMaxAgeMs: resolveIntrospectionCacheMaxAge(
        config.introspectionCacheTtlMs,
        'introspectionCacheTtlMs'
      ),
    });
  }

  private buildAccessTokenVerifier(
    config: ResourceGuardConfig
  ): AccessTokenVerifier {
    return new AccessTokenVerifier({
      jwksUri:
        config.jwksUri ?? `${this.authorizationServer}/.well-known/jwks.json`,
      issuer: this.authorizationServer,
      audience: this.resource,
      allowedAlgorithms: config.allowedAlgorithms,
      // Checked against the rule above, under the config's own names.
      cacheTtlMs: this.jwksTiming.maxAgeMs,
      unknownKidCooldownMs: this.jwksTiming.unknownKidCooldownMs,
      dangerouslyAllowJwksCacheAboveFiveMinutes:
        config.dangerouslyAllowJwksCacheAboveFiveMinutes,
      denylist: this.denylist,
      // #283 rollout switch. Default-off here mirrors the validator's own
      // default; a wrong `typ` is rejected either way.
      requireAccessTokenTyp: config.requireAccessTokenTyp === true,
      fetch: config.fetch,
    });
  }

  /** The post-quantum check over the classical check's key set, so one cache rule and one deny-list cover both keys. */
  private buildPqcPolicy(
    mode: PqcMode | undefined,
    local: AccessTokenVerifier
  ): PqcPolicy {
    return new PqcPolicy({
      configured: mode,
      jwks: local.jwks,
      logger: this.logger,
    });
  }

  private buildSecurityEventReceiver(
    config: ResourceGuardConfig
  ): SecurityEventReceiver | undefined {
    const events = config.securityEvents;
    if (events === undefined) {
      return undefined;
    }
    if (typeof events.audience !== 'string' || events.audience.length === 0) {
      throw new ResourceGuardConfigError(
        "`securityEvents.audience` is required: the client_id of the stream receiver, which QAuth puts in every SET's aud"
      );
    }
    if (
      events.authorizationHeader !== undefined &&
      events.authorizationHeader.length === 0
    ) {
      throw new ResourceGuardConfigError(
        '`securityEvents.authorizationHeader` must not be empty'
      );
    }
    // The transmitter's keys, kept by the same rule and the same deny-list
    // as the token keys.
    const jwks = new JwksCache({
      url: new URL(
        events.jwksUri ?? `${this.authorizationServer}/ssf/jwks.json`
      ).href,
      timing: this.jwksTiming,
      denylist: this.denylist,
      fetch: config.fetch,
    });
    return new SecurityEventReceiver({
      issuer: this.authorizationServer,
      audience: events.audience,
      algorithms: events.allowedAlgorithms ?? [...DEFAULT_SET_ALGORITHMS],
      jwks,
      denylist: this.denylist,
      authorization: events.authorizationHeader,
      // ADR-022 §4: a SET's post-quantum half is required once the
      // transmitter's JWKS publishes an `AKP` key, and its hash-based
      // signature once it publishes an SLH-DSA key (the 2026-12-05
      // amendment), whatever `pqc` says of tokens; its signatures are
      // fetched by reference.
      pqc: new PqcPolicy({ configured: undefined, jwks, logger: this.logger }),
      pqcSignatures: this.pqcReference,
    });
  }

  /** Whether this guard receives security events (`securityEvents` is configured). */
  get acceptsSecurityEvents(): boolean {
    return this.securityEventReceiver !== undefined;
  }

  /**
   * Refuse every token whose header names `kid`, at once, whatever a JWKS
   * lists, and drop the key from every key set this guard caches. A verified
   * key-retirement event does this by itself; call it to act on a retirement
   * learned another way.
   *
   * @returns whether the `kid` was newly denied.
   */
  denyKid(kid: string): boolean {
    return this.denylist.deny(kid);
  }

  /** Whether `kid` is on this guard's deny-list. */
  isKidDenied(kid: string): boolean {
    return this.denylist.has(kid);
  }

  /** The `kid`s on this guard's deny-list, in the order they were denied. */
  deniedKids(): string[] {
    return this.denylist.list();
  }

  /**
   * Verify a compact Security Event Token from QAuth and act on it: a
   * key-retirement event (`urn:qauth:secevent:key-emergency-retired:v1-rc.0`)
   * puts its `kid` on the deny-list at once. The SET must verify with a key
   * of the transmitter's JWKS, carry `typ: secevent+jwt`, the AS as `iss` and
   * `securityEvents.audience` in `aud`, and, once that JWKS publishes an
   * ML-DSA key, carry a post-quantum signature that verifies, and once it
   * publishes an SLH-DSA key, a hash-based one too, both fetched from the
   * AS's reference endpoint. Any other event that verifies is accepted and
   * ignored.
   *
   * @throws {SecurityEventError} when the SET is refused; nothing changed.
   * @throws {ResourceGuardConfigError} when `securityEvents` is not configured.
   */
  receiveSecurityEvent(set: string): Promise<ReceivedSecurityEvent> {
    return this.requireSecurityEvents().receive(set);
  }

  /**
   * The handler to mount at the endpoint the AS pushes SETs to (RFC 8935):
   * give it the request's body, `Content-Type` and `Authorization`, and send
   * back the answer it returns. 202 accepts the SET; a refusal is a 400 with
   * an RFC 8935 error object, or a 503 when the transmitter's JWKS or the
   * SET's post-quantum signature cannot be fetched, so the AS retries.
   *
   * @throws {ResourceGuardConfigError} when `securityEvents` is not configured.
   */
  handleSecurityEventPush(
    request: SecurityEventPushRequest
  ): Promise<SecurityEventPushResponse> {
    return this.requireSecurityEvents().handlePush(request);
  }

  private requireSecurityEvents(): SecurityEventReceiver {
    if (this.securityEventReceiver === undefined) {
      throw new ResourceGuardConfigError(
        'this guard receives no security events: configure `securityEvents`'
      );
    }
    return this.securityEventReceiver;
  }

  /** The RFC 9728 PRM document for this resource. */
  getProtectedResourceMetadata(): ProtectedResourceMetadata {
    // Return a copy so callers cannot mutate cached state.
    return {
      ...this.metadata,
      authorization_servers: [...this.metadata.authorization_servers],
      ...(this.metadata.scopes_supported
        ? { scopes_supported: [...this.metadata.scopes_supported] }
        : {}),
      ...(this.metadata.dpop_signing_alg_values_supported
        ? {
            dpop_signing_alg_values_supported: [
              ...this.metadata.dpop_signing_alg_values_supported,
            ],
          }
        : {}),
    };
  }

  /** Well-known PRM path for this resource (RFC 9728 §3.1). */
  getMetadataPath(): string {
    return metadataPathForResource(this.resource);
  }

  /** Absolute PRM URL advertised in the `resource_metadata` challenge param. */
  getMetadataUrl(): string {
    return metadataUrlForResource(this.resource);
  }

  /**
   * Build the `WWW-Authenticate` header value for a guard error, with the
   * `resource_metadata` pointer baked in. The Fastify adapter calls this to
   * set the header on 401 / 403 responses.
   *
   * With `dpop: 'off'`, one `Bearer` challenge. With `'accept'`, a `Bearer`
   * and a `DPoP` challenge, the error on the one of the scheme the request
   * used (RFC 9449 §7.2); with `'required'`, the `DPoP` challenge alone. The
   * `DPoP` challenge names the accepted proof algorithms in `algs` (§7.1).
   */
  challengeHeader(error: ResourceGuardError): string {
    return challengeForError(
      error,
      this.getMetadataUrl(),
      this.dpopChallenge()
    );
  }

  private dpopChallenge(): DpopChallengeOptions | undefined {
    if (this.dpopMode === 'off' || this.dpopVerifier === undefined) {
      return undefined;
    }
    return { mode: this.dpopMode, algorithms: this.dpopVerifier.algorithms };
  }

  /**
   * Authenticate and authorize a request from its `Authorization` header.
   *
   * @param authorization the raw header value.
   * @param scopes additional per-operation scopes to require on top of the
   *   guard's default `requiredScopes` (the step-up surface).
   * @param request what else of the request the guard reads: its
   *   `PQC-Signature` field, the detached post-quantum signature of the
   *   access token in `authorization` (ADR-022 §3), read in `jwt` mode for a
   *   token that asserts one; and with `dpop` on, its `DPoP` field, method and
   *   target, for a token under the `DPoP` scheme (#667). Ignored without an
   *   access token.
   * @returns the validated, audience-bound token claims; `cnf` when a DPoP
   *   proof was verified, and `actors` for a delegated token.
   * @throws {MissingTokenError} when no token is present (→ 401, no `error`
   *   code), and when the token comes under a scheme the guard does not
   *   accept: `DPoP` with `dpop: 'off'`, `Bearer` with `dpop: 'required'`. The
   *   error's message says why. The challenge names `requiredScopes` and
   *   `scopes`, or `scopesSupported` when `scopes` is empty.
   * @throws {InvalidTokenError} when validation fails (→ 401 `invalid_token`):
   *   a sender-constrained (`cnf`-carrying) token the mode refuses, a
   *   DPoP-bound token under the `Bearer` scheme, a delegation chain the
   *   policy refuses (`maxActDepth`, `allowDelegation`), and a token the
   *   post-quantum check refuses (`pqc`, #741, #1249): a signature missing or
   *   not verifying, the hash-based one included, or a `PQC-Signature` field
   *   that does not parse or does not verify. Under the `DPoP` scheme, its
   *   challenge is a `DPoP` one.
   * @throws {DpopProofError} when the request's DPoP proof is refused (→ 401
   *   `invalid_dpop_proof`, or `use_dpop_nonce` with a nonce to send in
   *   `DPoP-Nonce`).
   * @throws {IntrospectionError} when the authorization server cannot be
   *   asked: the introspection call in `introspection` mode, or the call that
   *   fetches a hybrid token's detached signatures (introspection, or the
   *   reference endpoint: unreachable, a `5xx`, a timeout).
   * @throws {InsufficientScopeError} when scopes are insufficient
   *   (→ 403 `insufficient_scope` step-up challenge).
   * @throws {ResourceGuardConfigError} with `dpop` on, for a token under the
   *   `DPoP` scheme when `request` lacks the method or the target.
   */
  async authenticate(
    authorization: string | undefined | null,
    scopes: string[] = [],
    request: AuthenticateRequest = {}
  ): Promise<ValidatedToken> {
    const bearer = extractBearerToken(authorization);
    const dpop =
      bearer === null ? credentialAfter(DPOP_SCHEME, authorization) : null;
    // A call that names its operation's scopes gets the FULL requirement for
    // THIS route (guard defaults plus the per-call step-up scopes) on the 401
    // challenge — #284. Same set the 403 step-up would advertise, so an
    // unauthenticated client and an under-scoped one are told the same thing.
    //
    // A call that names none, as a host does before the request body says
    // which operation it is, gets every scope the resource supports — #1088.
    // MCP clients fall back to `scopes_supported` when the 401 names no
    // scope, so this tells them in one round what the metadata would.
    // Without `scopesSupported` that is `requiredScopes`, as before.
    const challengeScopes = (): string[] =>
      dedupe(
        scopes.length > 0
          ? [...this.requiredScopes, ...scopes]
          : this.scopesSupported
      );
    // A credential under a scheme the guard does not accept gets the same
    // bare challenge as no credential at all: RFC 6750 §3.1 gives no error
    // code to a request that "attempted using an unsupported authentication
    // method". The challenge names the schemes that are accepted; the message
    // tells the host's logs why.
    if (
      this.dpopMode === 'off' &&
      bearer === null &&
      DPOP_SCHEME.test(authorization?.trim() ?? '')
    ) {
      throw new MissingTokenError(challengeScopes(), DPOP_SCHEME_UNSUPPORTED);
    }
    if (this.dpopMode === 'required' && bearer !== null) {
      throw new MissingTokenError(challengeScopes(), BEARER_SCHEME_UNSUPPORTED);
    }
    const token = bearer ?? dpop;
    if (token === null) {
      throw new MissingTokenError(challengeScopes());
    }
    const scheme: Scheme = bearer === null ? 'DPoP' : 'Bearer';
    // Checked before any call: a host that does not pass them is miswired,
    // and no proof could be checked.
    if (
      scheme === 'DPoP' &&
      (typeof request.method !== 'string' || typeof request.url !== 'string')
    ) {
      throw new ResourceGuardConfigError(
        "a token under the DPoP scheme needs the request's `method` and `url` to check its proof"
      );
    }

    let admitted: AdmittedToken;
    try {
      admitted = await this.validator.validate(token, request, scheme);
    } catch (error) {
      // RFC 9449 §7.1: a token presented under the `DPoP` scheme is
      // challenged under that scheme.
      if (scheme === 'DPoP' && error instanceof InvalidTokenError) {
        throw new InvalidTokenError(error.reason, {
          jwksUnavailable: error.jwksUnavailable,
          scheme: 'DPoP',
        });
      }
      throw error;
    }

    let cnf: { jkt: string } | undefined;
    if (scheme === 'DPoP') {
      // `admit` refused an unbound token under this scheme, so `jkt` is set.
      const jkt = admitted.jkt as string;
      const requestUrl = dpopRequestUrl(
        this.resourceOrigin as string,
        request.url as string
      );
      // RFC 9449 §7.1: the proof is checked by §4.3, its `ath` against this
      // token and its key against the token's `cnf.jkt`; the guard grants
      // nothing unless every check passes.
      await (this.dpopVerifier as DpopProofVerifier).verify({
        proof: request.dpop,
        method: request.method as string,
        url: requestUrl,
        accessToken: token,
        expectedThumbprint: jkt,
      });
      cnf = { jkt };
    }
    const validated: ValidatedToken = {
      ...admitted.claims,
      ...(cnf === undefined ? {} : { cnf }),
      actors: admitted.actors,
    };
    this.assertScopes(validated, scopes);
    return validated;
  }

  /**
   * Assert that a previously validated token satisfies a scope set. Use this
   * for incremental, mid-handler step-up checks (e.g. a privileged tool call)
   * where the token was already validated by {@link authenticate}.
   *
   * @throws {InsufficientScopeError} listing every scope the request needs.
   */
  assertScopes(token: ValidatedToken, scopes: string[] = []): void {
    // The challenge advertises the FULL required set (defaults + step-up) so
    // the client can request a single, sufficient authorization in one round.
    const required = dedupe([...this.requiredScopes, ...scopes]);
    if (hasRequiredScopes(token.scopes, required)) {
      return;
    }
    // A DPoP-bound token came under the `DPoP` scheme, whose challenge carries
    // the step-up (RFC 9449 §7.1).
    throw new InsufficientScopeError(
      required,
      missingScopes(token.scopes, required),
      {
        scheme: token.cnf === undefined ? 'Bearer' : 'DPoP',
      }
    );
  }
}

/**
 * The guard's `dpop` mode, and the DPoP options checked against it.
 *
 * @throws {ResourceGuardConfigError} for an unknown mode, or a DPoP option
 *   given while the mode is `off`, where nothing would read it.
 */
function resolveDpopMode(config: ResourceGuardConfig): DpopMode {
  const mode = config.dpop ?? 'off';
  if (mode !== 'off' && mode !== 'accept' && mode !== 'required') {
    throw new ResourceGuardConfigError(
      "`dpop` must be 'off', 'accept' or 'required'"
    );
  }
  if (mode === 'off') {
    for (const option of [
      'dpopAlgorithms',
      'dpopReplayStore',
      'dpopNonces',
    ] as const) {
      if (config[option] !== undefined) {
        throw new ResourceGuardConfigError(
          `\`${option}\` configures DPoP proofs, which the guard checks only with \`dpop: 'accept'\` or \`'required'\``
        );
      }
    }
  }
  return mode;
}

/**
 * The guard's delegation policy.
 *
 * @throws {ResourceGuardConfigError} for a `maxActDepth` that is not a whole
 *   number from 1, or an `allowDelegation` that is not a boolean.
 */
function resolveDelegationPolicy(
  config: ResourceGuardConfig
): DelegationPolicy {
  const maxActDepth = config.maxActDepth ?? DEFAULT_MAX_ACT_DEPTH;
  if (!Number.isSafeInteger(maxActDepth) || maxActDepth < 1) {
    throw new ResourceGuardConfigError(
      '`maxActDepth` must be a whole number from 1'
    );
  }
  const allowDelegation = config.allowDelegation ?? true;
  if (typeof allowDelegation !== 'boolean') {
    throw new ResourceGuardConfigError(
      '`allowDelegation` must be true or false'
    );
  }
  return Object.freeze({ maxActDepth, allowDelegation });
}

/**
 * The origin of the resource identifier, which a DPoP proof's `htu` names.
 *
 * @throws {ResourceGuardConfigError} when `resource` is not an absolute
 *   `https` or `http` URL.
 */
function resourceOriginOf(resource: string): string {
  let url: URL;
  try {
    url = new URL(resource);
  } catch {
    throw new ResourceGuardConfigError(
      "`dpop` needs `resource` to be an absolute URL: its origin is what a proof's `htu` names"
    );
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new ResourceGuardConfigError(
      '`dpop` needs `resource` to be an https URL'
    );
  }
  return url.origin;
}

function dedupe(values: readonly string[]): string[] {
  return [...new Set(values)];
}

/**
 * The guard's `scopesSupported`: the configured list, de-duplicated, or
 * `requiredScopes` itself when none is configured, so a guard without the
 * option advertises exactly what it did before it existed (#1088).
 *
 * @throws {ResourceGuardConfigError} when the configured list leaves out a
 *   `requiredScopes` entry: every token must carry that scope, so a document
 *   that does not list it would tell a client to request too little.
 */
function resolveScopesSupported(
  configured: readonly string[] | undefined,
  required: string[]
): readonly string[] {
  if (configured === undefined) {
    return required;
  }
  const supported = dedupe(configured);
  const listed = new Set(supported);
  const unlisted = dedupe(required.filter((scope) => !listed.has(scope)));
  if (unlisted.length > 0) {
    throw new ResourceGuardConfigError(
      `\`scopesSupported\` must hold every \`requiredScopes\` entry; missing: ${unlisted.join(' ')}`
    );
  }
  return supported;
}
