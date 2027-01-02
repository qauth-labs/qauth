import type {
  HybridSignedToken,
  MlDsaAlgorithm,
  SignatureAlgorithm,
} from '@qauth-labs/core-crypto';
import type {
  AccessTokenCredential,
  ActClaim,
  ConfirmationClaim,
  IdTokenHint,
  JWTPayload,
} from '@qauth-labs/server-jwt';
import type {
  KidDenylistView,
  RealmJwks,
  Signer,
} from '@qauth-labs/server-keys';
import type { FastifyPluginOptions, FastifyRequest } from 'fastify';

/**
 * The signer operations the JWT plugin uses (ADR-019 Decision 9, #491): it
 * signs every token through `signJws` and `signHybrid`, and verifies with the
 * public keys `getVerificationKeys` lists. It holds no key of its own.
 */
export type TokenSigner = Pick<
  Signer,
  'signJws' | 'signHybrid' | 'getVerificationKeys' | 'getJwks'
>;

/**
 * The realm a token is signed for or verified in (ADR-019 Decision 1). The
 * signer sets `iss` from the realm row and `kid` from the realm's active key,
 * so signing needs only the `id`; verification also pins the `issuer`.
 */
export interface TokenRealm {
  /** The realm id: its keys sign the token and verify it. */
  readonly id: string;
  /** The realm's issuer, the `iss` its tokens carry (the realm row's, without a trailing slash). */
  readonly issuer: string;
}

/**
 * JWT plugin configuration options
 */
export interface JwtPluginOptions extends FastifyPluginOptions {
  /**
   * The signer (`fastify.signer` of `@qauth-labs/fastify-plugin-signer`).
   * Every token is signed through it with the realm's active key, and verified
   * with the realm's published keys it lists. The plugin is given no key.
   */
  signer: TokenSigner;
  /**
   * The realm a request belongs to, for `requireJwt` and
   * `verifyRequestAccessToken`: a token verifies only with that realm's keys
   * and only when its `iss` is that realm's issuer.
   */
  requestRealm: (request: FastifyRequest) => TokenRealm;
  /**
   * Access and ID token expiration in seconds: the fallback for a token
   * signed without `expiresInOverride`. The token endpoint passes the
   * lifetime of the token's realm (#527), and falls back to this value for a
   * realm that has no policies yet.
   */
  accessTokenLifespan: number;
  /**
   * Refresh token expiration in seconds, read back through
   * `getRefreshTokenLifespan()`: the fallback for a realm that has no
   * policies yet (#527).
   */
  refreshTokenLifespan: number;
  /**
   * Require the RFC 9068 `typ: at+jwt` protected header on every access token
   * this server verifies (#283). Default `false`.
   *
   * PHASE 2 OF A TWO-DEPLOY ROLLOUT. Phase 1 (this build) starts STAMPING `typ`
   * on issuance and already rejects a token whose signed `typ` is present but
   * wrong — that is unconditional and needs no flag, because no token issued
   * before #283 carries a `typ` at all. Only the "`typ` must be PRESENT" half
   * is breaking: enabling it in the same deploy that begins stamping would
   * reject every access token minted by the previous build that is still inside
   * its lifetime (the realm's, #527: 900 s by default, 8 h for a development
   * client).
   *
   * Turn this on in a LATER deploy, at least the longest access token lifetime
   * of any realm, the development lifetime included, after the build that
   * introduced stamping has fully rolled out.
   */
  requireAccessTokenTyp?: boolean;
  /**
   * The `kid`s of the keys a token WITHOUT a `kid` may be verified with: the
   * Ed25519 key a deployment imported from its key variable, which signed
   * every access token before tokens named their key (#491). The key store
   * does not record where a key came from, so the auth-server derives these
   * from the variable (`JWT_PRIVATE_KEY`, or `JWT_PUBLIC_KEY` on a process
   * without the signer role). A key the store generated never signed a token
   * without a `kid`, so it is never tried for one. Empty or absent: a token
   * without a `kid` verifies with no key.
   *
   * Transitional: this path is removed one release after #491, once the
   * tokens issued before the upgrade have expired.
   */
  kidlessKeyIds?: readonly string[];
  /**
   * Turn on LIVE hybrid (Ed25519 + ML-DSA-65) access-token issuance (#275).
   * Sourced from `HYBRID_SIGNING_ENABLED`, default off. The signer signs the
   * hybrid token with the realm's hybrid pair; a realm without one refuses to
   * sign (`SignerKeyNotFoundError`), and the key boot step refuses to start a
   * deployment whose realm holds half a pair.
   *
   * Turning it on without `enabledSignatureAlgorithms` that enable ML-DSA-65
   * throws at registration: a half-configured hybrid deployment must fail fast,
   * never silently degrade to classical-only.
   */
  hybridSigningEnabled?: boolean;
  /**
   * Operator-enabled signature algorithms (`SIGNING_ALGORITHM_MODE`, threaded
   * from `cryptoEnv.enabledSignatureAlgorithms`).
   *
   * The ML-DSA-65 backend that verifies a hybrid token's second signature is
   * resolved through this list (#248 F7/F11), so the operator allowlist, not a
   * hardcoded literal, decides whether ML-DSA-65 is usable. Absent: no hybrid
   * token verifies here. A plain ML-DSA token (#1241) verifies only under a
   * parameter set it lists, and is signed only under one too; an access token
   * also needs {@link audiencesTakeAlgorithm}.
   */
  enabledSignatureAlgorithms?: readonly SignatureAlgorithm[];
  /**
   * Read the stored ML-DSA-65 signature of one of this server's hybrid access
   * tokens (ADR-005, #1187). The server keeps the detached signature it made
   * at issuance under the digest of the token's JWS Signing Input (ADR-022 §2,
   * #1232), and kept it under the token's `jti` before that, so the plugin
   * passes both ({@link PqcSignatureLookupKeys}).
   *
   * Required when {@link hybridSigningEnabled} is on: the plugin refuses to
   * register without it, since with hybrid signing on every check of the
   * server's own tokens (`verifyOwnAccessToken`, `requireJwt`,
   * `verifyRequestAccessToken`) needs the ML-DSA-65 half.
   *
   * Resolve `undefined` when nothing usable is stored for the token; the
   * token is then refused. Reject when the store cannot be read: the check
   * fails closed with `PqcSignatureUnavailableError`, never with an Ed25519-only
   * fallback. Called only for a token whose Ed25519 signature, expiry and
   * issuer already verified, so an unsigned token never reaches the store.
   */
  pqcSignatureLookup?: (
    keys: PqcSignatureLookupKeys
  ) => Promise<StoredPqcSignature | undefined>;
  /**
   * Whether every audience of a plain ML-DSA access token (#1241) takes a
   * token signed with `algorithm` alone (#1850): the rule the host app issues
   * such a token by. The token has no classical signature, so it is good only
   * for a registered resource that asked for it, and for nothing else.
   *
   * Without it the plugin accepts no plain ML-DSA access token at all. ID
   * tokens do not depend on it: a client registers their algorithm, and
   * `verifyIdTokenHint` has its own check.
   *
   * Called only for a plain ML-DSA access token whose signature, expiry,
   * issuer and key already verified, so an unsigned token never reaches the
   * registrations, and never for a hybrid or a classical token. Anything but
   * `true` refuses the token. Reject when the registrations cannot be read:
   * the check fails closed with `ResourceRegistrationsUnavailableError`.
   *
   * @param realm - the realm whose key signed the token
   * @param audiences - the token's `aud`, as a list; never empty
   * @param algorithm - the parameter set that signed it
   */
  audiencesTakeAlgorithm?: (
    realm: Pick<TokenRealm, 'id'>,
    audiences: readonly string[],
    algorithm: MlDsaAlgorithm
  ) => Promise<boolean>;
  /**
   * Optional revocation denylist check (RFC 7009). When provided, the
   * `requireJwt` preHandler calls it AFTER a successful signature/issuer
   * verification with the verified token's `jti`; a truthy result rejects the
   * request as if the token were invalid. Kept as a callback so the JWT plugin
   * stays store-agnostic — the auth-server supplies a Redis-backed denylist.
   */
  isTokenRevoked?: (jti: string | undefined) => Promise<boolean> | boolean;
  /**
   * DPoP at the routes `requireJwt` protects (RFC 9449 §7, #480). When set,
   * `requireJwt` also accepts `Authorization: DPoP <token>` for a DPoP-bound
   * token, and calls this with the request, the token and its verified claims
   * after the signature, issuer and revocation checks. It must throw unless
   * the request carries a valid DPoP proof for that token under the key its
   * `cnf.jkt` names. Kept as a callback so the JWT plugin stays free of the
   * DPoP verifier and its replay store, as {@link isTokenRevoked} keeps it
   * free of Redis.
   *
   * When absent (`DPOP_ENABLED` off), a `DPoP` header is no credential, as
   * before DPoP. A DPoP-bound token sent as a Bearer token is refused either
   * way (RFC 9449 §7.2).
   */
  verifyDpopProof?: (
    request: FastifyRequest,
    token: string,
    claims: JWTPayload
  ) => Promise<void>;
  /**
   * The node's copy of the realms' `kid` denylist (emergency key retirement,
   * ADR-019 Decision 9, #551). When set, every verification in this plugin
   * (`verifyAccessToken`, `verifyHybridAccessToken`, `verifyIdTokenHint`,
   * `requireJwt` and `verifyRequestAccessToken`) checks the `kid` of the key
   * that verified the signature against it, and refuses a denied one as an
   * invalid token. It fails closed: while the copy is not current (never
   * read, or not read for 30 s), every token is refused.
   */
  keyDenylist?: KeyDenylistCheck;
}

/**
 * Where {@link JwtPluginOptions.pqcSignatureLookup} finds a token's stored
 * signature.
 */
export interface PqcSignatureLookupKeys {
  /**
   * The base64url SHA-256 digest of the token's JWS Signing Input, 43
   * characters (ADR-022 §2): where issuance keeps the signature since #1232.
   */
  readonly digest: string;
  /** The token's `jti`, where issuance kept the signature before #1232. */
  readonly jti: string;
}

/**
 * The detached ML-DSA-65 half of one of this server's hybrid access tokens, as
 * the server stored it at issuance (ADR-005, #275; ADR-022 §2).
 */
export interface StoredPqcSignature {
  /** The base64url ML-DSA signature over the token's JWS signing input. */
  readonly pqcSignature: string;
  /** Its algorithm. The token's classically signed `pqc_alg` header is the authoritative copy. */
  readonly pqcAlg: string;
  /**
   * The base64url SLH-DSA signature over the same input (#1248), for a token
   * whose key set has an SLH-DSA key: the own check requires it then.
   */
  readonly pqcHbsSignature?: string;
  /** Its algorithm. The token's signed `pqc_hbs_alg` header is the authoritative copy. */
  readonly pqcHbsAlg?: string;
}

/** What the JWT plugin reads of the `kid` denylist (`createKidDenylist` of the signer's wiring). */
export interface KeyDenylistCheck extends Pick<KidDenylistView, 'isDenied'> {
  /** Whether the copy may be trusted now. */
  isCurrent(): boolean;
}

/**
 * How a route's access-token check departs from `requireJwt`'s (#509), for
 * `verifyRequestAccessToken`. Each member only changes what it names; the
 * signature, expiry, revocation and DPoP checks always run.
 */
export interface AccessTokenCheckPolicy {
  /**
   * Decide whether the verified token's `iss` is one the route accepts. It
   * replaces the comparison with the issuer of the request's realm, and runs
   * after the signature check with that realm's keys, so it never sees an
   * unverified claim, and it can only narrow which of the realm's tokens
   * pass: a token another realm's keys signed is refused before it runs. A
   * token with no `iss` is refused before it is called. Absent: `iss` must
   * equal the realm's issuer.
   */
  acceptIssuer?: (
    issuer: string,
    request: FastifyRequest
  ) => boolean | Promise<boolean>;
  /**
   * Require the RFC 9068 `typ: at+jwt` protected header whatever
   * {@link JwtPluginOptions.requireAccessTokenTyp} says. It can only tighten:
   * `false` or absent leaves the operator's setting in force.
   */
  requireTyp?: boolean;
  /**
   * The route takes a DPoP-bound token only (RFC 9449 §7.1), and checks its
   * proof itself (#520): the credential must use the `DPoP` scheme, the token
   * must carry `cnf`, and this checks the request's proof in place of
   * {@link JwtPluginOptions.verifyDpopProof}, for a route whose requests are
   * made to another URL than the realm's issuer, such as the admin listener's.
   * A token under the `Bearer` scheme is refused (`JWTInvalidError`), and the
   * `DPoP` scheme is read whether or not the plugin verifies DPoP proofs.
   */
  requireDpop?: (
    request: FastifyRequest,
    token: string,
    claims: JWTPayload
  ) => Promise<void>;
  /**
   * The route finds out itself whether the token was revoked, once this has passed:
   * the plugin does not ask {@link JwtPluginOptions.isTokenRevoked}. For a route that
   * records whom it refuses, and so needs to know first that the token's holder asks
   * (#1716). A route that sets it and asks nobody takes revoked tokens.
   */
  routeChecksRevocation?: boolean;
}

/**
 * JWKS envelope as served by `/.well-known/jwks.json` (RFC 7517 §5): the
 * realm's published `token_signing` keys, as the signer lists them. Ed25519
 * `OKP` keys, `RSA` keys for RS256 ID tokens (#309) and, with hybrid signing,
 * ML-DSA-65 `AKP` keys (#246), each under its own `kid`.
 */
export type Jwks = RealmJwks;

/**
 * JWT payload structure and the RFC 8693 `act` (actor) claim shape.
 * Re-exported to avoid apps needing direct dependency on @qauth-labs/server-jwt
 */
export type {
  AccessTokenCredential,
  ActClaim,
  ConfirmationClaim,
  HybridSignedToken,
  JWTPayload,
};

/**
 * The claims of a verified `id_token_hint` (OpenID Connect RP-Initiated
 * Logout 1.0 §2, #675), as {@link JwtUtils.verifyIdTokenHint} returns them.
 * Re-exported so apps need no direct dependency on @qauth-labs/server-jwt.
 */
export type { IdTokenHint };

/**
 * A verified `id_token_hint` (#675), and whether its post-quantum half
 * verified too (#1235), as {@link JwtUtils.verifyIdTokenHint} returns it.
 */
export interface VerifiedIdTokenHint extends IdTokenHint {
  /**
   * Every signature this server makes for the hint verified (ADR-022 §5):
   * with hybrid signing on, its post-quantum half as well, the signature
   * kept under the digest of its signing input until `exp`; a plain ML-DSA
   * hint (#1241) is post-quantum signed itself, and the key of a hint that
   * belongs to no set, RS256 included, makes no signature beside its
   * classical one (`pqc_algs: []`), expired or not. `false` for a hint of a
   * key of a set that passed the classical check alone: expired, so its
   * signatures are no longer kept, or with no signature kept for it, or
   * forged. Such a hint names its client, and an expired one the browser's
   * own session its `sid` names as well (RP-Initiated Logout 1.0 §2); the
   * end-session route decides that. Always `true` while hybrid signing is
   * off.
   */
  readonly fullyVerified: boolean;
}

/**
 * The algorithm an access token is signed with in place of the realm's own,
 * for a registered protected resource that asks for it: `RS256`, with the
 * realm's active RS256 `token_signing` key (#1177), or an ML-DSA parameter
 * set, as a plain ML-DSA JWS with the realm's active `ml_dsa_token_signing`
 * key of it (#1241). The realm's own algorithm, its classical key's (EdDSA or
 * ES384), is the default and has no name here.
 */
export type AccessTokenSigningAlgorithm = 'RS256' | MlDsaAlgorithm;

/**
 * An algorithm an ID token is signed with (#1241): `RS256`, `ES384`, `EdDSA`
 * or an ML-DSA parameter set, the value of a client's
 * `id_token_signed_response_alg`.
 */
export type IdTokenAlgorithm = 'RS256' | 'ES384' | 'EdDSA' | MlDsaAlgorithm;

/** How {@link JwtUtils.signIdToken} signs a token, beside its claims. */
export interface IdTokenSigningOptions {
  /**
   * The client's `id_token_signed_response_alg` (#1241). The signer signs with
   * the realm's active key of it, and refuses when the realm has none: the
   * token is never signed with another key instead. Absent: the realm's own
   * ID-token algorithm (#309, #1245).
   */
  readonly algorithm?: IdTokenAlgorithm;
}

/** How {@link JwtUtils.signAccessToken} signs a token, beside its claims. */
export interface AccessTokenSigningOptions {
  /**
   * The algorithm to sign with in place of the realm's own: a token for a
   * resource that registered it (#1177). The signer signs with the realm's
   * active key of it, and refuses when the realm has none: the token is never
   * signed with another key instead.
   */
  readonly algorithm?: AccessTokenSigningAlgorithm;
}

/** The claims of an ID token, as {@link JwtUtils.signIdToken} takes them. */
export interface IdTokenPayload {
  sub: string;
  audience: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  nonce?: string;
  /**
   * OIDC Core §2 `auth_time` — the end-user authentication time in epoch
   * MILLISECONDS (session establishment). `signIdToken` maps it to the
   * `auth_time` claim in epoch SECONDS (floored). Omitted when unknown.
   */
  authTime?: number;
  /**
   * OIDC Core §2 `amr` — the RFC 8176 methods of that authentication (#662).
   * Omitted, as is an empty list, when none is known.
   */
  amr?: readonly string[];
  /**
   * `qauth_upstream` (#1176): the type of the upstream identity provider
   * whose proof the sign-in took. Omitted for every other sign-in.
   */
  upstream?: string;
  /**
   * OIDC Core §2 `acr` — the authentication event's assurance level, already
   * mapped to the deployment's vocabulary (#237). Omitted (claim absent)
   * whenever no assurance above `low` was established, which is every password
   * login.
   *
   * This payload type is structurally duplicated from `SignIdTokenPayload` in
   * `@qauth-labs/server-jwt` (the decorator surface may not import it), so a
   * new field must be added in BOTH places or the app cannot pass it.
   */
  acr?: string;
  /**
   * OIDC `sid` — the browser session behind the authorization code (#549),
   * as back-channel logout names it. Passed only by the code exchange, and
   * only when a browser session backs the code; omitted (claim absent)
   * otherwise.
   */
  sid?: string;
  /**
   * The claims the realm's token mappers add (#703), added last and only
   * where the builder set nothing, never a reserved claim. Duplicated from
   * `SignIdTokenPayload` in `@qauth-labs/server-jwt`, as every member is.
   */
  additionalClaims?: Readonly<Record<string, unknown>>;
  /**
   * The ID token's lifespan in seconds, in place of the configured access
   * token lifespan: the token endpoint passes the access token lifetime
   * of the token's realm (#527). Not a claim, so not part of
   * `SignIdTokenPayload` in `@qauth-labs/server-jwt`.
   */
  expiresInOverride?: number;
}

/**
 * JWT utilities interface
 * Provides JWT token generation and refresh token utilities
 */
export interface JwtUtils {
  /**
   * Sign an access token.
   *
   * Pass `email` / `email_verified` only when the grant includes the `email`
   * scope (the auth-server resolves them with `resolveEmailClaimsForScopes`);
   * omit them otherwise. For client_credentials grants omit them and set
   * `sub` to the `clientId`. `scope` is space-separated per RFC 6749. `aud`
   * falls back to `clientId` when undefined.
   *
   * For the RFC 8693 token-exchange grant, pass `act` to stamp the acting
   * agent into the delegated token (`sub` stays the end-user). `act` is
   * omitted for every non-delegated token. Pass `expiresInOverride` to clamp
   * the delegated token's lifetime to the subject token's remaining lifetime.
   *
   * The signer signs it with the realm's active classical key, EdDSA or
   * ES384 (#1245), or with its active RS256 key when `options.algorithm`
   * names RS256 (#1177): `iss` is the realm's issuer, and the protected header
   * names the key's `kid` and `typ: at+jwt`, which tells an RS256 access
   * token from an ID token of the same key (`typ: JWT`). The server's own
   * verifiers accept no RS256 access token: it is for the resource that
   * asked for it.
   *
   * @throws the signer's `SignerKeyNotFoundError` when the realm has no
   *   active key of the algorithm
   */
  signAccessToken(
    realm: Pick<TokenRealm, 'id'>,
    payload: {
      sub: string;
      email?: string;
      email_verified?: boolean;
      clientId: string;
      scope?: string;
      aud?: string | string[];
      act?: ActClaim;
      /** RFC 9449 §6.1 `cnf.jkt` of a DPoP-bound token; omitted for a Bearer token. */
      cnf?: ConfirmationClaim;
      /**
       * RFC 9068 §2.2.1 `auth_time` (#662): when the end user authenticated, in
       * epoch MILLISECONDS; the claim is in epoch seconds (floored). Omitted
       * when no sign-in is known (client credentials, registration, reset).
       */
      authTime?: number;
      /**
       * RFC 9068 §2.2.1 / RFC 8176 `amr` (#662): the methods of that sign-in.
       * Omitted, as is an empty list, when none is known.
       */
      amr?: readonly string[];
      /**
       * `qauth_upstream` (#1176): the type of the upstream identity provider
       * whose proof that sign-in took. Omitted for every other sign-in.
       */
      upstream?: string;
      /**
       * The access-token lifespan in seconds, in place of the configured one:
       * the lifetime of the token's realm (#527), or a shorter value the
       * caller computed (the token-exchange grant clamps the delegated token
       * so it never outlives the subject token). Omitted, the configured
       * lifespan applies.
       */
      expiresInOverride?: number;
      /**
       * The latest `exp` the token may carry, in epoch seconds: the
       * token-exchange grant passes the subject token's `exp`, so the clock
       * read at signing cannot let the delegated token outlive it.
       */
      expiresNotAfter?: number;
      /**
       * The claims the realm's token mappers add (#703), added last and only
       * where the builder set nothing, never a reserved claim. As
       * `additionalClaims` of `SignAccessTokenPayload` in
       * `@qauth-labs/server-jwt`.
       */
      additionalClaims?: Readonly<Record<string, unknown>>;
    },
    options?: AccessTokenSigningOptions
  ): Promise<string>;
  /**
   * Whether LIVE hybrid issuance is enabled on this server (#275). Routes
   * branch on this to decide between a classical and a hybrid access token.
   */
  isHybridSigningEnabled(): boolean;
  /**
   * Sign a HYBRID access token (ADR-005 / #275): an ordinary Ed25519 compact
   * JWS plus a detached ML-DSA-65 signature over the identical signing-input.
   *
   * Claim shaping is byte-identical to {@link signAccessToken} (both go through
   * `buildAccessTokenClaims`), so the bearer token a client receives is
   * indistinguishable from the classical one — the PQC material is delivered
   * out-of-band via introspection (`reference` delivery, #247).
   *
   * The signer signs it with the realm's hybrid pair: the protected header
   * names the classical (EdDSA or ES384) key's `kid` and the ML-DSA key's
   * `pqc_kid`. A token for a resource that registered RS256 (#1177) names
   * `options.algorithm`, and the realm's RS256 key's own set signs it
   * (ADR-022 §5, #1235); a plain ML-DSA access token is never hybrid, and is
   * refused here.
   *
   * @throws Error if hybrid signing is not enabled on this server, or
   *   `options.algorithm` is not RS256.
   */
  signHybridAccessToken(
    realm: Pick<TokenRealm, 'id'>,
    payload: {
      sub: string;
      email?: string;
      email_verified?: boolean;
      clientId: string;
      scope?: string;
      aud?: string | string[];
      act?: ActClaim;
      /** RFC 9449 §6.1 `cnf.jkt` of a DPoP-bound token; omitted for a Bearer token. */
      cnf?: ConfirmationClaim;
      /** `auth_time`, in epoch milliseconds, as for {@link signAccessToken}. */
      authTime?: number;
      /** `amr`, as for {@link signAccessToken}. */
      amr?: readonly string[];
      /** `qauth_upstream`, as for {@link signAccessToken}. */
      upstream?: string;
      /** The lifespan in seconds, in place of the configured one, as for {@link signAccessToken}. */
      expiresInOverride?: number;
      /** The latest `exp`, in epoch seconds, as for {@link signAccessToken}. */
      expiresNotAfter?: number;
      /**
       * The claims the realm's token mappers add (#703), added last and only
       * where the builder set nothing, never a reserved claim. As
       * `additionalClaims` of `SignAccessTokenPayload` in
       * `@qauth-labs/server-jwt`.
       */
      additionalClaims?: Readonly<Record<string, unknown>>;
    },
    options?: AccessTokenSigningOptions
  ): Promise<HybridSignedToken>;
  /**
   * Verify a hybrid access token: the Ed25519 component always, plus the
   * ML-DSA-65 component whenever the ISSUER-SIGNED `pqc_alg` header asserts it
   * (binding regardless of `requirePqc`, #248 F1). Both keys are the realm's:
   * the Ed25519 key by the token's `kid`, the ML-DSA key by the signed
   * `pqc_kid` (#248 F5). `iss` must be the realm's issuer.
   *
   * @throws JWTInvalidError if PQC verification is not configured here, or no
   *   key of the realm has the token's `kid`.
   * @throws CryptoVerificationError on any verification failure, including a
   *   stripped detached signature on a token whose header asserts `pqc_alg`.
   */
  verifyHybridAccessToken(
    realm: TokenRealm,
    hybrid: HybridSignedToken,
    options: { audience?: string | string[]; requirePqc: boolean }
  ): Promise<JWTPayload>;
  /**
   * Sign an OIDC ID token (OpenID Connect Core 1.0 §2).
   *
   * Issued by the token endpoint when the granted scope includes `openid`.
   * Signed with the realm's active RS256 `token_signing` key when it has one
   * (#309, what OIDC Basic/Config certification requires), otherwise with its
   * classical key, EdDSA or ES384 (#1245), and with the lifespan of access
   * tokens (`expiresInOverride`,
   * else the configured one); `aud` is the client
   * identifier, `nonce` is echoed when the client supplied one in the
   * authorization request. Identity claims (`email`, `email_verified`,
   * `name`) are included when the caller passes them; the token route passes
   * each only under the scope that releases it (`email`, `profile`).
   */
  signIdToken(
    realm: Pick<TokenRealm, 'id'>,
    payload: IdTokenPayload,
    signingOptions?: IdTokenSigningOptions
  ): Promise<string>;
  /**
   * Sign an OIDC ID token as a hybrid token (ADR-022 §5, #1235): the classical
   * JWS {@link signIdToken} would sign, in the same algorithm and with the
   * same claims, carrying `pqc_ver`, `pqc_alg` and `pqc_kid` (and `pqc_hbs_*`
   * when the key's set has an SLH-DSA key), with its detached signatures.
   * The key is the realm's active key of that algorithm, RS256 included,
   * signing with its own set.
   *
   * @throws Error when hybrid signing is off, or the client registered an
   *   ML-DSA `id_token_signed_response_alg` (#1241): that token is plain
   * @throws SignerRequestRefusedError (`NO_HYBRID_SET`) when the key belongs
   *   to no set yet: the caller signs it classical until the realm's move
   */
  signHybridIdToken(
    realm: Pick<TokenRealm, 'id'>,
    payload: IdTokenPayload,
    signingOptions?: IdTokenSigningOptions
  ): Promise<HybridSignedToken>;
  /**
   * Generate a refresh token pair (token and hash)
   */
  generateRefreshToken(): { token: string; tokenHash: string };
  /**
   * Hash a refresh token
   */
  hashRefreshToken(token: string): string;
  /**
   * Verify an access token of `realm` with its Ed25519 signature alone, and
   * return payload: the classical check, as any classical verifier makes it.
   *
   * The server never checks a token it issued with this one: every route
   * that accepts one of its own access tokens calls
   * {@link verifyOwnAccessToken}, which also requires the ML-DSA-65 half
   * while hybrid signing is on (#1187). A test in the auth-server fails on a
   * production caller of this method.
   *
   * The token verifies only with one of the realm's verification keys: the
   * one its `kid` names, or, for a token with no `kid` (issued before tokens
   * named their key, #491), each EdDSA key of the realm. Its `iss` MUST be the
   * realm's issuer (RFC 9700 mix-up defence). When `audience` is provided,
   * the token's `aud` claim MUST match (string or array intersection per
   * RFC 7519 §4.1.3).
   *
   * A plain ML-DSA access token (#1241) verifies only when
   * {@link JwtPluginOptions.audiencesTakeAlgorithm} says that every audience
   * of it takes its algorithm (#1850).
   * @throws JWTExpiredError if token has expired
   * @throws JWTInvalidError if token is invalid, no key of the realm verifies
   *   it, the audience mismatches, or the issuer mismatches
   * @throws ResourceRegistrationsUnavailableError when that cannot be read
   */
  verifyAccessToken(
    realm: TokenRealm,
    token: string,
    options?: { audience?: string | string[] }
  ): Promise<JWTPayload>;
  /**
   * Verify an access token of `realm` as the server checks its OWN tokens
   * (ADR-005, #1187): the one check every route that accepts a token this
   * server issued makes. `requireJwt` and `verifyRequestAccessToken` make it
   * too.
   *
   * With hybrid signing off it is {@link verifyAccessToken}. With it on, the
   * Ed25519 check comes first; then the ML-DSA-65 signature the server stored
   * under the token's `jti` at issuance is read, and both halves are verified
   * with `requirePqc` ({@link verifyHybridAccessToken}). A token with no
   * `jti`, with nothing stored under it, or whose stored signature does not
   * verify over it (a tampered one, or one stored for another token) is
   * refused: it is not a token this server issued with hybrid signing on. So
   * is a token issued before hybrid signing was turned on.
   *
   * A plain ML-DSA access token (#1241) has no second signature to require.
   * It rests on one key, so it is accepted only where every audience of it is
   * a resource that asked for it, as {@link verifyAccessToken} checks (#1850).
   *
   * @throws JWTExpiredError if the token has expired; its Ed25519 signature,
   *   issuer and key verified first
   * @throws JWTInvalidError on every other refusal
   * @throws PqcSignatureUnavailableError when the signature store cannot be
   *   read: never an Ed25519-only answer
   * @throws ResourceRegistrationsUnavailableError when the registrations of a
   *   plain ML-DSA token's audiences cannot be read
   */
  verifyOwnAccessToken(
    realm: TokenRealm,
    token: string,
    options?: { audience?: string | string[] }
  ): Promise<JWTPayload>;
  /**
   * Verify an `id_token_hint` (OpenID Connect RP-Initiated Logout 1.0 §2,
   * #675): an ID token of `realm`, expired or not.
   *
   * The token verifies only with the realm's `token_signing` key its
   * `(kid, alg)` names, under RS256, EdDSA or ES384 (#309, #1245); a token without a `kid`
   * only under EdDSA, with the keys `kidlessKeyIds` names, as an access token.
   * Its `iss` MUST be the realm's issuer, and its signed `typ` MUST be `JWT`:
   * an access token, an ID-JAG or a logout token is refused. An expired token
   * is accepted with `expired: true` once its signature, issuer and `typ`
   * verified (§2: the OP SHOULD accept it).
   *
   * With hybrid signing on, the hint's post-quantum half is checked too
   * (#1235), and {@link VerifiedIdTokenHint.fullyVerified} says whether it
   * verified; a hint whose classical signature verifies is never refused
   * for it.
   *
   * @throws JWTInvalidError on every refusal, never JWTExpiredError
   */
  verifyIdTokenHint(
    realm: TokenRealm,
    token: string
  ): Promise<VerifiedIdTokenHint>;
  /**
   * Extract JWT token from Authorization header
   * @param authHeader - Authorization header value (e.g., "Bearer <token>")
   * @returns JWT token string or null if header is missing or invalid format
   */
  extractFromHeader(authHeader: string | undefined): string | null;
  /**
   * Extract the access token of an `Authorization` header with its scheme:
   * `Bearer`, or `DPoP` when the plugin was given `verifyDpopProof` (RFC 9449
   * §7.1). A `DPoP` header is no credential on a server that does not verify
   * DPoP proofs.
   */
  extractCredentialFromHeader(
    authHeader: string | undefined
  ): AccessTokenCredential | null;
  /**
   * Decode a JWT token without verification
   * WARNING: This does NOT verify the signature. Only use for:
   * - Reading claims from expired tokens (e.g., logout with expired token)
   * - Debugging/logging purposes
   * @throws JWTInvalidError if token is malformed
   */
  decodeTokenUnsafe(token: string): JWTPayload;
  /**
   * Get access token lifespan in seconds
   */
  getAccessTokenLifespan(): number;
  /**
   * Get refresh token lifespan in seconds
   */
  getRefreshTokenLifespan(): number;
  /**
   * The `id_token_signing_alg_values_supported` values discovery must advertise
   * for `realm` (OIDC Discovery 1.0), reflecting its active `token_signing`
   * keys: RS256 first when it has an active RS256 key (#309, RS256 is the
   * default ID-token signature then), then each classical algorithm, EdDSA or
   * ES384, the realm has a verification key for, its active key's first
   * (#1245): `['EdDSA']` for an Ed25519 realm, `['ES384', 'EdDSA']` while an
   * Ed25519 key a P-384 key replaced still verifies. Then each ML-DSA
   * parameter set the realm holds an active `ml_dsa_token_signing` key of and
   * the operator enabled (#1241), smallest first.
   */
  getIdTokenSigningAlgValuesSupported(
    realm: Pick<TokenRealm, 'id'>
  ): Promise<string[]>;
  /**
   * The algorithms `realm` signs an ID token with now (#1241): each one of
   * {@link IdTokenAlgorithm} it holds an active key of, an ML-DSA one only
   * while `SIGNING_ALGORITHM_MODE` enables it. A client may register only one
   * of them as `id_token_signed_response_alg`. Every one of them is also in
   * {@link getIdTokenSigningAlgValuesSupported}.
   */
  getIdTokenSigningAlgorithms(
    realm: Pick<TokenRealm, 'id'>
  ): Promise<IdTokenAlgorithm[]>;
  /**
   * The realm's JWKS, ready to serve at `/.well-known/jwks.json` (RFC 7517):
   * its published `token_signing` keys, as the signer lists them.
   */
  getJwks(realm: Pick<TokenRealm, 'id'>): Promise<Jwks>;
}
