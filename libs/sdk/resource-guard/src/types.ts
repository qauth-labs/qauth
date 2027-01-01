/**
 * Public types for `@qauth-labs/resource-guard`.
 *
 * `resource-guard` is the resource-server (RS) side of the QAuth OAuth 2.1 stack.
 * An MCP-server author drops it in to obtain spec-correct OAuth from a
 * self-hosted QAuth authorization server (AS), per the MCP Authorization
 * profile revision 2026-07-28 and the RFCs it references:
 *
 * - RFC 9728 — OAuth 2.0 Protected Resource Metadata (PRM)
 * - RFC 8707 — Resource Indicators (audience binding; no token passthrough)
 * - RFC 7662 — OAuth 2.0 Token Introspection
 * - RFC 6750 §3 — Bearer token `WWW-Authenticate` challenges
 * - RFC 9449 — DPoP-bound access tokens and their proofs (`dpop`, #667)
 * - RFC 8693 §4.1 — the `act` chain of a delegated token (#667)
 */

import type { DpopNonceSource } from './lib/dpop-nonce.js';
import type { DpopReplayStore } from './lib/dpop-replay-store.js';

/**
 * Token-validation strategy.
 *
 * - `jwt` — verify the bearer locally against the AS JWKS (offline, fast,
 *   the recommended path). Checks signature, `iss`, `exp`, and that `aud`
 *   contains this resource's identifier.
 * - `introspection` — verify the bearer locally as in `jwt` mode, then call
 *   the AS RFC 7662 endpoint for the authoritative verdict. Use when the RS
 *   must honour near-real-time revocation. A hybrid token's detached PQC
 *   signature then comes in that answer. Only a token the AS signed
 *   is ever introspected, so an unauthenticated caller cannot spend the RS's
 *   introspection rate-limit budget. Requires confidential
 *   introspection-client credentials.
 */
export type ValidationMode = 'jwt' | 'introspection';

/**
 * Result of a successful token validation. Claims are normalised to the
 * shapes QAuth emits (see auth-server `signAccessToken` / introspect route).
 */
export interface ValidatedToken {
  /** Subject — user UUID (authorization_code) or client id (client_credentials). */
  sub?: string;
  /** OAuth client that the token was issued to (`client_id` claim). */
  clientId?: string;
  /** Granted scopes, already split on whitespace (RFC 8693 `scope`). */
  scopes: string[];
  /** Audience — always the resource identifier(s) this token is bound to. */
  audience: string[];
  /** Issuer (`iss`). */
  issuer?: string;
  /** Expiry, seconds since epoch. */
  expiresAt?: number;
  /** Issued-at, seconds since epoch. */
  issuedAt?: number;
  /**
   * Raw claims as received (JWT payload, or introspection response body).
   * Provided for advanced callers; prefer the normalised fields above.
   */
  raw: Record<string, unknown>;
  /**
   * Whether the guard verified the token's post-quantum half: the ML-DSA
   * signature of a hybrid token, over the same signing input as its
   * classical signature, Ed25519 or P-384 (#741, #1245, ADR-005), and its
   * SLH-DSA signature when its header names one (#1249). `false` when
   * the guard checked the classical signature alone: with `pqc: 'off'`, for a token that asserts no
   * post-quantum signature under `pqc: 'accept'`, and from a
   * {@link JwtValidator} or {@link IntrospectionValidator} used on its own.
   */
  pqcVerified: boolean;
  /**
   * The key the token is bound to, for a DPoP-bound token (RFC 9449 §6): its
   * `cnf.jkt`, the SHA-256 thumbprint of the client's key. Set only when the
   * guard verified the request's DPoP proof under that key (`dpop: 'accept'`
   * or `'required'`, #667); absent for a bearer token.
   */
  cnf?: { jkt: string };
  /**
   * The actors of a delegated token (RFC 8693 §4.1 `act`, #667), the current
   * actor first, each earlier one after it: the agent that presents the token
   * on behalf of `sub`, then the actor it was delegated from, and so on. While
   * QAuth's Authority Tree is on, the token an agent got from a person's
   * approval names that agent too, and two agents of one type after each other
   * are one actor. Empty for a token that names none. The guard refuses a chain deeper
   * than `maxActDepth`, any chain when `allowDelegation` is `false`, and a
   * link that names no actor, so the list is the whole chain. RFC 8693 §4.1
   * has a resource decide on the current actor alone (`actors[0]`); the rest
   * is for audit.
   */
  actors: TokenActor[];
}

/**
 * One actor of a delegated token's `act` chain (RFC 8693 §4.1, ADR-014 §3).
 * QAuth names an agent by its `client_id` in `sub`, a client of the token's own
 * issuer. It names that issuer in `iss` while its Authority Tree is on, and
 * leaves it out otherwise, so one chain may hold actors with an `iss` and
 * without. An admin who acts for a user is named by the account's id in `sub`
 * and its issuer in `iss`, in a token for QAuth's account API alone.
 */
export interface TokenActor {
  /** The actor's identifier at its issuer: the `client_id` of an agent. */
  sub: string;
  /** The issuer of `sub`, when the link names one. */
  iss?: string;
}

/**
 * Whether the guard accepts DPoP-bound access tokens (RFC 9449, #667).
 *
 * - `off` — as in 0.2.0: only plain bearer tokens under the `Bearer` scheme.
 *   A sender-constrained token (one with `cnf`) and the `DPoP` scheme are
 *   refused.
 * - `accept` — both. A DPoP-bound token must come under the `DPoP` scheme,
 *   with a `DPoP` proof the guard verifies under the token's `cnf.jkt`; sent
 *   under `Bearer`, it is refused (RFC 9449 §7.2). A plain bearer token
 *   passes under `Bearer`.
 * - `required` — only DPoP-bound tokens, under the `DPoP` scheme, with a
 *   verified proof. A request under the `Bearer` scheme is refused.
 *
 * No mode accepts a bound token without a verified proof, and every mode
 * refuses a certificate-bound token (`cnf["x5t#S256"]`, RFC 8705): the guard
 * sees no client certificate.
 */
export type DpopMode = 'off' | 'accept' | 'required';

/**
 * Whether the guard checks the post-quantum half of a hybrid token (#741).
 *
 * A hybrid token is an ordinary JWS, signed with Ed25519 or, since #1245,
 * P-384, whose signed header carries `pqc_ver`, `pqc_alg` and `pqc_kid`, and,
 * under the carrier's `v1-rc.1`, `pqc_hbs_alg` and `pqc_hbs_kid` (#1249); its
 * ML-DSA signature, and its SLH-DSA signature when the header names one, are
 * detached, and QAuth delivers them over introspection and its reference
 * endpoint, and the ML-DSA one to the client beside the token (ADR-005,
 * ADR-022).
 *
 * - `off` — the classical signature alone, as before #741. The post-quantum
 *   members are ignored.
 * - `accept` — a token whose signed header asserts a post-quantum signature
 *   must come with a valid one, the hash-based one included when it asserts
 *   that; a token that asserts none is accepted on its classical signature,
 *   and one that asserts no hash-based signature on its other two. This is a
 *   downgrade: anyone able to forge the classical signature sends a token that
 *   asserts none. Use it only while an issuer that now signs hybrid still has
 *   classical tokens in flight.
 * - `required` — every token must come with a valid post-quantum signature,
 *   and with a valid hash-based one while the AS JWKS publishes an SLH-DSA
 *   key.
 */
export type PqcMode = 'off' | 'accept' | 'required';

/**
 * Where the guard reports what an operator must know: a downgrade it was told
 * to allow, or an address of the authorization server on plain `http`.
 */
export interface ResourceGuardLogger {
  warn(message: string): void;
  error(message: string): void;
}

/**
 * What `ResourceGuard.authenticate` reads from the request besides its
 * `Authorization` field (#1234).
 */
export interface AuthenticateRequest {
  /**
   * The request's `PQC-Signature` field, as the HTTP library hands it over: a
   * string, or the list of its field lines (Fastify:
   * `request.headers['pqc-signature']`). A client that holds the access
   * token's detached signature (`access_token_pqc_signature`) may send it
   * there, as a Structured Field Byte Sequence (RFC 9651), so the guard need
   * not fetch it (ADR-022 §3). It carries the ML-DSA signature only: the
   * hash-based one, about 22.8 KB, fits no request field, and the guard
   * fetches it once per token.
   *
   * Read in `jwt` mode, for a token whose signed header asserts a
   * post-quantum signature, before any other source; a field that does not
   * parse, or does not verify, refuses the request (`invalid_token`) with no
   * fallback. Ignored in `introspection` mode, for a token that asserts no
   * post-quantum signature, with `pqc: 'off'`, and when the request carries
   * no access token.
   */
  pqcSignature?: string | readonly string[] | null;
  /**
   * The request's `DPoP` field, the proof of possession of a DPoP-bound token
   * (RFC 9449 §4, #667): a string, or the list of its field lines (Fastify:
   * `request.headers.dpop`). Read for a token presented under the `DPoP`
   * scheme, with `dpop: 'accept'` or `'required'`.
   */
  dpop?: string | readonly string[] | null;
  /**
   * The request's method, as received (`GET`, `POST`), for the proof's `htm`.
   * Needed with {@link dpop}.
   */
  method?: string;
  /**
   * The request target as the request line gave it, in origin form: the path
   * and query, such as `/notes?limit=5` (Node's and Fastify's
   * `request.url`). The guard checks the proof's `htu` against the resource's
   * own origin, from `resource`, and this path; never against the request's
   * `Host`. Needed with {@link dpop}.
   */
  url?: string;
}

/**
 * Confidential client credentials used to authenticate to the AS
 * introspection endpoint (RFC 7662 requires client authentication).
 */
export interface IntrospectionClientCredentials {
  clientId: string;
  clientSecret: string;
}

/**
 * Minimal `fetch` shape used by the JWKS and introspection clients. Defaults
 * to the global `fetch`; injectable so tests need no network and deployments
 * can wrap it with an SSRF-guarded / instrumented implementation.
 */
export type FetchLike = (
  input: string | URL,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
    /**
     * `manual` on every call the guard makes: it follows no redirect, and one
     * is a failed call. An implementation of your own passes it on, or an
     * introspection call may be repeated, token and all, wherever the redirect
     * points, and the answer from there counts.
     */
    redirect?: 'error' | 'follow' | 'manual';
  }
) => Promise<{
  ok: boolean;
  status: number;
  json: () => Promise<unknown>;
  text: () => Promise<string>;
}>;

/**
 * Configuration shared by the framework-agnostic core and the Fastify plugin.
 */
export interface ResourceGuardConfig {
  /**
   * Identifier of THIS protected resource — the canonical URL clients use to
   * reach it (RFC 9728 `resource`, RFC 8707 resource indicator). Every
   * accepted token MUST carry this value in `aud`; tokens minted for a
   * different audience are rejected (no token passthrough).
   *
   * @example 'https://memory.mcp.example.com'
   */
  resource: string;

  /**
   * Issuer identifier of the QAuth authorization server. Advertised in PRM
   * as `authorization_servers[]` and used to validate the JWT `iss` claim.
   * Trailing slashes are normalised away.
   *
   * @example 'https://auth.example.com'
   */
  authorizationServer: string;

  /**
   * Scopes a caller must hold to access the resource by default. An empty
   * array means "any valid, audience-bound token is accepted". Per-operation
   * step-up requirements are expressed at the call site (see `requireScopes`);
   * list them in {@link scopesSupported} to advertise them.
   */
  requiredScopes?: string[];

  /**
   * Every scope the resource understands, for a resource whose operations
   * each need their own scope (an MCP server with one scope per tool).
   * Defaults to `requiredScopes`, and must hold every entry of it, or the
   * guard throws `ResourceGuardConfigError`.
   *
   * Advertised, never required: the RFC 9728 document lists these scopes as
   * `scopes_supported`, and the credential-absent `401` of a call that passes
   * no per-operation scopes names them in `scope` (MCP 2026-07-28, "Scope
   * Selection Strategy"). A token is checked against `requiredScopes` and the
   * per-call scopes only.
   */
  scopesSupported?: string[];

  /** Token-validation strategy. Defaults to `'jwt'`. */
  validationMode?: ValidationMode;

  /**
   * JWKS URL of the AS. Defaults to `${authorizationServer}/.well-known/jwks.json`,
   * matching the QAuth AS contract. Used in both modes: introspection mode
   * verifies the bearer against the JWKS before introspecting it.
   */
  jwksUri?: string;

  /**
   * How long (ms) a fetched JWKS is used before the next lookup fetches it
   * again. Defaults to 300_000 (5 minutes), the most QAuth's JWKS cache rule
   * allows (ADR-019 Decision 9). A lower value is allowed. A higher one is
   * refused with `ResourceGuardConfigError` unless
   * {@link dangerouslyAllowJwksCacheAboveFiveMinutes} is set, because a key
   * the AS retires keeps verifying tokens here for as long as the cache lives.
   * Applies to the token JWKS and to the security-event JWKS alike.
   */
  jwksCacheTtlMs?: number;

  /**
   * The least time (ms) between a JWKS fetch and a fetch for a token whose
   * `kid` the cached set lacks: QAuth's rule refetches on an unknown `kid` at
   * most once a minute. Defaults to 60_000. A token whose `kid` is still
   * unknown is refused, not retried.
   */
  jwksUnknownKidCooldownMs?: number;

  /**
   * Allow a {@link jwksCacheTtlMs} above 5 minutes. This breaks QAuth's JWKS
   * cache rule: a retired or compromised key keeps verifying tokens for as
   * long as the cache lives. Defaults to `false`.
   */
  dangerouslyAllowJwksCacheAboveFiveMinutes?: boolean;

  /**
   * Say that plain `http` is intended for the authorization server's
   * addresses, as on a private container network: {@link authorizationServer},
   * {@link jwksUri}, {@link introspectionEndpoint} and
   * `securityEvents.jwksUri`. Whoever can listen on that network then reads the
   * access tokens and the client secret the guard sends, and can replace the
   * signing keys it reads. Defaults to `false`: the guard works with such an
   * address all the same, and logs one warning for it when it is made. `https`,
   * and `http` on `localhost`, `127.0.0.1` or `[::1]`, never warn.
   *
   * It also lets the metadata of an `http` {@link authorizationServer} name a
   * plain `http` `pqc_signature_endpoint` on another host than loopback.
   */
  dangerouslyAllowPlainHttp?: boolean;

  /**
   * `kid`s to refuse from the start, as if a key-retirement event had named
   * them. The guard adds to this list as retirement events reach it
   * (`ResourceGuard.denyKid`, {@link securityEvents}).
   */
  deniedKids?: string[];

  /**
   * Receive QAuth's key-retirement security event, so that a retired key is
   * refused at once rather than at the next JWKS fetch. Off unless set. The
   * guard then accepts SETs (RFC 8417) pushed to it (RFC 8935) by the AS's
   * Shared Signals Framework transmitter; see `ResourceGuard.handleSecurityEventPush`
   * and the Fastify plugin's `securityEventsPath`. Once the transmitter's
   * JWKS publishes an ML-DSA key, a SET's post-quantum half is required, its
   * hash-based signature too once that JWKS publishes an SLH-DSA key, and its
   * signatures are fetched from the AS's reference endpoint, whatever
   * {@link pqc} says of tokens.
   */
  securityEvents?: SecurityEventsConfig;

  /**
   * Introspection endpoint URL. Defaults to `${authorizationServer}/oauth/introspect`,
   * matching the QAuth AS contract. Used in `introspection` mode, and in
   * `jwt` mode, when {@link introspectionClient} is set, to fetch a hybrid
   * token's detached post-quantum signatures (see {@link pqc}).
   */
  introspectionEndpoint?: string;

  /**
   * In `introspection` mode, verify the bearer locally against the JWKS before
   * introspecting it, so a bearer the AS never signed is refused without
   * spending an introspection call (the AS rate-limits introspection per
   * caller). Defaults to `true`. Set `false` only for an AS that issues opaque
   * (non-JWT) access tokens.
   */
  introspectionLocalCheck?: boolean;

  /**
   * Confidential credentials for the introspection endpoint. REQUIRED in
   * `introspection` mode (RFC 7662 mandates client authentication). Optional
   * in `jwt` mode: with them, the guard asks introspection for a hybrid
   * token's detached post-quantum signatures before the AS's reference
   * endpoint, which needs none (see {@link pqc}).
   */
  introspectionClient?: IntrospectionClientCredentials;

  /**
   * How long (ms) an introspection answer is kept for its token, keyed by the
   * token's SHA-256 hash (#750). Defaults to 60_000 (60 seconds), the most
   * QAuth's standard for resource servers allows: a token presented again
   * within that time is answered without a call to the AS, so the AS's
   * per-client introspection budget is spent per distinct token, not per
   * request. An active answer is never kept past the `exp` it reports; an
   * inactive one is kept the full time, since it only refuses; a failed call
   * is never kept. A lower value is allowed, and `0` keeps nothing. A higher
   * one is refused with `ResourceGuardConfigError`: a token the AS revokes
   * stays accepted here for as long as its answer is kept. Each guard keeps
   * up to 1,000 tokens' answers.
   */
  introspectionCacheTtlMs?: number;

  /**
   * Whether to check the post-quantum half of a hybrid token (#741, #1249):
   * its ML-DSA signature, and its SLH-DSA signature; see {@link PqcMode}.
   *
   * Left unset, the issuer decides: `required` while the AS JWKS publishes an
   * `AKP` key, and `off` only while it publishes none. A guard pointed at a
   * hybrid issuer then refuses a token signed with a classical algorithm
   * alone. Unset or `required`, the guard also requires the hash-based
   * signature while the JWKS publishes an SLH-DSA key, and refuses a token
   * whose header names none. Set `accept` to take such tokens during a
   * migration (the guard logs the choice once, at start), or `off` to check
   * the classical signature alone, with the algorithms
   * {@link allowedAlgorithms} allows.
   *
   * The signatures are detached from the token, and no credentials are
   * needed to get them (ADR-022 §4). In `introspection` mode they come in the
   * introspection answer. In `jwt` mode each comes from the first of: the
   * request's `PQC-Signature` field, for the ML-DSA signature only (see
   * {@link AuthenticateRequest}), the outcome the guard keeps for the token,
   * introspection when {@link introspectionClient} is set, and the AS's
   * reference endpoint (`pqc_signature_endpoint` of its RFC 8414 metadata,
   * else `${authorizationServer}/pqc/signature`), which answers both in about
   * 29 KB. Each source is asked once per token, and each signature verified
   * once: the outcome is kept until the token expires (up to 1,000 tokens),
   * not the signatures, and every request checks again that the key it
   * verified with is still the one the JWKS publishes, so a token whose
   * signature is missing or does not verify is refused until it expires, and
   * concurrent requests with a new token share one call. A `404` from the
   * endpoint refuses the token as missing its signature; an endpoint that
   * cannot be reached, a `5xx` or a timeout throws an `IntrospectionError`
   * (status 503), as an introspection outage does. The ML-DSA key is taken
   * from the AS JWKS by the token's signed `pqc_kid`, and the SLH-DSA key by
   * its `pqc_hbs_kid`, by the same cache rule and deny-list as the classical
   * key.
   *
   * `accept` and `required` refuse to start with
   * `introspectionLocalCheck: false`: the check needs the token's verified
   * header and the AS JWKS. With `introspectionLocalCheck: false` and `pqc`
   * unset, the guard reads no JWKS, checks no post-quantum signature and
   * relies on the introspection verdict.
   *
   * The default reads the JWKS, not the issuer's switch: while the JWKS
   * still publishes an `AKP` key, a token signed with a classical algorithm
   * alone is refused, also after the issuer turns hybrid signing off.
   */
  pqc?: PqcMode;

  /**
   * Where the guard reports what an operator must know (a `pqc: 'accept'`
   * downgrade, an address on plain `http`). Defaults to `console`; the Fastify plugin passes its own
   * logger.
   */
  logger?: ResourceGuardLogger;

  /**
   * Accepted JWT signature algorithms. Defaults to `['EdDSA', 'ES384']` — the
   * algorithms QAuth signs a token's JWS with: a realm's classical key is
   * Ed25519 or, since #1245, P-384 (a hybrid token's ML-DSA signature is
   * detached, see {@link pqc}). Constrained to defend against
   * algorithm-confusion attacks: the key the token's `kid` and `alg` name in
   * the JWKS must be of the algorithm's type. A guard that sets this itself
   * must add `ES384` before its issuer's realm signs with P-384. A resource
   * registered for RS256 access tokens (#1177) names `RS256`, and one
   * registered for plain ML-DSA access tokens (#1241) its set: `ML-DSA-44`,
   * `ML-DSA-65` or `ML-DSA-87`, verified with the `AKP` key its `kid` names,
   * which meets every {@link pqc} mode.
   */
  allowedAlgorithms?: string[];

  /**
   * Require the RFC 9068 `typ: at+jwt` protected header to be PRESENT on every
   * bearer token (#283). Defaults to `false`.
   *
   * A token whose `typ` is present but WRONG — an OIDC ID token, `typ: JWT`,
   * signed by the same AS key — is rejected regardless of this flag. The flag
   * governs only whether a `typ`-LESS token is tolerated, which matters when
   * the upstream AS predates #283 or is still draining tokens its previous
   * build minted (up to one `ACCESS_TOKEN_LIFESPAN`, default 900s).
   *
   * Set it to `true` once the AS you point at is known to stamp `typ`.
   */
  requireAccessTokenTyp?: boolean;

  /**
   * Whether the guard accepts DPoP-bound access tokens (RFC 9449, #667): see
   * {@link DpopMode}. Defaults to `'off'`. With `'accept'` or `'required'`,
   * `authenticate` needs the request's `DPoP` field, method and target
   * ({@link AuthenticateRequest}); the Fastify plugin passes them.
   */
  dpop?: DpopMode;

  /**
   * The algorithms a DPoP proof may be signed with: a non-empty subset of
   * `ES256`, `ES384`, `ES512`, `EdDSA`, `Ed25519`, `PS256`, `PS384`,
   * `PS512`, `RS256`, `RS384` and `RS512`. Defaults to all of them but the
   * three `RS` ones, as QAuth's server does. Advertised as `algs` in the
   * `DPoP` challenge and as `dpop_signing_alg_values_supported` in the
   * resource's metadata. Refused while {@link dpop} is `'off'`.
   */
  dpopAlgorithms?: string[];

  /**
   * Where accepted proofs are remembered, so a replayed one is refused (RFC
   * 9449 §11.1). Defaults to a bounded store in this process's memory, which
   * covers one instance: a resource served by several instances shares one
   * store, such as Redis (see the README). Refused while {@link dpop} is
   * `'off'`.
   */
  dpopReplayStore?: DpopReplayStore;

  /**
   * Server-provided nonces (RFC 9449 §9). When set, every proof must carry a
   * nonce from this source; one without, or with a stale one, is answered 401
   * `use_dpop_nonce` with a fresh nonce in the `DPoP-Nonce` header, and the
   * client's retry carries it. See `createDpopNonceSource`. Refused while
   * {@link dpop} is `'off'`.
   */
  dpopNonces?: DpopNonceSource;

  /**
   * The deepest delegation chain accepted, in actors (RFC 8693 §4.1 `act`,
   * #667): a whole number from 1. Defaults to 4, the most QAuth's server
   * mints. A token whose chain is deeper is refused (`invalid_token`).
   */
  maxActDepth?: number;

  /**
   * Whether a delegated token (one with `act`) is accepted at all. Defaults
   * to `true`. A resource that must act only for tokens issued to the caller
   * itself sets `false`, and every token with `act` is refused
   * (`invalid_token`). While QAuth's Authority Tree is on, that is every token
   * of an agent a person approved: the first of a tree names its own agent in
   * `act`, as each one made from it does.
   */
  allowDelegation?: boolean;

  /**
   * Injectable `fetch`. Defaults to the global `fetch`. Override for tests or
   * to apply an SSRF-guarded / instrumented HTTP client.
   */
  fetch?: FetchLike;
}

/**
 * Where a guard receives security events from: the Shared Signals Framework
 * stream its operator created at the QAuth realm, with push delivery to the
 * guard's endpoint.
 */
export interface SecurityEventsConfig {
  /**
   * The `client_id` of the stream's receiver: QAuth puts it in every SET's
   * `aud`, and a SET for another audience is refused.
   */
  audience: string;

  /**
   * The transmitter's JWKS, which holds the SET signing keys and none of the
   * token keys. Defaults to `${authorizationServer}/ssf/jwks.json`, the
   * `jwks_uri` of QAuth's `/.well-known/ssf-configuration`.
   */
  jwksUri?: string;

  /**
   * Accepted SET signature algorithms. Defaults to `['EdDSA', 'RS256',
   * 'ES384']`, the algorithms of QAuth's `event_signing` keys (ES384 since
   * #1245).
   */
  allowedAlgorithms?: string[];

  /**
   * The exact `Authorization` header value the stream sends with every push:
   * its `authorization_header`, such as `Bearer <a long random secret>`. A
   * push without it is refused before its SET is read. Recommended, so that
   * no one else can make the guard fetch the transmitter's JWKS.
   */
  authorizationHeader?: string;
}
