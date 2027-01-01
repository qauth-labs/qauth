import { randomUUID } from 'node:crypto';

import {
  CryptoVerificationError,
  type JwsAlgorithm,
  type MlDsaAlgorithm,
  sign,
  type SignatureAlgorithm,
} from '@qauth-labs/core-crypto';
import { addMappedClaims } from '@qauth-labs/shared-claim-mappers';
import { JWTExpiredError, JWTInvalidError } from '@qauth-labs/shared-errors';

import type {
  JWTPayload,
  SignAccessTokenPayload,
  SignIdTokenPayload,
} from '../types/jwt-service';
import type { KeyLike } from '../types/key-management';
import { accessTokenClaimsSchema } from './access-token-claims';
import { decodeProtectedHeaderUnsafe } from './jose-utils';
import { type TokenVerificationKey, verifyTokenWithKey } from './token-key';

/**
 * RFC 9068 §2.1 `typ` for a JWT OAuth 2.0 access token.
 *
 * Stamped into the SIGNATURE-PROTECTED header of every access token (#283).
 * This is the standards-defined half of QAuth's cross-token-confusion defence;
 * the `token_use: 'access'` payload claim is the other half. Both are needed:
 * `typ` is what a third-party resource server (and every off-the-shelf RFC 9068
 * verifier) will check, `token_use` is what QAuth's own token-exchange path
 * already asserts.
 *
 * This matters concretely here because ID tokens and access tokens are signed
 * with the SAME key and therefore verify against the same JWKS entry — see
 * `signIdToken` below.
 */
export const ACCESS_TOKEN_TYP = 'at+jwt';

/**
 * RFC 7519 §5.1 `typ` for an OIDC ID token.
 *
 * `JWT` is the generic media type; OIDC Core defines no ID-token-specific one.
 * Its job here is purely to be DISTINCT from {@link ACCESS_TOKEN_TYP}, so a
 * resource server enforcing `at+jwt` rejects an ID token structurally rather
 * than relying on the audience check happening to differ.
 */
export const ID_TOKEN_TYP = 'JWT';

/**
 * The claim that names the upstream identity provider a sign-in went through
 * (#1176; ADR-017, the `upstream` step): the provider's type, the value the
 * authorization request's routing parameter of the same name takes. A
 * QAuth-defined claim, not registered with IANA.
 */
export const UPSTREAM_CLAIM = 'qauth_upstream';

/**
 * The claims that say how and when the user signed in, shared by the ID token
 * (OIDC Core §2) and the access token (RFC 9068 §2.2.1) so the two cannot
 * drift: `auth_time` in epoch SECONDS, floored from the payload's epoch MS;
 * `amr`, a copy of the RFC 8176 values; and `qauth_upstream`, the upstream
 * provider the sign-in went through (#1176), which no `amr` value names. Each
 * is left out when unknown, `amr` when empty, since an empty list asserts no
 * method, which QAuth never means to say (#662), and `qauth_upstream` when
 * empty, which names no provider.
 */
function authenticationClaims(payload: {
  readonly authTime?: number;
  readonly amr?: readonly string[];
  readonly upstream?: string;
}): Record<string, unknown> {
  const claims: Record<string, unknown> = {};
  if (payload.authTime !== undefined) {
    claims['auth_time'] = Math.floor(payload.authTime / 1000);
  }
  if (payload.amr !== undefined && payload.amr.length > 0) {
    claims['amr'] = [...payload.amr];
  }
  if (typeof payload.upstream === 'string' && payload.upstream.length > 0) {
    claims[UPSTREAM_CLAIM] = payload.upstream;
  }
  return claims;
}

/**
 * Sign an access token
 *
 * Creates a JWT access token with EdDSA algorithm.
 *
 * @param payload - Payload containing sub, email, and email_verified
 * @param privateKey - EdDSA private key for signing
 * @param issuer - JWT issuer (iss claim)
 * @param expiresIn - Expiration time in seconds
 * @returns Promise resolving to signed JWT token string
 *
 * @example
 * ```typescript
 * const token = await signAccessToken(
 *   { sub: 'user-123', email: 'user@example.com', email_verified: true },
 *   privateKey,
 *   'https://auth.example.com',
 *   900
 * );
 * ```
 */
/**
 * Build the access-token claim set + resolved audience (business logic; no
 * signing). Extracted so the classical {@link signAccessToken} and the hybrid
 * signer (#245) share ONE claim-shaping source and can never drift. Each call
 * mints a fresh `jti`.
 */
export function buildAccessTokenClaims(payload: SignAccessTokenPayload): {
  claims: Record<string, unknown>;
  audience: string | string[];
} {
  // email/email_verified only when the caller passes them (the auth-server
  // does so under the `email` scope only). Include scope only when granted.
  const claims: Record<string, unknown> = {
    sub: payload.sub,
    client_id: payload.clientId,
    // RFC 7519 §4.1.7 `jti` — a unique identifier per access token. Enables
    // targeted revocation (RFC 7009): the auth-server maintains a denylist
    // keyed by `jti` so a specific unexpired token can be invalidated.
    jti: randomUUID(),
    // Token-use marker (token-confusion defence): every token minted by this
    // function is an OAuth access token. Consumers that must accept ONLY access
    // tokens — e.g. RFC 8693 token-exchange subject tokens — assert this so a
    // differently-purposed JWT signed with the same key cannot be substituted.
    token_use: 'access',
  };
  // The name the client declared (#1148), beside `client_id`, so a resource
  // server can name the app or agent to the person. QAuth did not verify it:
  // a resource server shows it as declared (ADR-019 Decision 6), as the
  // consent page does. The caller sanitises and caps it.
  if (typeof payload.clientName === 'string' && payload.clientName.length > 0) {
    claims['client_name'] = payload.clientName;
  }
  if (payload.email !== undefined) {
    claims['email'] = payload.email;
  }
  if (payload.email_verified !== undefined) {
    claims['email_verified'] = payload.email_verified;
  }
  if (payload.scope !== undefined && payload.scope.length > 0) {
    claims['scope'] = payload.scope;
  }
  // RFC 8693 §4.1: emit the `act` (actor) claim only on delegated tokens minted
  // via token-exchange, and on the tokens of an Authority Tree's root. It is
  // additive — `sub` stays the end-user; `act` identifies the acting agent
  // (nested for chained delegation).
  if (payload.act !== undefined) {
    claims['act'] = payload.act;
  }
  // RFC 9449 §6.1: a DPoP-bound token carries the key's thumbprint as
  // `cnf.jkt`. Only `jkt` is copied, so the claim names one key and nothing
  // else; a Bearer token has no `cnf` at all.
  if (payload.cnf !== undefined) {
    claims['cnf'] = { jkt: payload.cnf.jkt };
  }
  // RFC 9068 §2.2.1 (#662): how and when the user signed in, for a resource
  // server that asks for a fresh sign-in, and the upstream provider it went
  // through (#1176). The same values on every token of one refresh family;
  // absent when no sign-in backs the token.
  Object.assign(claims, authenticationClaims(payload));
  // The browser session behind the token (#663): only the code exchange
  // passes it, for the account API's token alone, as the ID token's `sid`.
  if (typeof payload.sid === 'string' && payload.sid.length > 0) {
    claims['sid'] = payload.sid;
  }
  // The Authority Tree the token belongs to (ADR-014 §1, #1679).
  if (payload.treeId !== undefined) {
    claims['tree_id'] = payload.treeId;
  }
  // What the person approved the agent for (ADR-014 §5, #1695).
  if (payload.authorizationDetails !== undefined) {
    claims['authorization_details'] = payload.authorizationDetails;
  }
  // The claims of the realm's token mappers (#703), last: each only where
  // nothing above set its name, and never one the server sets itself.
  addMappedClaims(claims, payload.additionalClaims);

  // `aud` claim: array → multi-audience, string → single, otherwise fall back
  // to the client_id (OAuth 2.1 RFC 8707 light-mode default).
  const audience = payload.aud ?? payload.clientId;
  return { claims, audience };
}

export async function signAccessToken(
  payload: SignAccessTokenPayload,
  privateKey: KeyLike,
  issuer: string,
  expiresIn: number
): Promise<string> {
  const { claims, audience } = buildAccessTokenClaims(payload);
  // The claims shaping above is business logic and stays here; only the JWS
  // signing crosses into the algorithm-agnostic crypto abstraction (ADR-005).
  return sign(claims, privateKey, 'EdDSA', {
    issuer,
    expiresIn,
    audience,
    typ: ACCESS_TOKEN_TYP,
  });
}

/**
 * Sign an OIDC ID token (OpenID Connect Core 1.0 §2).
 *
 * Creates a JWT ID token with the EdDSA algorithm, using the same signing key
 * as access tokens so a single JWKS verifies both. The ID token asserts the
 * authentication of the end-user to the Relying Party (the OAuth client):
 *
 * - `iss` — the authorization server issuer identifier.
 * - `aud` — the client identifier the token was issued for (OIDC Core §2).
 * - `sub` — the stable subject (user) identifier.
 * - `exp` / `iat` — expiry / issued-at, set from `expiresIn`.
 * - `email`, `email_verified`, `name` — identity claims, when available.
 * - `nonce` — echoed verbatim from the authorization request, when supplied
 *   (OIDC Core §3.1.3.6).
 *
 * A `token_use: 'id'` marker is stamped so an ID token can never be mistaken
 * for an access token (token-confusion defence — e.g. it must not be accepted
 * as an RFC 8693 token-exchange `subject_token`, which requires
 * `token_use: 'access'` or the structural access-token markers). Since #283 the
 * SIGNED protected header carries {@link ID_TOKEN_TYP} for the same reason, one
 * layer lower: a resource server can reject this token without parsing a single
 * claim.
 *
 * @param payload - ID token claims (sub, audience, optional identity claims)
 * @param privateKey - EdDSA private key for signing
 * @param issuer - JWT issuer (iss claim)
 * @param expiresIn - Expiration time in seconds
 * @returns Promise resolving to the signed ID token string
 *
 * @example
 * ```typescript
 * const idToken = await signIdToken(
 *   { sub: 'user-123', audience: 'client-abc', email: 'u@example.com',
 *     email_verified: true, nonce: 'n-0S6_WzA2Mj' },
 *   privateKey,
 *   'https://auth.example.com',
 *   900
 * );
 * ```
 */
/**
 * Build the ID-token claim set + audience (business logic; no signing).
 * Shared by the classical {@link signIdToken} and the hybrid signer (#245).
 */
export function buildIdTokenClaims(payload: SignIdTokenPayload): {
  claims: Record<string, unknown>;
  audience: string | string[];
} {
  const claims: Record<string, unknown> = {
    sub: payload.sub,
    // Token-use marker: this is an OIDC ID token, never an access token.
    // Consumers that must accept ONLY access tokens (e.g. the token-exchange
    // subject_token) reject this value, closing the token-confusion gap.
    token_use: 'id',
    // A random `jti` (a version 4 UUID, 122 random bits) on every ID token
    // (ADR-022 §2, #1235): a hybrid token's detached signature is kept under
    // the digest of its signing input, and without one a party that can guess
    // every other claim could compute the digest and learn from the reference
    // endpoint that a given user signed in to a given client.
    jti: randomUUID(),
  };
  if (payload.email !== undefined) {
    claims['email'] = payload.email;
  }
  if (payload.email_verified !== undefined) {
    claims['email_verified'] = payload.email_verified;
  }
  if (payload.name !== undefined) {
    claims['name'] = payload.name;
  }
  // OIDC Core §3.1.3.6: when a `nonce` was present in the authorization request
  // it MUST be echoed unmodified in the ID token. Omitted entirely otherwise.
  if (payload.nonce !== undefined) {
    claims['nonce'] = payload.nonce;
  }
  // OIDC Core §2 `auth_time` — when the end-user authentication occurred, in
  // epoch SECONDS (the claim's defined unit). The payload carries epoch MS
  // (session establishment time), so floor to seconds. REQUIRED when the
  // authorization request used `max_age`; emitted whenever tracked (always for
  // the code flow) and omitted when unknown so nothing breaks for legacy codes.
  // OIDC Core §2 `amr` (#662): the RFC 8176 methods of that authentication,
  // omitted when none is known. `qauth_upstream` (#1176): the upstream
  // provider it went through, omitted for every other sign-in.
  Object.assign(claims, authenticationClaims(payload));
  // OIDC Core §2 `acr` (#237) — the assurance level of the authentication
  // event, already rendered into the deployment's vocabulary by the federation
  // layer. Emitted ONLY when a level above `low` was established, so a password
  // login carries no `acr` claim at all (ADR-003/ADR-004) and an RP can gate on
  // its presence. An empty string is treated as absent for the same reason a
  // missing value is: `acr: ""` asserts an authentication context of "", which
  // is a claim QAuth never means to make.
  if (typeof payload.acr === 'string' && payload.acr.length > 0) {
    claims['acr'] = payload.acr;
  }
  // OIDC `sid` (#549): the browser session behind the code, as back-channel
  // logout will name it. Absent when no session backs the token, and never an
  // empty string, which would name no session.
  if (typeof payload.sid === 'string' && payload.sid.length > 0) {
    claims['sid'] = payload.sid;
  }
  // The claims of the realm's token mappers (#703), last: each only where
  // nothing above set its name, and never one the server sets itself.
  addMappedClaims(claims, payload.additionalClaims);
  return { claims, audience: payload.audience };
}

/**
 * JOSE `alg` values QAuth may sign its OWN ID tokens with.
 *
 * A NARROWING of `JwsAlgorithm`, not the union itself. `JwsAlgorithm` is the
 * jose-carried token-layer vocabulary and is widened by work that has nothing to
 * do with QAuth's issuance — #298 added `ES256` for OID4VP wallet federation,
 * where it is a WALLET's algorithm. Typing the parameter as `JwsAlgorithm` would
 * have made every such widening immediately reachable from QAuth's own ID-token
 * signer by default; this type means a new algorithm becomes issuable only by a
 * deliberate edit here.
 *
 * Written with `Extract` rather than as a fresh literal union so the link to
 * `JwsAlgorithm` survives: an algorithm REMOVED from the crypto layer collapses
 * this to a smaller union (or `never`) and stops the callers compiling, instead
 * of leaving a name behind that nothing can sign.
 */
export type IdTokenSigningAlgorithm = Extract<
  JwsAlgorithm,
  'EdDSA' | 'ES384' | 'RS256'
>;

/**
 * Every algorithm an ID token of this server may be signed with (#1241): the
 * classical {@link IdTokenSigningAlgorithm}s, which jose signs here, and the
 * ML-DSA parameter sets, which only the signer signs, as a plain ML-DSA JWS,
 * for a client that registered one as `id_token_signed_response_alg`.
 */
export type IdTokenAlgorithm = IdTokenSigningAlgorithm | MlDsaAlgorithm;

/**
 * The algorithms QAuth signs access tokens with: a realm's classical token
 * key, Ed25519 (`EdDSA`) or, since #1245, P-384 (`ES384`). A verifier pins
 * them; the key it verifies with decides which one a token may use, as jose
 * refuses an `alg` that does not fit the key's type.
 */
export const ACCESS_TOKEN_ALGORITHMS = Object.freeze([
  'EdDSA',
  'ES384',
] as const);

/** One of {@link ACCESS_TOKEN_ALGORITHMS}. */
export type AccessTokenAlgorithm = (typeof ACCESS_TOKEN_ALGORITHMS)[number];

/** Whether `alg` is one of {@link ACCESS_TOKEN_ALGORITHMS}. */
export function isAccessTokenAlgorithm(
  alg: unknown
): alg is AccessTokenAlgorithm {
  return ACCESS_TOKEN_ALGORITHMS.some((candidate) => candidate === alg);
}

export async function signIdToken(
  payload: SignIdTokenPayload,
  privateKey: KeyLike,
  issuer: string,
  expiresIn: number,
  alg: IdTokenSigningAlgorithm = 'EdDSA',
  kid?: string
): Promise<string> {
  const { claims, audience } = buildIdTokenClaims(payload);
  // #309: `alg` selects the ID-token signature algorithm. It defaults to
  // `EdDSA` so every existing caller is byte-identical; the JWT plugin passes
  // `'RS256'` (with the RSA key) when an RS256 key is configured, to unblock
  // OIDC Basic/Config OP certification (#286) which requires an RS256-verifiable
  // ID token. Access tokens are UNAFFECTED — they stay EdDSA.
  //
  // `kid` is stamped into the protected header when supplied: once an RS256 key
  // is configured the JWKS publishes two keys, so an RP (and the certification
  // suite's OP-IDToken-kid check) must resolve the signing key by `kid` rather
  // than relying on `(alg, kty)` uniqueness. Omitted when absent, so the
  // single-key EdDSA path is byte-identical to before.
  return sign(claims, privateKey, alg, {
    issuer,
    expiresIn,
    audience,
    // #283: `JWT`, never `at+jwt`. Same signing key as the access token (in the
    // EdDSA case), so the protected-header `typ` is the only thing that
    // distinguishes the two before any claim is inspected.
    typ: ID_TOKEN_TYP,
    ...(kid !== undefined && kid.length > 0 ? { header: { kid } } : {}),
  });
}

/**
 * Verify and decode an access token
 *
 * Verifies the JWT signature and decodes the payload.
 * Throws JWTExpiredError if the token has expired.
 * Throws JWTInvalidError if the token is invalid or malformed.
 *
 * ## RFC 9068 `typ` enforcement (#283) — two-phase, deliberately
 *
 * The `typ` checked here is read from the SIGNATURE-PROTECTED header returned
 * by `verifyWithHeader`, never from an unverified decode: a header member that
 * drives an accept/reject decision must be one the issuer signed, or an
 * attacker simply rewrites it.
 *
 * The two cases are gated differently because only one of them is breaking:
 *
 * - **`typ` present but not `at+jwt`** → ALWAYS rejected. Not a compatibility
 *   risk: no token QAuth issued before #283 carries any `typ` at all, so this
 *   can only fire on a genuinely wrong-typed token — an ID token
 *   ({@link ID_TOKEN_TYP}) being the case that matters, since it is signed with
 *   the same key and verifies against the same JWKS entry.
 * - **`typ` absent** → accepted unless `requireTyp` is set. Turning this on at
 *   the same moment issuance starts stamping `typ` would reject every access
 *   token minted by the previous build that is still inside its lifetime
 *   (`ACCESS_TOKEN_LIFESPAN`, default 900s). Operators flip `requireTyp` on in
 *   a SECOND deploy, at least one access-token lifespan after the first.
 *
 * @param token - JWT token string to verify
 * @param publicKey - the realm's Ed25519 or P-384 public key (#1245)
 * @param options - Verification constraints; `requireTyp` opts into strict
 *   RFC 9068 `typ` enforcement (see above) and defaults to `false`.
 * @returns Promise resolving to decoded JWT payload
 * @throws JWTExpiredError if token has expired
 * @throws JWTInvalidError if token is invalid, or its signed `typ` is not
 *   {@link ACCESS_TOKEN_TYP}
 *
 * @example
 * ```typescript
 * try {
 *   const payload = await verifyAccessToken(token, publicKey);
 *   console.log(payload.sub); // user ID
 * } catch (error) {
 *   if (error instanceof JWTExpiredError) {
 *     // Handle expiration
 *   } else if (error instanceof JWTInvalidError) {
 *     // Handle invalid token
 *   }
 * }
 * ```
 */
/**
 * Assert that a SIGNED protected-header `typ` identifies an RFC 9068 access
 * token (#283).
 *
 * @param signedTyp - The `typ` member of the signature-protected header. MUST
 *   come from a verified header — a value lifted off an unverified decode is
 *   attacker-controlled and asserting on it proves nothing.
 * @param requireTyp - When `true`, an ABSENT `typ` is also rejected. See the
 *   rollout note on {@link verifyAccessToken}.
 * @throws JWTInvalidError when the `typ` is wrong, non-string, or (under
 *   `requireTyp`) missing.
 */
export function assertAccessTokenTyp(
  signedTyp: unknown,
  requireTyp: boolean
): void {
  if (signedTyp === undefined) {
    if (requireTyp) {
      throw new JWTInvalidError(
        'Invalid JWT token: missing typ header (expected at+jwt)'
      );
    }
    return;
  }
  // RFC 9068 §4 lets a verifier accept the `application/` prefix omitted; QAuth
  // only ever issues the bare form, and accepting variants would widen what a
  // wrong-typed token can look like for no benefit. Exact match, no
  // case-folding.
  if (signedTyp !== ACCESS_TOKEN_TYP) {
    throw new JWTInvalidError(
      'Invalid JWT token: not an access token (typ is not at+jwt)'
    );
  }
}

export async function verifyAccessToken(
  token: string,
  publicKey: TokenVerificationKey,
  options: {
    audience?: string | string[];
    issuer?: string;
    requireTyp?: boolean;
    /**
     * The operator's algorithms, which gate an ML-DSA `publicKey` (a plain
     * ML-DSA access token for a resource that asked for one, #1241). A
     * classical key ignores them.
     */
    enabledSignatureAlgorithms?: readonly SignatureAlgorithm[];
  } = {}
): Promise<JWTPayload> {
  let payload: Record<string, unknown>;
  let protectedHeader: Record<string, unknown>;
  try {
    ({ claims: payload, protectedHeader } = await verifyTokenWithKey(
      token,
      publicKey,
      {
        algorithms: [...ACCESS_TOKEN_ALGORITHMS],
        ...(options.enabledSignatureAlgorithms !== undefined
          ? { enabledSignatureAlgorithms: options.enabledSignatureAlgorithms }
          : {}),
        // RFC 9700 / mix-up defence: when the caller supplies the expected
        // issuer, the abstraction asserts the `iss` claim matches and rejects
        // otherwise. The alg stays pinned to EdDSA and ES384 (#1245) so
        // `none`/alg-confusion is impossible; jose refuses either one with a
        // key of the other's type. An ML-DSA key pins its own parameter set
        // (#1241).
        ...(options.issuer !== undefined ? { issuer: options.issuer } : {}),
        ...(options.audience !== undefined
          ? { audience: options.audience }
          : {}),
      }
    ));
  } catch (error) {
    // The crypto abstraction normalizes the backend (jose) failure shape into a
    // backend-neutral `CryptoVerificationError`. Mapping that onto QAuth's JWT
    // domain errors is a server-layer concern, so it stays here — the crypto lib
    // never depends on `@qauth-labs/shared-errors`.
    if (error instanceof CryptoVerificationError) {
      if (error.reason === 'expired') {
        // The backend checks the claims only after the signature, so an
        // expired token was signed by this key. Its `typ` is checked here too,
        // before the expiry is reported: a caller that accepts an expired
        // access token (logout) must not accept an expired ID token or ID-JAG
        // signed by the same key. The header is authenticated by now.
        assertAccessTokenTyp(
          decodeProtectedHeaderUnsafe(token)['typ'],
          options.requireTyp === true
        );
        throw new JWTExpiredError('JWT token has expired');
      }
      // A backend-supplied diagnostic is surfaced verbatim, preserving the
      // previous `Invalid JWT token: <reason>` message for invalid tokens.
      if (error.detail !== undefined) {
        throw new JWTInvalidError(`Invalid JWT token: ${error.detail}`);
      }
    }

    // Fallback for unknown errors
    throw new JWTInvalidError('Invalid JWT token');
  }

  // #283 RFC 9068 §2.1 `typ`. Read from the AUTHENTICATED header above, and
  // asserted BEFORE the claim-shape parse so a wrong-typed token is rejected on
  // `typ` grounds specifically — an ID token happens to also fail the claim
  // schema, and we do not want that coincidence standing in for this control.
  // See the two-phase rollout note in this function's TSDoc for why an ABSENT
  // `typ` is gated on `requireTyp` but a WRONG one never is.
  assertAccessTokenTyp(protectedHeader['typ'], options.requireTyp === true);

  // `jose` verifies the SIGNATURE and the registered temporal/issuer/audience
  // claims only — it does not assert the SHAPE of application claims. Without
  // this step a signed-but-malformed token (e.g. a numeric `sub` or a non-string
  // `email`) would be blindly cast and silently mis-typed downstream. Validate
  // the claim shape at runtime and reject anything that does not match the token
  // claim model before returning typed claims. Runs OUTSIDE the verify try/catch
  // so the malformed-claims error is not re-wrapped with the jose-error message.
  const result = accessTokenClaimsSchema.safeParse(payload);
  if (!result.success) {
    throw new JWTInvalidError('Invalid JWT token: malformed claims');
  }
  const claims = result.data;

  return {
    sub: claims.sub,
    email: claims.email,
    email_verified: claims.email_verified,
    clientId: claims.client_id as string,
    // The name the client declared (#1148): display text, never verified.
    ...(claims.client_name === undefined
      ? {}
      : { clientName: claims.client_name }),
    scope: claims.scope,
    aud: claims.aud,
    // RFC 8693 §4.1: surface any existing `act` chain so a subject token already
    // carrying a delegation can be nested under the new actor. As the token has
    // it, in the order of its members: the schema has checked it, and what it
    // returns has the members it knows first (ADR-014 §3, #1700).
    act: payload['act'] as typeof claims.act,
    // RFC 9449 §6.1: the DPoP key a bound token is confirmed by. A protected
    // resource refuses such a token without a proof under that key.
    ...(claims.cnf === undefined ? {} : { cnf: { jkt: claims.cnf.jkt } }),
    iat: claims.iat,
    exp: claims.exp,
    iss: claims.iss,
    // RFC 7009 revocation: surface the unique token id so the auth-server layer
    // can denylist a specific access token. The lib stays pure — it never
    // consults any revocation store itself.
    jti: claims.jti,
    token_use: claims.token_use,
    // RFC 9068 §2.2.1 (#662): how and when the user signed in, for an
    // operation that asks for a fresh sign-in. `auth_time` back to epoch MS,
    // the unit `SignAccessTokenPayload.authTime` holds.
    ...(claims.auth_time === undefined
      ? {}
      : { authTime: claims.auth_time * 1000 }),
    ...(claims.amr === undefined ? {} : { amr: claims.amr }),
    // The browser session behind an account API token (#663).
    ...(claims.sid === undefined ? {} : { sid: claims.sid }),
    // The Authority Tree the token belongs to (ADR-014 §1, #1679).
    ...(claims.tree_id === undefined ? {} : { treeId: claims.tree_id }),
    // What the person approved the agent for (ADR-014 §5, #1695).
    ...(claims.authorization_details === undefined
      ? {}
      : { authorizationDetails: claims.authorization_details }),
  };
}
