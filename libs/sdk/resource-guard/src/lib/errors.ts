/**
 * Error model for `resource-guard`.
 *
 * These map directly to the Bearer-token error responses defined by
 * RFC 6750 §3.1 and refined by the MCP Authorization profile (2026-07-28):
 *
 * - `MissingTokenError`      → 401, no `error` code (RFC 6750: a bare
 *   `WWW-Authenticate: Bearer` challenge when no credentials were sent).
 * - `InvalidTokenError`      → 401, `error="invalid_token"` (malformed,
 *   expired, bad signature, wrong issuer, or wrong audience).
 * - `InsufficientScopeError` → 403, `error="insufficient_scope"` with the
 *   set of scopes that would satisfy the request (step-up challenge).
 * - `DpopProofError`         → 401, `error="invalid_dpop_proof"` or
 *   `error="use_dpop_nonce"` under the `DPoP` scheme (RFC 9449 §7.1, §9).
 *
 * The classes are intentionally self-contained (no dependency on the QAuth
 * AS error model) so the SDK stays portable for external MCP-server authors.
 */

/**
 * The `error` parameter of the challenge an error produces: the RFC 6750 §3.1
 * codes, and the two RFC 9449 adds for the `DPoP` scheme (§7.1, §9, #667).
 */
export type BearerErrorCode =
  | 'invalid_token'
  | 'insufficient_scope'
  | 'invalid_dpop_proof'
  | 'use_dpop_nonce';

/** Base class for all guard rejections that should surface a Bearer challenge. */
export abstract class ResourceGuardError extends Error {
  /** HTTP status the RS should return. */
  abstract readonly statusCode: 401 | 403;
  /**
   * RFC 6750 `error` parameter for the `WWW-Authenticate` header, or
   * `undefined` for a credential-absent challenge (no `error` per §3.1).
   */
  abstract readonly bearerError?: BearerErrorCode;
  /**
   * The authorization scheme the request presented its token under, whose
   * challenge carries this error's code: `DPoP` for a token sent under the
   * `DPoP` scheme (RFC 9449 §7.1, #667), `Bearer` otherwise. A
   * {@link MissingTokenError} has `Bearer`: its challenge lists every scheme
   * the guard accepts.
   */
  readonly scheme: 'Bearer' | 'DPoP';

  protected constructor(message: string, scheme: 'Bearer' | 'DPoP' = 'Bearer') {
    super(message);
    this.scheme = scheme;
    this.name = new.target.name;
    Object.setPrototypeOf(this, new.target.prototype);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, new.target);
    }
  }
}

/**
 * No bearer credentials were presented. RFC 6750 §3: respond 401 with a bare
 * `WWW-Authenticate: Bearer` challenge (no `error` code), pointing the client
 * at the resource metadata so it can discover the AS and authenticate.
 *
 * The error carries the scopes the attempted route requires so the challenge
 * can advertise them (#284). MCP Authorization 2026-07-28 ("Scope Selection
 * Strategy") says the RS SHOULD do this, letting a client authorize correctly
 * on its first attempt instead of fetching the PRM document and guessing.
 */
export class MissingTokenError extends ResourceGuardError {
  readonly statusCode = 401 as const;
  readonly bearerError = undefined;
  /**
   * Scopes for the `scope` challenge parameter. From `ResourceGuard`, those
   * the attempted operation requires (guard defaults + any per-route
   * step-up), or, when the call names no per-operation scopes, every scope
   * the resource supports (`scopesSupported`, which defaults to the guard's
   * defaults). Empty when there are none — the challenge then omits `scope`
   * entirely rather than emitting a meaningless `scope=""`.
   */
  readonly requiredScopes: string[];

  constructor(
    requiredScopes: string[] = [],
    message = 'No bearer token presented'
  ) {
    super(message);
    this.requiredScopes = requiredScopes;
  }
}

/**
 * The presented token is unusable: malformed, expired, bad signature, wrong
 * issuer, or — critically for no-passthrough — not audience-bound to this
 * resource (RFC 8707). RFC 6750 §3.1: 401 `error="invalid_token"`.
 *
 * The human-readable `reason` is suitable for the optional
 * `error_description` challenge parameter and for logs; it must never echo
 * the token itself.
 */
export class InvalidTokenError extends ResourceGuardError {
  readonly statusCode = 401 as const;
  readonly bearerError = 'invalid_token' as const;
  /** Short reason for `error_description` / structured logs. */
  readonly reason: string;
  /**
   * True when local verification failed because the AS key set could not be
   * fetched or parsed (timeout, network error, non-2xx, malformed JWKS), i.e.
   * no verdict on the token itself was reached.
   */
  readonly jwksUnavailable: boolean;

  /**
   * @param options.scheme `DPoP` when the token was presented under the `DPoP`
   *   scheme, so the challenge is a `DPoP` one (RFC 9449 §7.1).
   */
  constructor(
    reason: string,
    options: { jwksUnavailable?: boolean; scheme?: 'Bearer' | 'DPoP' } = {}
  ) {
    super(`Invalid bearer token: ${reason}`, options.scheme);
    this.reason = reason;
    this.jwksUnavailable = options.jwksUnavailable === true;
  }
}

/**
 * The token is valid but lacks one or more required scopes. RFC 6750 §3.1:
 * 403 `error="insufficient_scope"`, advertising the scopes that would satisfy
 * the request — the MCP 2026-07-28 incremental-consent step-up signal.
 */
export class InsufficientScopeError extends ResourceGuardError {
  readonly statusCode = 403 as const;
  readonly bearerError = 'insufficient_scope' as const;
  /** Full set of scopes the request requires (for the `scope` challenge param). */
  readonly requiredScopes: string[];
  /** Subset of {@link requiredScopes} the token did not satisfy. */
  readonly missingScopes: string[];

  /**
   * @param options.scheme `DPoP` for a DPoP-bound token, presented under the
   *   `DPoP` scheme, so the step-up challenge is a `DPoP` one (RFC 9449 §7.1).
   */
  constructor(
    requiredScopes: string[],
    missingScopes: string[],
    options: { scheme?: 'Bearer' | 'DPoP' } = {}
  ) {
    super(
      `Insufficient scope; missing: ${missingScopes.join(' ')}`,
      options.scheme
    );
    this.requiredScopes = requiredScopes;
    this.missingScopes = missingScopes;
  }
}

/**
 * Why a DPoP proof was refused (RFC 9449 §4.3, #667). The reason is for the
 * host: logs, metrics and tests. The response carries the error code alone
 * ({@link DpopProofError.bearerError}), since telling a caller which check
 * failed would help it tune a forged proof.
 *
 * - `missing-proof` — the request has no `DPoP` header, or an empty one.
 * - `multiple-proofs` — more than one `DPoP` header (§4.3 step 1), including
 *   two values a proxy or Node joined with a comma.
 * - `malformed` — not one compact JWS, too long, a header or payload that is
 *   not a JSON object, or a `crit` or `b64` header (§4.3 step 2).
 * - `typ` — the `typ` header is not exactly `dpop+jwt` (§4.3 step 4).
 * - `alg` — `none`, a MAC algorithm, an unknown name, or an algorithm the
 *   guard does not allow (§4.3 step 5).
 * - `jwk` — no `jwk` header, or one that is not a public key of the type `alg`
 *   needs: a member missing or not in canonical base64url, or an RSA key under
 *   2048 or over 4096 bits.
 * - `private-key` — the `jwk` header carries private key members, or is a
 *   symmetric key (§4.3 step 7).
 * - `signature` — the signature does not verify under the `jwk` (§4.3 step 6).
 * - `claims-not-allowed` — the proof carries `sub`, `cnf` or `events`, the
 *   claims of the other JWT types a DPoP key signs (ADR-014 §4).
 * - `jti` — `jti` is missing, empty or longer than 256 characters (§4.2).
 * - `htm` — `htm` is missing or is not the request's method (§4.3 step 8).
 * - `htu` — `htu` is missing or is not the request's URL, ignoring query and
 *   fragment (§4.3 step 9); or the request's own target has a dot segment or
 *   a backslash, or is not in origin form, so it cannot be compared.
 * - `iat` — `iat` is missing, not a number, or more than 60 seconds from the
 *   guard's clock (§4.3 step 11, §11.1).
 * - `ath` — an access token was presented and `ath` is missing or is not its
 *   hash (§4.3 step 12).
 * - `key-mismatch` — the key is not the one the access token is bound to
 *   (`cnf.jkt`, §4.3 step 12, §6).
 * - `nonce-required` — the guard requires a server-provided nonce and the
 *   proof has none (§9, §11.3).
 * - `nonce-invalid` — the proof's nonce is not one the guard accepts (§9).
 * - `replayed` — the proof's `jti` was already used by the same key within
 *   the window (§11.1).
 * - `replay-store-unavailable` — the replay store failed, was full, or did
 *   not answer within 250 ms, so a replay cannot be ruled out.
 * - `nonce-source-unavailable` — the guard requires a nonce, and its nonce
 *   source failed, did not answer within 250 ms, or handed out a value that
 *   is not a nonce.
 */
export type DpopRejectionReason =
  | 'missing-proof'
  | 'multiple-proofs'
  | 'malformed'
  | 'typ'
  | 'alg'
  | 'jwk'
  | 'private-key'
  | 'signature'
  | 'claims-not-allowed'
  | 'jti'
  | 'htm'
  | 'htu'
  | 'iat'
  | 'ath'
  | 'key-mismatch'
  | 'nonce-required'
  | 'nonce-invalid'
  | 'replayed'
  | 'replay-store-unavailable'
  | 'nonce-source-unavailable';

/** The reasons answered with `use_dpop_nonce`. */
const NONCE_REASONS: ReadonlySet<DpopRejectionReason> = new Set([
  'nonce-required',
  'nonce-invalid',
]);

/**
 * The request's DPoP proof was refused (RFC 9449 §4.3, #667): 401 with a
 * `DPoP` challenge whose `error` is `invalid_dpop_proof`, or `use_dpop_nonce`
 * when the proof lacks the nonce the guard requires (§9). With
 * `use_dpop_nonce`, {@link nonce} holds the value for the response's
 * `DPoP-Nonce` header, which the client puts in the proof of its retry.
 *
 * The message is fixed text, sent as the challenge's `error_description`: it
 * names no value from the request, never the proof or the token, and not
 * which check failed ({@link reason} does, for the host).
 */
export class DpopProofError extends ResourceGuardError {
  readonly statusCode = 401 as const;
  readonly bearerError: 'invalid_dpop_proof' | 'use_dpop_nonce';
  /** Why the proof was refused, for the host's logs; never sent to the client. */
  readonly reason: DpopRejectionReason;
  /** A fresh nonce for the `DPoP-Nonce` header; set only with `use_dpop_nonce`. */
  readonly nonce: string | undefined;

  constructor(reason: DpopRejectionReason, nonce?: string) {
    const code = NONCE_REASONS.has(reason)
      ? 'use_dpop_nonce'
      : 'invalid_dpop_proof';
    super(
      code === 'use_dpop_nonce'
        ? 'Resource server requires nonce in DPoP proof'
        : 'Invalid DPoP proof',
      'DPoP'
    );
    this.bearerError = code;
    this.reason = reason;
    this.nonce = code === 'use_dpop_nonce' ? nonce : undefined;
  }
}

/**
 * Configuration error raised at setup time (e.g. introspection mode without
 * client credentials). Not a Bearer challenge — it is a programming error in
 * the host application and should surface as a 500 / startup failure.
 */
export class ResourceGuardConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ResourceGuardConfigError';
    Object.setPrototypeOf(this, ResourceGuardConfigError.prototype);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, ResourceGuardConfigError);
    }
  }
}

/**
 * An operational failure while validating a token *that is not the token's
 * fault*: the authorization server was unreachable, returned a non-2xx (e.g.
 * because THIS resource server's introspection credentials are misconfigured),
 * or sent a malformed response. It covers the introspection call and the
 * reference endpoint of a hybrid token's post-quantum signature alike
 * (ADR-022 §4): a `404` from that endpoint is a missing signature, an
 * {@link InvalidTokenError}; a `5xx`, a timeout or an endpoint that cannot be
 * reached is this error.
 *
 * Crucially this is **not** an {@link ResourceGuardError}, so it does not produce a
 * 401 `invalid_token` Bearer challenge. Blaming the client's token for an
 * RS/AS-side fault is wrong HTTP semantics (RFC 6750 §3.1) and can drive
 * clients into futile token-refresh loops (OWASP A10, mishandling exceptional
 * conditions). It propagates to the host's error handler and should surface as
 * a 5xx so operators see — and clients are told — that the failure is
 * server-side, not a bad credential. It carries `statusCode` 503, the status
 * ADR-022 §4 gives an outage of the authorization server, which Fastify's
 * error handler answers with.
 *
 * The message is short and non-sensitive; the token is never echoed.
 */
export class IntrospectionError extends Error {
  /** `503 Service Unavailable`: the authorization server, not the token, failed. */
  readonly statusCode = 503;

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'IntrospectionError';
    Object.setPrototypeOf(this, IntrospectionError.prototype);
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, IntrospectionError);
    }
  }
}
