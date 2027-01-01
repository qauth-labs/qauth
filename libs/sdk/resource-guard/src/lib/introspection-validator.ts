/**
 * Token validation via RFC 7662 introspection against the QAuth AS.
 *
 * Used when tokens are opaque, or when the RS must honour near-real-time
 * revocation rather than rely on a token's `exp`. RFC 7662 requires the
 * introspection caller to authenticate; QAuth accepts `client_secret_basic`
 * and `client_secret_post`. We use Basic auth.
 *
 * QAuth contract (auth-server introspect route): returns
 * `{ active, sub, client_id, exp, iat, iss, aud, scope, token_type }`, plus
 * `cnf` with `token_type: DPoP` for a DPoP-bound token, the token's `act` and
 * its place in the tree for a token of an Authority Tree, and
 * `{ active: false }` for invalid / cross-audience tokens. The AS itself
 * already enforces audience-authoritative introspection; `resource-guard`
 * additionally re-checks `aud` locally so the no-passthrough guarantee does
 * not depend solely on AS-side configuration.
 */

import type {
  FetchLike,
  IntrospectionClientCredentials,
  ResourceGuardLogger,
  ValidatedToken,
} from '../types.js';
import { checkedActors, DEFAULT_DELEGATION_POLICY } from './act-chain.js';
import {
  IntrospectionError,
  InvalidTokenError,
  ResourceGuardConfigError,
} from './errors.js';
import {
  INTROSPECTION_CACHE_MAX_AGE_MS,
  type IntrospectionAnswer,
  IntrospectionAnswerCache,
  introspectionCacheKey,
  verifiedTokenCacheKey,
} from './introspection-cache.js';
import type { TokenClaims } from './jwt-validator.js';
import { warnOfPlainHttp } from './plain-http.js';
import { parseScopes } from './scope.js';
import { refuseNonBearerToken } from './sender-constraint.js';

/**
 * How long an introspection call may take, the response body included, in
 * milliseconds: as long as a JWKS fetch may (`jwks-cache.ts`). A stalled AS
 * fails the request with an {@link IntrospectionError} rather than holding it.
 */
export const INTROSPECTION_TIMEOUT_MS = 5_000;

function isTimeout(error: unknown): boolean {
  return error instanceof Error && error.name === 'TimeoutError';
}

export interface IntrospectionValidatorOptions {
  /** Full URL of the AS introspection endpoint. */
  endpoint: string;
  /** Resource identifier that MUST appear in the token's `aud`. */
  audience: string;
  /** Confidential client credentials (RFC 7662 requires client auth). */
  client: IntrospectionClientCredentials;
  /** Injectable fetch. Defaults to the global `fetch`. */
  fetch?: FetchLike;
  /**
   * How long an answer is kept for its token, in ms (#750): at most
   * {@link INTROSPECTION_CACHE_MAX_AGE_MS} (60 seconds, QAuth's rule), which
   * is the default, and never past the `exp` an active answer reports. `0`
   * keeps nothing: every call asks the AS.
   */
  cacheMaxAgeMs?: number;
  /**
   * Say that plain `http` is intended for
   * {@link IntrospectionValidatorOptions.endpoint}, as on a private container
   * network, where whoever can listen reads the access tokens and the client
   * secret. Defaults to `false`: {@link IntrospectionValidator} then works with
   * such an address and logs one warning for it when it is made. `https`, and
   * `http` on `localhost`, `127.0.0.1` or `[::1]`, never warn.
   */
  dangerouslyAllowPlainHttp?: boolean;
  /** Where {@link IntrospectionValidator} logs that warning. Defaults to `console`. */
  logger?: ResourceGuardLogger;
}

/**
 * The cache age `value` names, checked against QAuth's rule: a whole number
 * of milliseconds from 0 to {@link INTROSPECTION_CACHE_MAX_AGE_MS}, the
 * default when unset. `name` is the option's name in the error.
 *
 * @throws {ResourceGuardConfigError} for any other value.
 */
export function resolveIntrospectionCacheMaxAge(
  value: number | undefined,
  name: string
): number {
  const maxAgeMs = value ?? INTROSPECTION_CACHE_MAX_AGE_MS;
  if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0) {
    throw new ResourceGuardConfigError(
      `\`${name}\` must be a whole number of milliseconds, 0 to keep nothing`
    );
  }
  if (maxAgeMs > INTROSPECTION_CACHE_MAX_AGE_MS) {
    throw new ResourceGuardConfigError(
      `\`${name}\` is ${maxAgeMs}, above the ${INTROSPECTION_CACHE_MAX_AGE_MS} ms (60 seconds) ` +
        `an introspection answer may be kept: a token revoked at the authorization server would ` +
        `keep being accepted for that long`
    );
  }
  return maxAgeMs;
}

/** Shape of the RFC 7662 introspection response QAuth returns. */
interface IntrospectionResponse {
  active: boolean;
  sub?: string;
  client_id?: string;
  exp?: number;
  iat?: number;
  iss?: string;
  aud?: string | string[];
  scope?: string;
  /** Read as untrusted: another AS may send any JSON value here. */
  token_type?: unknown;
  /** Confirmation claim of a sender-constrained token (RFC 7800, RFC 9449 §6.2). */
  cnf?: unknown;
}

function audienceList(aud: string | string[] | undefined): string[] {
  if (aud == null) {
    return [];
  }
  return Array.isArray(aud) ? aud : [aud];
}

/**
 * The introspection calls, the answers kept and their reading, without the
 * checks of the token's binding and delegation chain, which depend on how it
 * was presented and on the resource's policy. Internal:
 * {@link IntrospectionValidator} is its public face, and `ResourceGuard`
 * applies its own `dpop` and delegation policy to the claims.
 */
export class TokenIntrospection {
  private readonly endpoint: string;
  private readonly audience: string;
  private readonly authorization: string;
  private readonly fetchImpl: FetchLike;
  /** Answers kept per token; `undefined` when `cacheMaxAgeMs` is 0. */
  private readonly cache: IntrospectionAnswerCache | undefined;

  constructor(options: IntrospectionValidatorOptions) {
    this.endpoint = options.endpoint;
    this.audience = options.audience;
    // `btoa` is a standard global in every modern runtime (Node 16+, Deno,
    // Bun, Cloudflare Workers) — unlike the Node-only `Buffer` — so the
    // framework-agnostic core stays portable. Client credentials are ASCII, so
    // `btoa`'s latin1-only limitation does not apply here.
    const basic = btoa(
      `${options.client.clientId}:${options.client.clientSecret}`
    );
    this.authorization = `Basic ${basic}`;
    this.fetchImpl =
      options.fetch ?? (globalThis.fetch as unknown as FetchLike);
    const maxAgeMs = resolveIntrospectionCacheMaxAge(
      options.cacheMaxAgeMs,
      'cacheMaxAgeMs'
    );
    this.cache =
      maxAgeMs > 0 ? new IntrospectionAnswerCache({ maxAgeMs }) : undefined;
  }

  /**
   * Introspect a token and, if active and audience-bound, return normalised
   * claims, its `cnf`, `token_type` and `act` unread in `raw`.
   *
   * @param verified - Whether the caller has verified the token's signature
   *   itself: its answer is then kept for the token however its signature is
   *   written. Never set it for a token nobody checked.
   * @throws {InvalidTokenError} when the AS says the token is inactive, or
   *   bound to a different audience.
   * @throws {IntrospectionError} when the call fails: see
   *   {@link IntrospectionValidator.validate}.
   */
  async claims(token: string, verified = false): Promise<TokenClaims> {
    const cache = this.cache;
    if (cache === undefined) {
      return this.verdict(await this.introspect(token));
    }
    const key = await this.cacheKey(token, verified);
    const answer =
      cache.get(key) ??
      (await cache.answerOnce(key, () => this.introspect(token)));
    // A copy: the kept answer is read again by every later request.
    return this.verdict(structuredClone(answer));
  }

  /**
   * Forget the answer kept for `token`, so the next {@link validate} asks the
   * AS again. Does nothing when no answer is kept. `verified` as the
   * {@link claims} call that kept it had it.
   */
  async forget(token: string, verified = false): Promise<void> {
    if (this.cache === undefined) {
      return;
    }
    this.cache.forget(await this.cacheKey(token, verified));
  }

  private cacheKey(token: string, verified: boolean): Promise<string> {
    return verified
      ? verifiedTokenCacheKey(token)
      : introspectionCacheKey(token);
  }

  /**
   * Ask the AS about `token`: its answer, unread.
   *
   * @throws {IntrospectionError} when the call fails: see {@link validate}.
   */
  private async introspect(token: string): Promise<IntrospectionAnswer> {
    // One deadline for the request and the body read alike.
    const signal = AbortSignal.timeout(INTROSPECTION_TIMEOUT_MS);
    let response: Awaited<ReturnType<FetchLike>>;
    try {
      response = await this.fetchImpl(this.endpoint, {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          accept: 'application/json',
          authorization: this.authorization,
        },
        // RFC 7662 §2.1 — `token` (and optional hint) in the form body.
        body: new URLSearchParams({
          token,
          token_type_hint: 'access_token',
        }).toString(),
        signal,
        // Followed, a 307 or 308 would repeat the token at an address no
        // operator set, and any redirect's answer would count as the AS's.
        redirect: 'manual',
      });
    } catch (err) {
      // Network / transport failure: the AS could not be reached. This is an
      // RS-side operational fault, not an invalid token — surface as 5xx.
      if (isTimeout(err)) {
        throw new IntrospectionError('introspection request timed out');
      }
      // The message may reach the client (Fastify answers with it), and the
      // platform's error can quote the address with its user information, so
      // that error is the cause and not part of the message.
      throw new IntrospectionError('introspection endpoint unreachable', {
        cause: err,
      });
    }

    if (!response.ok) {
      // A non-2xx from the introspection endpoint means OUR request was
      // rejected — typically a 401 because this RS's introspection client
      // credentials are misconfigured, or a 5xx from the AS. A redirect is one
      // too; `ok` covers it where a runtime reports it with status 0. Each is
      // an operational fault on the server side, NOT a verdict that the
      // bearer's token is invalid. Do not collapse it into 401 invalid_token.
      throw new IntrospectionError(
        `introspection request failed with status ${response.status}`
      );
    }

    let body: unknown;
    try {
      body = await response.json();
    } catch (err) {
      // A 2xx with an unparseable body is a broken/misbehaving AS — again an
      // operational fault rather than an invalid token.
      throw new IntrospectionError(
        isTimeout(err)
          ? 'introspection request timed out'
          : 'malformed introspection response'
      );
    }
    // RFC 7662 §2.2: the answer is a JSON object. Anything else is no answer,
    // and is not kept.
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      throw new IntrospectionError('malformed introspection response');
    }
    return body as IntrospectionAnswer;
  }

  /** What an answer says of its token, read afresh for every request. */
  private verdict(answer: IntrospectionAnswer): TokenClaims {
    const body = answer as unknown as IntrospectionResponse;
    if (!body.active) {
      throw new InvalidTokenError('token is not active');
    }

    // Defence-in-depth no-passthrough check: even though the AS only returns
    // active=true to an audience-authoritative introspection client, re-verify
    // the binding locally (RFC 8707) so a misconfigured AS client cannot widen
    // what this RS will accept.
    const auds = audienceList(body.aud);
    if (!auds.includes(this.audience)) {
      throw new InvalidTokenError(
        'token audience does not match this resource'
      );
    }

    return {
      sub: body.sub,
      clientId: body.client_id,
      scopes: parseScopes(body.scope),
      audience: auds,
      issuer: body.iss,
      expiresAt: body.exp,
      issuedAt: body.iat,
      raw: body as unknown as Record<string, unknown>,
      // The AS's verdict alone: the guard checks the detached post-quantum
      // signature this body may carry itself (#741).
      pqcVerified: false,
    };
  }
}

/**
 * Reusable RFC 7662 introspection validator. It keeps each answer for its
 * token, by hash, for up to 60 seconds and never past the token's `exp`
 * (`cacheMaxAgeMs`, #750), so a token presented again within that time is
 * answered without a call to the AS.
 */
export class IntrospectionValidator {
  private readonly introspection: TokenIntrospection;

  constructor(options: IntrospectionValidatorOptions) {
    this.introspection = new TokenIntrospection(options);
    warnOfPlainHttp({ endpoint: options.endpoint }, options);
  }

  /**
   * Introspect a token and, if active and audience-bound, return normalised
   * claims.
   *
   * Two error classes, deliberately distinct (RFC 6750 §3.1 semantics):
   *
   * @throws {InvalidTokenError} when the AS authoritatively says the *token* is
   * unusable — inactive (revoked/expired/unknown) or bound to a different
   * audience — or reports it as anything but a plain bearer token (a
   * `token_type` that is present and not `Bearer`, or a `cnf` member): a
   * sender-constrained token needs a proof this validator does not check
   * (`ResourceGuard` with `dpop` does). Also when the answer's delegation
   * chain (`act`) is over four actors or has a link that names no actor.
   * Maps to a 401 `invalid_token` Bearer challenge.
   * @throws {IntrospectionError} when the *introspection call itself* fails for
   * a reason that is not the token's fault — the AS is unreachable, returns a
   * non-2xx (e.g. THIS RS's introspection credentials are misconfigured → 401
   * from the AS to *us*, or a redirect, which is not followed), or sends a
   * malformed body. This is an operational / server-side fault and must
   * surface as a 5xx, not a 401 that wrongly blames the client's token and can
   * trigger pointless refresh loops.
   *
   * Reasons are short and non-sensitive; the token is never echoed.
   */
  async validate(token: string): Promise<ValidatedToken> {
    const claims = await this.introspection.claims(token);
    // RFC 9449 §6.2 / §7.2: QAuth reports a DPoP-bound token with
    // `token_type: DPoP` and its `cnf`. Such a token needs a proof of
    // possession, which this validator does not check, so it is refused
    // rather than accepted as a plain bearer. Either signal alone is enough.
    // `token_type` is an allow-list: absent or `Bearer` only, so a bound type
    // another AS names differently is refused too.
    refuseNonBearerToken(claims.raw['cnf'], claims.raw['token_type']);
    return {
      ...claims,
      actors: checkedActors(claims.raw['act'], DEFAULT_DELEGATION_POLICY),
    };
  }

  /**
   * Forget the answer kept for `token`, so the next {@link validate} asks the
   * AS again. Does nothing when no answer is kept.
   */
  forget(token: string): Promise<void> {
    return this.introspection.forget(token);
  }
}
