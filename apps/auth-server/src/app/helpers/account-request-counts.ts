import type { JWTPayload } from '@qauth-labs/fastify-plugin-jwt';
import {
  JWTExpiredError,
  JWTInvalidError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import { isOwnTokenOf } from './family-token';
import { realmRateLimitKey } from './realm-rate-limit';
import { tokenRealm } from './realm-url';
import { requestRealm } from './request-realm';

declare module 'fastify' {
  interface FastifyContextConfig {
    /**
     * The route has `rateLimit: false` and a plugin counts its requests, so it
     * answers 429 all the same, and its OpenAPI operation says so.
     */
    countedByPlugin?: boolean;
    /**
     * With {@link countedByPlugin}: a request with a person's own token of the account
     * API is neither counted nor refused. Every other request is, as on a route
     * without it.
     */
    uncountedForPerson?: boolean;
  }
}

/**
 * THE ACCOUNT API'S COUNTS: `RATE_LIMIT_MAX` requests per `RATE_LIMIT_WINDOW`.
 *
 * An account console calls for all of its users from one address, so the
 * general limit, which counts an address, does not apply here
 * ({@link ACCOUNT_ROUTE_CONFIG}). A request counts instead for
 *
 * - **the person, sign-in and client its access token names**, when the token
 *   is one the realm signed and has not expired: each sign-in of each account
 *   has a count of its own at each client, so no other application's token
 *   uses up the console's;
 * - **its address**, when it carries no such token. An address past that count
 *   is refused before its body is read, and a request with a good token is
 *   never refused for it.
 *
 * Only the token's signature, expiry and issuer are read here; the route's
 * guard makes every check, and a revoked token still counts for its sign-in.
 *
 * One route counts no request of the person themself ({@link EMERGENCY_ROUTE_CONFIG}).
 */

/** The configuration of an account route: the plugin counts it, not the general limit. */
export const ACCOUNT_ROUTE_CONFIG = {
  surface: 'api',
  rateLimit: false,
  countedByPlugin: true,
} as const;

/**
 * The configuration of the emergency stop (#1727), which must not wait (ADR-014
 * decision 1, ADR-015 Decision 6): no limit refuses the person, whatever they, or
 * anyone at their address, used up before, and the call uses nothing up. That is for
 * the tokens the route takes: what an agent or another API's client sends there is
 * refused, and counts.
 */
export const EMERGENCY_ROUTE_CONFIG = {
  ...ACCOUNT_ROUTE_CONFIG,
  uncountedForPerson: true,
} as const;

/** The count of the sign-in a verified token names, or the address's when `caller` is absent. */
const callers = new WeakMap<FastifyRequest, string>();

/** The claims of the request's access token, when the realm signed it and it names a subject. */
async function claimsOf(
  request: FastifyRequest
): Promise<JWTPayload | undefined> {
  const { jwtUtils } = request.server;
  const credential = jwtUtils.extractCredentialFromHeader(
    request.headers.authorization
  );
  if (!credential) return undefined;
  try {
    const claims = await jwtUtils.verifyOwnAccessToken(
      tokenRealm(requestRealm(request)),
      credential.token
    );
    return typeof claims.sub === 'string' && claims.sub !== ''
      ? claims
      : undefined;
  } catch (err) {
    if (err instanceof JWTInvalidError || err instanceof JWTExpiredError)
      return undefined;
    throw err;
  }
}

/** Count every request of the account API in `fastify`'s scope, before its body is read. */
export function registerAccountRequestCounts(fastify: FastifyInstance): void {
  // None where no rate limiter is registered (RATE_LIMIT_ENABLED=false).
  if (typeof fastify.createRateLimit !== 'function') return;
  /** The sign-in a verified token names, or the realm and the address. */
  function accountCallerRateLimitKey(request: FastifyRequest): string {
    const caller = callers.get(request);
    return caller === undefined
      ? `account:address:${realmRateLimitKey(request)}`
      : `account:sign-in:${caller}`;
  }
  const counted = fastify.createRateLimit({
    max: env.RATE_LIMIT_MAX,
    timeWindow: env.RATE_LIMIT_WINDOW * 1000,
    keyGenerator: accountCallerRateLimitKey,
  });

  fastify.addHook(
    'onRequest',
    async (request: FastifyRequest, reply: FastifyReply) => {
      // A route with a limit of its own (the realm's texts) counts there.
      const { rateLimit, uncountedForPerson } = request.routeOptions.config;
      if (rateLimit !== false) return;
      const claims = await claimsOf(request);
      if (claims !== undefined) {
        if (
          uncountedForPerson === true &&
          (await isOwnTokenOf('account', claims))
        )
          return;
        callers.set(
          request,
          `${requestRealm(request).id}:${claims.sub}:${claims.sid ?? ''}:${claims.clientId}`
        );
      }
      const count = await counted(request);
      if (count.isAllowed) return;
      reply
        .header('x-ratelimit-limit', String(count.max))
        .header('x-ratelimit-remaining', String(count.remaining))
        .header('x-ratelimit-reset', String(count.ttlInSeconds));
      if (!count.isExceeded) return;
      reply.header('retry-after', String(count.ttlInSeconds));
      throw new TooManyRequestsError();
    }
  );
}
