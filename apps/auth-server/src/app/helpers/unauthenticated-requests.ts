import { TooManyRequestsError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { isSelfRegisteredClient } from './admin-audience';
import type { OAuthClientLike } from './client-auth';
import {
  firstPartyBackendPeers,
  isFirstPartyBackendPeer,
} from './first-party-peer-rate-limit';
import { realmRateLimitKey } from './realm-rate-limit';

/**
 * THE COUNTS OF `/oauth/token` AND `/oauth/revoke` PER ADDRESS.
 *
 * A backend redeems, refreshes and revokes for all of its users from one
 * address. So the narrow limit of each route (`TOKEN_RATE_LIMIT`,
 * `INTROSPECT_RATE_LIMIT`) counts the requests of an address that prove no
 * client of the operator's, and a request whose client proved its credential
 * counts only under the route's wide limit,
 * {@link AUTHENTICATED_REQUESTS_PER_WINDOW}.
 *
 * Counted under the narrow limit: a body that is refused, a client that is not
 * authenticated, a public client, which proves nothing but its `client_id`,
 * and a client that registered itself, which anyone may do. An address past it
 * is refused before its body is read, and again before a credential is checked.
 * What presents no credential, or names a client by its metadata document, is
 * counted before the client is looked up. Secrets already being checked when
 * the limit is reached still complete; the wide limit bounds them.
 *
 * A backend listed in `FIRST_PARTY_BACKEND_PEERS` has a cap of its own
 * (`withFirstPartyBackendPeerCap`) and is not counted here.
 */

/**
 * The requests one address may make at each route in a window, whoever makes
 * them; the narrow limit where that is higher.
 */
export const AUTHENTICATED_REQUESTS_PER_WINDOW = 600;

/** The narrow limit of a route. */
export interface UnauthenticatedRequestLimit {
  /** The route's name in the bucket's key. */
  readonly route: string;
  readonly max: (request: FastifyRequest) => number;
  /** The window, in milliseconds. */
  readonly timeWindow: number;
}

/** The narrow count of one route. */
export interface UnauthenticatedRequests {
  /** `onRequest`: refuse (429) an address past the limit. */
  admit(request: FastifyRequest, reply: FastifyReply): Promise<void>;
  /**
   * Before the credential of `client` is checked: refuse an address past the
   * limit, and count the request already when the client registered itself.
   */
  beforeCredentialCheck(
    request: FastifyRequest,
    reply: FastifyReply,
    client: OAuthClientLike
  ): Promise<void>;
  /** The request authenticated as `client`: count it unless the client proved a credential. */
  authenticated(
    request: FastifyRequest,
    reply: FastifyReply,
    client: OAuthClientLike
  ): Promise<void>;
  /** Count the request, whose caller is no authenticated client, and refuse it past the limit. */
  count(request: FastifyRequest, reply: FastifyReply): Promise<void>;
  /** Never count the request: the server could not say who sent it. */
  leaveOut(request: FastifyRequest): void;
  /**
   * `onError`: count a request refused before its client authenticated. A
   * fault or a shed check of the server's (5xx) and another limit's 429 say
   * nothing of the caller, and are not counted. Nor is a body over the size
   * limit: a backend passes on what its visitors send, and one of them could
   * use up its count. The wide limit holds those.
   */
  refused(request: FastifyRequest, error: unknown): Promise<void>;
}

/** The wide limit of a route whose narrow limit is `max`. */
export function authenticatedRequestMax(max: number): number {
  return Math.max(max, AUTHENTICATED_REQUESTS_PER_WINDOW);
}

/** Whether `error` refuses what the caller sent, or its sender never completed the body. */
export function refusesCaller(
  request: FastifyRequest,
  error: unknown
): boolean {
  if (!request.raw.complete && request.raw.destroyed) return true;
  const status = (error as { statusCode?: unknown } | null | undefined)
    ?.statusCode;
  return (
    typeof status === 'number' &&
    status >= 400 &&
    status < 500 &&
    status !== 429
  );
}

/** Whether `client` proved a credential an operator or a developer gave it. */
function provedCredential(client: OAuthClientLike): boolean {
  return (
    client.tokenEndpointAuthMethod !== 'none' && !isSelfRegisteredClient(client)
  );
}

/** The narrow count of a route. It counts nothing where rate limiting is off. */
export function createUnauthenticatedRequests(
  fastify: FastifyInstance,
  limit: UnauthenticatedRequestLimit
): UnauthenticatedRequests {
  const peers = firstPartyBackendPeers();
  /** The realm and the address, under a prefix of the route's own. */
  function unauthenticatedRateLimitKey(request: FastifyRequest): string {
    return `${limit.route}:unauthenticated:${realmRateLimitKey(request)}`;
  }
  // None where no rate limiter is registered (RATE_LIMIT_ENABLED=false).
  const byAddress =
    typeof fastify.createRateLimit === 'function'
      ? fastify.createRateLimit({
          max: (request: FastifyRequest) => limit.max(request),
          timeWindow: limit.timeWindow,
          keyGenerator: unauthenticatedRateLimitKey,
        })
      : undefined;
  /** The requests counted, or that are not to be. */
  const settled = new WeakSet<FastifyRequest>();

  /** Tell the caller the limit it is under, as the route's own limit does. */
  function describe(
    reply: FastifyReply,
    count: { max: number; remaining: number; ttlInSeconds: number }
  ): void {
    reply
      .header('x-ratelimit-limit', String(count.max))
      .header('x-ratelimit-remaining', String(count.remaining))
      .header('x-ratelimit-reset', String(count.ttlInSeconds));
  }

  function refuse(
    request: FastifyRequest,
    reply: FastifyReply,
    ttlInSeconds: number
  ): never {
    settled.add(request);
    reply.header('retry-after', String(ttlInSeconds));
    throw new TooManyRequestsError();
  }

  async function count(
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> {
    if (byAddress === undefined || settled.has(request)) return;
    settled.add(request);
    if (isFirstPartyBackendPeer(request, peers)) return;
    const counted = await byAddress(request);
    if (counted.isAllowed) return;
    describe(reply, counted);
    if (counted.isExceeded) refuse(request, reply, counted.ttlInSeconds);
  }

  async function admit(
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> {
    if (byAddress === undefined || isFirstPartyBackendPeer(request, peers))
      return;
    const read = await byAddress(request, { increment: false });
    if (read.isAllowed || read.remaining > 0) return;
    describe(reply, read);
    refuse(request, reply, read.ttlInSeconds);
  }

  return {
    admit,

    async beforeCredentialCheck(request, reply, client) {
      if (isSelfRegisteredClient(client)) await count(request, reply);
      else await admit(request, reply);
    },

    async authenticated(request, reply, client) {
      if (provedCredential(client)) settled.add(request);
      else await count(request, reply);
    },

    count,

    leaveOut(request) {
      settled.add(request);
    },

    async refused(request, error) {
      if (byAddress === undefined || settled.has(request)) return;
      if (!refusesCaller(request, error)) return;
      if ((error as { statusCode?: unknown }).statusCode === 413) return;
      settled.add(request);
      if (isFirstPartyBackendPeer(request, peers)) return;
      try {
        await byAddress(request);
      } catch (err) {
        request.log.error({ err }, 'Could not count a refused request');
      }
    },
  };
}
