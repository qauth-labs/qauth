import {
  TemporarilyUnavailableError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { REPLAY_STORE_RETRY_AFTER_SECONDS } from './client-assertion';
import type { ShownToken } from './credential-caller';
import { realmRateLimitKey } from './realm-rate-limit';
import { requestRealm } from './request-realm';

/**
 * THE LIMITS OF THE CREDENTIAL SERVICE (ADR-015 Decision 6, #1716), for each realm:
 * one by address, before anything of the request is read, and one by client and tree,
 * once the token and its proof are checked and before anything is recorded. So nobody
 * fills the record faster than that.
 *
 * Both fail closed. While the store that counts does not answer, the caller is told to
 * try again (`503`): it runs unattended, and reads another answer as final.
 */

const MINUTE_MS = 60_000;

/** How many requests an address of one realm may make in a minute, whoever makes them. */
export const CREDENTIAL_ADDRESS_LIMIT = 120;

/** How many requests the nodes of one client in one tree may make in a minute. */
export const CREDENTIAL_CLIENT_AND_TREE_LIMIT = 60;

/** Count one request; past the limit it is refused, and nothing else happens. */
type Count<Of extends readonly unknown[]> = (
  request: FastifyRequest,
  reply: FastifyReply,
  ...of: Of
) => Promise<void>;

export interface CredentialLimits {
  readonly byAddress: Count<[]>;
  readonly byClientAndTree: Count<[token: ShownToken]>;
}

/** Whose token each request showed, for {@link credentialHolderRateLimitKey}. */
const shownTokens = new WeakMap<FastifyRequest, ShownToken>();

/** Counts an address of the realm, whoever calls from it. */
const credentialAddressRateLimitKey = (request: FastifyRequest): string =>
  `credentials:address:${realmRateLimitKey(request)}`;

/** Counts the nodes of one client in one tree of the realm, from whatever address. */
function credentialHolderRateLimitKey(request: FastifyRequest): string {
  const token = shownTokens.get(request);
  if (token === undefined)
    throw new Error('a tree is counted once its token is checked');
  return `credentials:tree:${requestRealm(request).id}:${token.treeId ?? 'none'}:${token.clientId}`;
}

export function createCredentialLimits(
  fastify: FastifyInstance
): CredentialLimits {
  const byAddress = createCount(fastify, {
    max: CREDENTIAL_ADDRESS_LIMIT,
    timeWindow: MINUTE_MS,
    keyGenerator: credentialAddressRateLimitKey,
  });
  const byClientAndTree = createCount(fastify, {
    max: CREDENTIAL_CLIENT_AND_TREE_LIMIT,
    timeWindow: MINUTE_MS,
    keyGenerator: credentialHolderRateLimitKey,
  });
  return {
    byAddress,
    byClientAndTree: async (request, reply, token) => {
      shownTokens.set(request, token);
      await byClientAndTree(request, reply);
    },
  };
}

function createCount(
  fastify: FastifyInstance,
  limit: Parameters<FastifyInstance['createRateLimit']>[0]
): Count<[]> {
  // None where no rate limiter is registered (RATE_LIMIT_ENABLED=false).
  if (typeof fastify.createRateLimit !== 'function')
    return async () => undefined;
  const count = fastify.createRateLimit(limit);
  return async (request, reply) => {
    let counted: Awaited<ReturnType<typeof count>>;
    try {
      counted = await count(request);
    } catch (error) {
      request.log.error(
        { err: error },
        'the requests for credentials cannot be counted'
      );
      throw new TemporarilyUnavailableError(REPLAY_STORE_RETRY_AFTER_SECONDS, {
        reason: 'rate_limit_store_unavailable',
      });
    }
    if (counted.isAllowed || !counted.isExceeded) return;
    reply.header('Retry-After', String(counted.ttlInSeconds));
    throw new TooManyRequestsError();
  };
}
