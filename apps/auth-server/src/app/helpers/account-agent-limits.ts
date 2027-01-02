import { TooManyRequestsError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { realmRateLimitKey } from './realm-rate-limit';
import { requestRealm } from './request-realm';

/**
 * THE LIMITS OF THE AGENT ROUTES (#1664; ADR-015 Decision 6), and of the routes
 * of the approvals that serve agents (#1665): each route has two counts of its
 * own, and spends none of the family's (`account-request-counts.ts`).
 *
 * - **By address**, before the token is read. An account console calls for all
 *   of its people from one address, so this one is wide.
 * - **By person**, once the token is accepted and before the operation's own
 *   rules, so a call they refuse counts too. It is the same count whatever
 *   client or sign-in the token came through. An act-chain token spends none of
 *   it: each route refuses one next, and whoever holds it must not keep the
 *   person from switching their own agent off.
 *
 * A handle that is taken is answered `409`, also when the agent's profile is
 * private. So the counts of the two routes that take a handle are low, and they
 * are an hour's.
 */

const MINUTE_MS = 60_000;

/** How many calls of one route an address of one realm may make in a minute. */
export const AGENT_ADDRESS_LIMIT = 1000;

/** How many calls of one route a person may make in its window. */
export const AGENT_PERSON_LIMITS = {
  'account.agents.list': { max: 120, timeWindow: MINUTE_MS },
  'account.agents.get': { max: 120, timeWindow: MINUTE_MS },
  'account.agents.create': { max: 20, timeWindow: 60 * MINUTE_MS },
  'account.agents.update': { max: 60, timeWindow: 60 * MINUTE_MS },
  'account.agents.deactivate': { max: 30, timeWindow: MINUTE_MS },
  'account.agents.reactivate': { max: 30, timeWindow: MINUTE_MS },
} as const;

/**
 * How many calls of each approval route a person may make (#1665). The console
 * asks where an approval stands every few seconds for its five minutes.
 */
export const APPROVAL_PERSON_LIMITS = {
  'account.approvals.create': { max: 60, timeWindow: 60 * MINUTE_MS },
  'account.approvals.get': { max: 120, timeWindow: MINUTE_MS },
  'account.approvals.withdraw': { max: 30, timeWindow: MINUTE_MS },
} as const;

/** An operation on the approvals of the account API. */
export type ApprovalOperationId = keyof typeof APPROVAL_PERSON_LIMITS;

const PERSON_LIMITS = { ...AGENT_PERSON_LIMITS, ...APPROVAL_PERSON_LIMITS };

/** An operation on the agents of the account API. */
export type AgentOperationId = keyof typeof AGENT_PERSON_LIMITS;

/** The configuration of an agent route: its count by address. */
export const AGENT_ROUTE_CONFIG = {
  surface: 'api',
  rateLimit: {
    max: AGENT_ADDRESS_LIMIT,
    timeWindow: MINUTE_MS,
    keyGenerator: realmRateLimitKey,
  },
} as const;

/**
 * Count the calls of `operationId` a person makes; past the route's limit each
 * is a 429. Run once the token is accepted (`AccountOperationOptions.onAccepted`).
 */
export function createAgentPersonLimit(
  fastify: FastifyInstance,
  operationId: AgentOperationId | ApprovalOperationId
): (request: FastifyRequest, reply: FastifyReply) => Promise<void> {
  // None where no rate limiter is registered (RATE_LIMIT_ENABLED=false).
  if (typeof fastify.createRateLimit !== 'function')
    return async () => undefined;
  /** The route, the realm and the person the accepted token names. */
  function agentPersonRateLimitKey(request: FastifyRequest): string {
    const person = request.jwtPayload?.sub;
    if (person === undefined)
      throw new Error('a person is counted once the token is accepted');
    return `${operationId}:${requestRealm(request).id}:${person}`;
  }
  const calls = fastify.createRateLimit({
    ...PERSON_LIMITS[operationId],
    keyGenerator: agentPersonRateLimitKey,
  });
  return async (request, reply) => {
    if (request.jwtPayload?.act !== undefined) return;
    const count = await calls(request);
    if (count.isAllowed || !count.isExceeded) return;
    reply.header('Retry-After', String(count.ttlInSeconds));
    throw new TooManyRequestsError();
  };
}
