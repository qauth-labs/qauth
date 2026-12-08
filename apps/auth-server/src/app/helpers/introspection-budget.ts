import type { OAuthClientLike } from './client-auth';
import { realmRateLimitKey, type RealmRateLimitSource } from './realm-rate-limit';

/**
 * The introspection budgets of `POST /oauth/introspect` (#750).
 *
 * A resource server introspects for all of its users from one address, so a
 * limit per address made them share one bucket, and a caller holding real
 * tokens could spend it for everyone. The endpoint counts instead:
 *
 * - **per authenticated client**, every request whose client authenticated:
 *   the client's own `introspection_rate_limit`, or the deployment's
 *   `INTROSPECT_CLIENT_RATE_LIMIT`, per `INTROSPECT_RATE_WINDOW`. One resource
 *   server's calls never spend another's budget, whatever address either
 *   calls from;
 * - **per realm and client address**, only the requests whose client
 *   authentication fails (`INTROSPECT_RATE_LIMIT`): an address past that
 *   count has every request refused before its credentials are checked, so
 *   a stranger cannot make the server hash secrets without end, and a
 *   resource server whose credentials are right is never counted there.
 */

/** The client a request to `/oauth/introspect` authenticated as, set by the route's first step. */
export interface IntrospectionCaller {
  /** The realm of the request. */
  readonly realmId: string;
  /**
   * The client: its row id (`oauth_clients.id`, unique in the realm) keys its
   * budget, and its own `introspectionRateLimit`, when set, is the budget.
   */
  readonly client: OAuthClientLike;
  /** When the request's first step began, in epoch ms: the start of its response-time floor. */
  readonly startedAt: number;
}

const callers = new WeakMap<object, IntrospectionCaller>();

/** Record the client `request` authenticated as. */
export function rememberIntrospectionCaller(request: object, caller: IntrospectionCaller): void {
  callers.set(request, caller);
}

/**
 * The client `request` authenticated as.
 *
 * @throws {Error} before the route's client authentication, which sets it
 */
export function introspectionCallerOf(request: object): IntrospectionCaller {
  const caller = callers.get(request);
  if (caller === undefined) {
    throw new Error('The introspection budget is counted after client authentication');
  }
  return caller;
}

/**
 * The bucket key of an authenticated client's introspection budget: the
 * realm and the client's row id, whatever address it calls from.
 *
 * @throws {Error} before the route's client authentication
 */
export function introspectionClientRateLimitKey(request: object): string {
  const caller = introspectionCallerOf(request);
  return `introspect:client:${caller.realmId}:${caller.client.id}`;
}

/**
 * The bucket key of the introspection requests from one address whose client
 * authentication failed: the realm and the client address
 * ({@link realmRateLimitKey}).
 */
export function introspectionRefusalRateLimitKey(request: RealmRateLimitSource): string {
  return `introspect:refusals:${realmRateLimitKey(request)}`;
}

/**
 * The budget per window of the client `request` authenticated as: its own,
 * or `deploymentBudget` (`INTROSPECT_CLIENT_RATE_LIMIT`) when it has none.
 */
export function introspectionBudgetOf(request: object, deploymentBudget: number): number {
  const own = introspectionCallerOf(request).client.introspectionRateLimit;
  return typeof own === 'number' && Number.isSafeInteger(own) && own > 0 ? own : deploymentBudget;
}
