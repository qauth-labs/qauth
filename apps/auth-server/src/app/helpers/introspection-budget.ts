import { isSelfRegisteredClient } from './admin-audience';
import { acceptsClientSecret, type OAuthClientLike } from './client-auth';
import {
  realmRateLimitKey,
  type RealmRateLimitSource,
} from './realm-rate-limit';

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
 *   calls from. A client past it is refused before its secret is hashed or
 *   its assertion's signature verified (#626);
 * - **per realm and client address**, only the requests whose client
 *   authentication fails, or that are refused before it for their body
 *   (`INTROSPECT_RATE_LIMIT`): an address past that count has every request
 *   refused before its body is read, a resource server's own included, until
 *   the window ends. A resource server whose requests are right is never
 *   counted there;
 * - **per realm and client address**, the secret checks of clients that
 *   registered themselves, all of them together (`INTROSPECT_RATE_LIMIT`,
 *   {@link countsByAddress}). One an operator gave a budget, and one that
 *   authenticates with an assertion, has only its own budget.
 *
 * Each count is read before a secret is hashed and made after the check, so
 * requests already being checked when a count is reached still complete:
 * past a count, the most hashed in a window is the count plus the checks
 * then in flight, which the Argon2 queue bounds (`PASSWORD_HASH_QUEUE_LIMIT`).
 */

/**
 * The client a request to `/oauth/introspect` names, set by the route's first
 * step once the client is found and before its credential is checked. The
 * handler runs only once it authenticated.
 */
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

/** Record the client `request` names, found and about to be checked. */
export function rememberIntrospectionCaller(
  request: object,
  caller: IntrospectionCaller
): void {
  callers.set(request, caller);
}

/**
 * The client `request` names: in the handler, the client it authenticated as.
 *
 * @throws {Error} before the route's first step found the client
 */
export function introspectionCallerOf(request: object): IntrospectionCaller {
  const caller = callers.get(request);
  if (caller === undefined) {
    throw new Error(
      'The introspection budget is read once the route found the client'
    );
  }
  return caller;
}

/**
 * The bucket key of a client's introspection budget: the realm and the
 * client's row id, whatever address it calls from. Read before the client's
 * secret is checked, counted only once it authenticated.
 *
 * @throws {Error} before the route's first step found the client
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
export function introspectionRefusalRateLimitKey(
  request: RealmRateLimitSource
): string {
  return `introspect:refusals:${realmRateLimitKey(request)}`;
}

/**
 * Whether `client`'s secret checks also count against its address: it
 * registered itself (RFC 7591), which anyone may do as often as registration
 * allows, it authenticates with a secret, and no operator gave it an
 * introspection budget.
 */
export function countsByAddress(client: OAuthClientLike): boolean {
  return (
    isSelfRegisteredClient(client) &&
    acceptsClientSecret(client.tokenEndpointAuthMethod) &&
    typeof client.introspectionRateLimit !== 'number'
  );
}

/**
 * The bucket key of the secret checks of one address's self-registered
 * clients ({@link countsByAddress}): the realm and the client address.
 */
export function introspectionSelfRegisteredRateLimitKey(
  request: RealmRateLimitSource
): string {
  return `introspect:self-registered:${realmRateLimitKey(request)}`;
}

/**
 * The bucket key of the requests from one address refused (429) for a budget
 * once their body was read: past `INTROSPECT_CLIENT_RATE_LIMIT` of them, the
 * address's requests are refused before it.
 */
export function introspectionOverBudgetRateLimitKey(
  request: RealmRateLimitSource
): string {
  return `introspect:over-budget:${realmRateLimitKey(request)}`;
}

/**
 * The budget per window of the client `request` authenticated as: its own,
 * or `deploymentBudget` (`INTROSPECT_CLIENT_RATE_LIMIT`) when it has none.
 */
export function introspectionBudgetOf(
  request: object,
  deploymentBudget: number
): number {
  const own = introspectionCallerOf(request).client.introspectionRateLimit;
  return typeof own === 'number' && Number.isSafeInteger(own) && own > 0
    ? own
    : deploymentBudget;
}
