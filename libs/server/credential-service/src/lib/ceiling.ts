import {
  adaptersHolding,
  type AgentRights,
  type AgentTaskDetail,
  type CredentialRefusalCode,
  holdsAll,
} from '@qauth-labs/shared-validation';

/**
 * WHAT A CREDENTIAL MAY DO (ADR-014 §9, #1716): what was asked for has to be within
 * what the access token says and within what its agent type is registered for now.
 * Strings are equal or they are not (ADR-014 §5): no prefix, no wildcard.
 */

/** What a request asks a credential for. */
export interface AskedRights {
  /** Where it may act, as the `locations` of an agent's rights name a place. */
  readonly resources: readonly string[];
  /** What it may do there, as their `actions` do. */
  readonly permissions: readonly string[];
}

/**
 * Why `asked` is beyond `ceiling`, the `authorization_details` of the access token,
 * or `undefined`. One object of them holds all of it. Two are never put together: a
 * permission that one allows at its places would be given at the other's. An object
 * that lists nothing holds nothing.
 */
export function outsideCeiling(
  { resources, permissions }: AskedRights,
  ceiling: readonly AgentTaskDetail[]
): CredentialRefusalCode | undefined {
  const reaching = ceiling.filter(({ locations = [] }) =>
    holdsAll(locations, resources)
  );
  if (reaching.length === 0) return 'resource_outside_ceiling';
  return reaching.some(({ actions = [] }) => holdsAll(actions, permissions))
    ? undefined
    : 'permission_outside_ceiling';
}

/**
 * Why `asked` is beyond what the agent type is registered for at this adapter, or
 * `undefined`. The rights it has at another adapter do not count, even where they
 * hold the same strings.
 */
export function outsideRegisteredRights(
  { resources, permissions }: AskedRights,
  adapter: string,
  registered: AgentRights
): CredentialRefusalCode | undefined {
  return adaptersHolding(
    { locations: [...resources], actions: [...permissions] },
    registered
  ).includes(adapter)
    ? undefined
    : 'outside_registered_rights';
}
