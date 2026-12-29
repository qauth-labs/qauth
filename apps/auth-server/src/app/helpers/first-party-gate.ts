import {
  type FirstPartyFlow,
  resolveFirstPartyProfile,
} from '@qauth-labs/shared-validation';

import { firstPartyFieldsOf, type OAuthClientLike } from './client-auth';
import { isClientUsable } from './client-status';

/**
 * Why the first-party gate of the authorization challenge endpoint refuses an
 * authenticated client (ADR-017 Decision 2), as
 * `authorize_challenge.client_rejected` records it.
 */
export type FirstPartyGateRefusal =
  | 'client_disabled'
  | 'not_first_party'
  | 'profile_not_native_backend'
  | 'authorization_code_grant_missing'
  | 'code_response_type_missing'
  | 'flow_not_allowed';

/** A client as the gate reads it: the stored row's response types beside the rest. */
export type FirstPartyGateClient = OAuthClientLike & {
  readonly responseTypes?: readonly string[];
};

/**
 * The first-party gate (ADR-017 Decision 2): why an authenticated client may
 * not use the authorization challenge endpoint, or `null` when it may. The
 * client is usable, flagged `native_backend` by an operator, granted
 * `authorization_code` and the `code` response type, as `/oauth/authorize`
 * requires, and, when `flow` is given, lists it in its `flows`. Fails closed
 * through `resolveFirstPartyProfile`.
 */
export function firstPartyGateRefusal(
  client: FirstPartyGateClient,
  flow: FirstPartyFlow | null
): FirstPartyGateRefusal | null {
  if (!isClientUsable(client)) return 'client_disabled';
  if (client.firstPartyProfile === 'web_redirect')
    return 'profile_not_native_backend';
  if (
    client.firstPartyProfile === 'native_backend' &&
    !client.grantTypes.includes('authorization_code')
  ) {
    return 'authorization_code_grant_missing';
  }
  // Every stored row carries its response types; a caller that passes none
  // is held to the rest of the gate.
  if (
    client.firstPartyProfile === 'native_backend' &&
    client.responseTypes !== undefined &&
    !client.responseTypes.includes('code')
  ) {
    return 'code_response_type_missing';
  }
  const fields = firstPartyFieldsOf(client);
  const resolved = fields === null ? null : resolveFirstPartyProfile(fields);
  if (resolved === null) return 'not_first_party';
  if (resolved.profile !== 'native_backend')
    return 'profile_not_native_backend';
  if (flow !== null && !resolved.policy.flows.includes(flow))
    return 'flow_not_allowed';
  return null;
}

/**
 * Whether `client` may run `flow` at the authorization challenge endpoint:
 * it passes the first-party gate for it. Fail-closed: no client may run none.
 */
export function firstPartyFlowAllowed(
  client: FirstPartyGateClient | null | undefined,
  flow: FirstPartyFlow
): boolean {
  return (
    client !== null &&
    client !== undefined &&
    firstPartyGateRefusal(client, flow) === null
  );
}
