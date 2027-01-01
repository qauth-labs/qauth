/**
 * Which act chains are an admin's (ADR-019 Decision 7, issue #523).
 *
 * Two kinds of token carry an RFC 8693 `act` claim. An agent's names each actor
 * by its `client_id` as `sub`: alone, or while the Authority Tree is on with the
 * realm's issuer (`iss`) and the `sub_profile` of an AI agent (ADR-014 §3, #1700,
 * `agent-actor.ts`). An admin's act-chain token names the admin by its account id
 * as `sub`, with the admin's issuer (`iss`) and client (`client_id`), as RFC 8693
 * §4.1 lets an actor carry identity claims. So an actor that names a `client_id`
 * is an admin, and so is one that names an `iss` and does not say that it is an
 * agent. The account API holds such a token to its `admin_act_sessions` row on
 * every call (`admin-access.ts`).
 */
import type { ActClaim } from '@qauth-labs/fastify-plugin-jwt';

import { isAgentActor } from './agent-actor';

/** How deep {@link isAdminActChain} looks: as deep as an agent chain may nest. */
const MAX_ACTORS = 16;

/**
 * Whether `act` is an admin's act chain: one of its actors names a `client_id`,
 * or an `iss` without the profile of an agent. An actor beyond {@link MAX_ACTORS}
 * counts as one, so a chain too deep to read is never taken for an agent's.
 */
export function isAdminActChain(act: ActClaim | null | undefined): boolean {
  let cursor: unknown = act;
  for (
    let depth = 0;
    typeof cursor === 'object' && cursor !== null;
    depth += 1
  ) {
    if (depth >= MAX_ACTORS) return true;
    if (Object.hasOwn(cursor, 'client_id')) return true;
    if (Object.hasOwn(cursor, 'iss') && !isAgentActor(cursor)) return true;
    cursor = (cursor as { act?: unknown }).act;
  }
  return false;
}
