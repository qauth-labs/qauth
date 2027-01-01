/**
 * The actors of an agent's tokens while the Authority Tree is on (ADR-014 §3
 * and §4, #1700): what `act` names an agent by, and when an exchange adds one.
 *
 * The chain starts at the root of a tree, whose code grant names its own agent,
 * and gets longer only when another client takes over. It is for audit and
 * display: no access decision reads it, and of the actors before the newest
 * RFC 8693 §4.1 forbids it.
 */
import type { ActClaim } from '@qauth-labs/fastify-plugin-jwt';

/** What the `sub_profile` of an AI agent holds (draft-ietf-oauth-actor-profile-00 §3.4). */
const AI_AGENT = 'ai_agent';

/**
 * The actor QAuth adds for the agent `clientId` of the realm whose issuer is
 * `issuer`. It follows from the two alone, so a refresh writes the one its code
 * grant wrote, member for member, and nothing of it is stored.
 */
export function agentActor(issuer: string, clientId: string): ActClaim {
  return { iss: issuer, sub: clientId, sub_profile: AI_AGENT };
}

/**
 * Whether `actor` says that it is an AI agent. `sub_profile` may hold several
 * values, separated by spaces.
 */
export function isAgentActor(actor: { readonly sub_profile?: unknown }) {
  const { sub_profile: profile } = actor;
  return typeof profile === 'string' && profile.split(' ').includes(AI_AGENT);
}

/**
 * The chain of a token that `actor` gets for one with the chain `inherited`.
 *
 * It is `inherited` itself when its newest actor is `actor` already: the agent
 * narrows its own token, or is a child of its own type. Otherwise `actor` comes
 * first and all of `inherited` after it, as it is, with the members QAuth does not
 * know. An actor from before the switch was on has no `iss`, and is compared by
 * its `sub` alone.
 */
export function withActor(
  inherited: ActClaim | undefined,
  actor: ActClaim
): ActClaim {
  if (inherited === undefined) return actor;
  const same =
    inherited.sub === actor.sub &&
    (inherited.iss === undefined || inherited.iss === actor.iss);
  return same ? inherited : { ...actor, act: inherited };
}
