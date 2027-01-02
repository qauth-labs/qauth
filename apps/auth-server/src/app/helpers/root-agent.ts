import { ForbiddenError } from '@qauth-labs/shared-errors';
import { isAgentType } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';

import { env } from '../../config/env';
import { agentNameSchema, type AuthorizeQuery } from '../schemas/oauth';
import type { AgentRecord } from './account-agents';
import type { EventTransaction } from './user-events';
import { assertVerifiedOwner } from './verified-owner';

/**
 * THE AGENT A TREE ROOTS IN (`agent_id`, ADR-014 §1 and §13, #1696). An agent type
 * names one in its authorization request, by handle or by id, and the tree the
 * person allows is that agent's: the consent step names it, the ledger has it on
 * every row, and introspection returns it. `act` stays the agent type's.
 *
 * A person roots a tree only in an active agent of the realm that they own, as a
 * verified owner (ADR-015 Decision 8), and only for scopes of its root ceiling.
 * {@link findRootAgent} asks that once the person signed in, again when they
 * answer the consent step, and again when the code is redeemed. At the last two
 * {@link lockRootAgent} asks it once more under the lock of the agent's row, in the
 * transaction that issues the code or the tokens. So a change of the agent, or the end
 * of its sessions (`agent-authority-end.ts`), and a new code or root of it never pass
 * each other.
 *
 * The client is told the same of an agent that is not there, not active, not the
 * person's or of an owner who is not verified, so that no client learns whose
 * agents there are. The event says which it was.
 */

/** Why no tree may root in an agent, as the event has it. */
export type RootAgentRefusalReason =
  | 'agent_unknown'
  | 'agent_of_another_realm'
  | 'agent_not_owned'
  | 'agent_inactive'
  | 'agent_owner_not_verified'
  | 'outside_root_ceiling';

/** Why an authorization request that names an agent is refused. */
export interface RootAgentRefusal {
  readonly error: 'invalid_request' | 'invalid_scope';
  readonly reason: RootAgentRefusalReason;
  /** For the client's developer. It does not say why the agent is none of the person's. */
  readonly problem: string;
}

/** What {@link readAgentName} found: how the request names an agent, or why it is refused. */
export type AgentNameReading =
  | { readonly name: string | null }
  | {
      readonly refused: {
        readonly reason: string;
        /** For the client's developer. It repeats nothing the client sent. */
        readonly problem: string;
      };
    };

/** Who would root a tree in an agent, and for what. */
export interface RootAgentUse {
  readonly realmId: string;
  /** The person who allows the tree. */
  readonly userId: string;
  /** Every scope asked for. */
  readonly scopes: readonly string[];
}

/**
 * The `agent_id` of an authorization request, as the endpoint got it or as an
 * interaction holds it. Only an agent type may send one. While
 * `AUTHORITY_TREE_ENABLED` is off it is ignored, whoever sends it.
 */
export function readAgentName(
  { agent_id: sent }: Pick<AuthorizeQuery, 'agent_id'>,
  client: Parameters<typeof isAgentType>[0]
): AgentNameReading {
  // rfc6749@rfc6749 §3.1: a parameter sent without a value was not sent.
  if (!env.AUTHORITY_TREE_ENABLED || sent === undefined || sent === '')
    return { name: null };
  if (!isAgentType(client))
    return {
      refused: {
        reason: 'agent_id_not_agent_type',
        problem: 'agent_id is taken only from an agent type of this server',
      },
    };
  const name = agentNameSchema.safeParse(sent);
  return name.success
    ? { name: name.data }
    : {
        refused: {
          reason: 'agent_id_malformed',
          problem:
            'agent_id must be given once, as the handle or the id of an agent',
        },
      };
}

/** The refusal for `reason`. */
const refusalOf = (reason: RootAgentRefusalReason): RootAgentRefusal =>
  reason === 'outside_root_ceiling'
    ? {
        error: 'invalid_scope',
        reason,
        problem: 'the agent may not ask for every requested scope',
      }
    : {
        error: 'invalid_request',
        reason,
        problem: 'agent_id names no agent that this person can give access to',
      };

/** Why `userId` may root no tree in `agent`, whatever it asks for. */
function standingRefusal(
  agent: AgentRecord | undefined,
  userId: string
): RootAgentRefusalReason | undefined {
  if (agent === undefined) return 'agent_unknown';
  if (agent.ownerUserId !== userId) return 'agent_not_owned';
  return agent.active ? undefined : 'agent_inactive';
}

/**
 * Whether `scopes` are more than the root ceiling of `agent` has. One without a
 * scope lets no tree root in the agent, whatever the request asks for: that is
 * what an agent gets that was created without a ceiling.
 */
function exceedsCeiling(
  { rootCeiling }: AgentRecord,
  scopes: readonly string[]
): boolean {
  const allowed = new Set(rootCeiling.scopes);
  return allowed.size === 0 || scopes.some((scope) => !allowed.has(scope));
}

/** What {@link findRootAgent} found: the agent, `null` for a request that names none, or why it is refused. */
export type RootAgentFinding =
  | { readonly agent: AgentRecord | null; readonly refused?: never }
  | { readonly refused: RootAgentRefusal; readonly agent?: never };

/**
 * The agent `name` names, a handle or an id, when `use` may root a tree in it, or
 * why not. An owner who is not verified is recorded as
 * `user.agent_ownership_refused` too; the refusal itself is the caller's to record.
 */
export async function findRootAgent(
  request: FastifyRequest,
  name: string | null,
  { realmId, userId, scopes }: RootAgentUse
): Promise<RootAgentFinding> {
  if (name === null) return { agent: null };
  const { server } = request;
  const isId = z.uuid().safeParse(name).success;
  const agent = isId
    ? await server.repositories.agents.findById(realmId, name)
    : await server.repositories.agents.findByHandle(realmId, name);
  const standing = standingRefusal(agent, userId);
  if (agent === undefined || standing !== undefined) {
    const elsewhere =
      agent === undefined &&
      isId &&
      (await server.repositories.agents.isOfAnotherRealm(realmId, name));
    return {
      refused: refusalOf(
        elsewhere ? 'agent_of_another_realm' : (standing ?? 'agent_unknown')
      ),
    };
  }
  try {
    await assertVerifiedOwner(request, { realmId, userId }, 'agent_root');
  } catch (error) {
    if (!(error instanceof ForbiddenError)) throw error;
    return { refused: refusalOf('agent_owner_not_verified') };
  }
  return exceedsCeiling(agent, scopes)
    ? { refused: refusalOf('outside_root_ceiling') }
    : { agent };
}

/**
 * Lock the row of the agent `agentId` in `tx` and say why `use` may root no tree
 * in it any more, `undefined` when it may. Call it before `tx` locks anything else
 * (the lock order of `agent-token-ledger.ts`) and after {@link findRootAgent},
 * which alone asks whether the owner is verified. The lock is the function's
 * `agents_lock`, since the role `web`, which issues the code, may not change an agent.
 */
export async function lockRootAgent(
  fastify: FastifyInstance,
  agentId: string,
  { realmId, userId, scopes }: RootAgentUse,
  tx: EventTransaction
): Promise<RootAgentRefusal | undefined> {
  const agent = await fastify.repositories.agents.lock(realmId, agentId, tx);
  const standing = standingRefusal(agent, userId);
  if (agent === undefined || standing !== undefined)
    return refusalOf(standing ?? 'agent_unknown');
  return exceedsCeiling(agent, scopes)
    ? refusalOf('outside_root_ceiling')
    : undefined;
}
