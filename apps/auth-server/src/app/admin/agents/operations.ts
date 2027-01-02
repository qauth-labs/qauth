import { createHash } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import type { AgentRecord } from '../../helpers/account-agents';
import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import { liveSessionsOf } from '../../helpers/agent-live-sessions';

/**
 * THE ADMIN API'S OPERATIONS ON THE AGENTS OF A REALM (ADR-014 §13, ADR-015 question 10,
 * ADR-019 Decision 7, #1704), while `AUTHORITY_TREE_ENABLED` is on.
 *
 * - `users.agents.list` reads the agents a user owns (`agents.read`).
 * - `agents.revoke` ends every live Authority Tree of one agent: a security operation
 *   with the effect `authority-tree-power`, reserved in `admin-operations-reserved.ts`.
 *   It needs `agents.security`, and filing its approval, which shows the agent,
 *   `agents.read` too. Both are permissions of their own, so that whoever may stop an
 *   agent needs no say over the accounts and reads none.
 *
 * The approval binds the realm and the agent, which the request names, and the agent's
 * owner. An approver is shown which agent that is, and how many live sessions it had.
 */

/** The ids of the operations on agents. */
export const AGENT_OPERATION_IDS = Object.freeze({
  list: 'users.agents.list',
  revoke: 'agents.revoke',
} as const);

/** The agent a call of `agents.revoke` names, as its approver is shown it. */
export interface AgentToRevoke {
  readonly agentId: string;
  readonly handle: string;
  readonly active: boolean;
  readonly ownerUserId: string;
  readonly liveSessions: number;
}

/**
 * The version of an agent that an approval of its revocation binds: whose it is, and
 * nothing else. What its owner can change about it, and what it does meanwhile, must
 * not be a way to void the approval of its end.
 */
export const agentRevocationVersion = ({
  id,
  ownerUserId,
}: Pick<AgentRecord, 'id' | 'ownerUserId'>): string =>
  createHash('sha256')
    .update(canonicalizeJson({ agentId: id, ownerUserId }), 'utf8')
    .digest('base64url');

/**
 * The agent a revocation names, in the realm the authority stage resolved, read in the
 * handler's transaction inside one.
 *
 * @throws NotFoundError for an agent the realm does not have
 */
export async function loadAgentToRevoke(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AgentToRevoke> {
  // Read off the pipeline's state, not through the pipeline module, which imports the
  // registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined)
    throw new Error(
      'A revocation reads its agent only behind the admin pipeline'
    );
  const { agentId } = (input.params ?? {}) as { readonly agentId?: unknown };
  const tx = request.adminPipeline?.transaction;
  const agent =
    typeof agentId === 'string'
      ? await request.server.repositories.agents.findById(
          caller.targetRealm.id,
          agentId,
          tx
        )
      : undefined;
  if (agent === undefined) throw new NotFoundError('Agent', String(agentId));
  const live = await liveSessionsOf(
    request.server,
    caller.targetRealm,
    [agent],
    tx
  );
  return {
    agentId: agent.id,
    handle: agent.handle,
    active: agent.active,
    ownerUserId: agent.ownerUserId,
    liveSessions: live.get(agent.id) ?? 0,
  };
}

/** What `agents.revoke` ends, as its approver reads it. */
export const AGENT_REVOCATION_EFFECT =
  'Every live session of the agent ends when this runs, those that start until then included: each token of each is revoked, and its refresh token with it. An unredeemed code for the agent is spent. The agent and its owner stay as they are, and the owner can approve it again. A resource server that checks a token by its signature alone may take one until it expires. This cannot be undone.';

function renderRevocation(input: RenderInput): RenderedOperation {
  const agent = input.state as AgentToRevoke | undefined;
  if (agent === undefined)
    throw new Error(
      'The revocation of an agent is shown against the agent it was filed against'
    );
  return {
    title: 'End every session of an agent',
    fields: [
      { label: 'agent', value: agent.agentId },
      { label: 'handle', value: agent.handle },
      { label: 'owner', value: agent.ownerUserId },
      {
        label: 'now',
        value: agent.active
          ? 'active: a new session may start once its owner approves one'
          : 'inactive: it starts no new session',
      },
      {
        label: 'live sessions when this was filed',
        value: String(agent.liveSessions),
      },
      { label: 'effect', value: AGENT_REVOCATION_EFFECT },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const AGENT_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: AGENT_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['agents.read'],
      description:
        'List the agents a user owns, newest first: each one’s names, whether it is active and its profile public, the most a tree of it may ask for, and how many live sessions it has.',
    },
    {
      id: AGENT_OPERATION_IDS.revoke,
      class: 'security',
      changes: 'agent',
      effects: ['authority-tree-power'],
      permissions: ['agents.security'],
      description:
        'End every live session of an agent: every Authority Tree that roots in it, with every token and refresh token, and every unredeemed code for it.',
      loadState: loadAgentToRevoke,
      stateVersion: (state: unknown) => {
        const { agentId: id, ownerUserId } = state as AgentToRevoke;
        return agentRevocationVersion({ id, ownerUserId });
      },
      render: renderRevocation,
    },
  ] as AdminOperationDefinition[]);
