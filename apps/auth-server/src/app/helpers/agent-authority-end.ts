import type { FastifyInstance, FastifyRequest } from 'fastify';

import { rfc3339OrNull } from '../api-conventions/time';
import type { AgentRecord } from './account-agents';
import type { EndedNodes } from './agent-tree-end';
import {
  emitUserEvent,
  type EventTransaction,
  type UserEventOptions,
} from './user-events';

/**
 * THE END OF WHATEVER AN AGENT MAY DO NOW (ADR-014 §13, ADR-015 Decision 3, #1704):
 * every live Authority Tree that roots in it, and every code somebody could still
 * start one with. Its owner calls it, or an admin of the realm, and so does the
 * deactivation of the agent, and an admin's deletion of its owner's account (#1715).
 * Whatever else comes to give an agent access is ended
 * here too, so that one call stays enough.
 *
 * The agent itself stays as it is: a new tree may root in it once its owner approves
 * one again, unless it was deactivated.
 */

type Ending = Parameters<
  FastifyInstance['repositories']['agentTokenLedger']['endTreesOfAgent']
>[0];

/** Why an agent's trees are ended, as the ledger, the refresh tokens and the event have it. */
export type AgentAuthorityEndReason = Extract<
  Ending['reason'],
  | 'owner_revocation'
  | 'admin_revocation'
  | 'agent_deactivated'
  | 'account_deleted'
>;

/** Who ends them. */
export interface AgentAuthorityActor {
  /** As the ledger has it. */
  readonly endedBy: Ending['endedBy'];
  /** The same, as the event has it. */
  readonly actor: NonNullable<UserEventOptions['actor']>;
  /** The client the call came through, where the event names one. */
  readonly clientId?: string | null;
}

/** What one call ended. */
export interface EndedAgentAuthority extends EndedNodes {
  readonly trees: number;
  /** How many codes were spent that had not expired, each of which would have started a tree. */
  readonly codes: number;
}

/** {@link EndedAgentAuthority} as the account API and the admin API answer it. */
export const agentRevocationOf = ({
  trees,
  nodes,
  lastExpiresAt,
}: EndedAgentAuthority) => ({
  endedSessions: trees,
  endedNodes: nodes,
  // The last one may have expired before its tree ended.
  lastTokenExpiresAt: rfc3339OrNull(
    lastExpiresAt !== null && lastExpiresAt > Date.now() ? lastExpiresAt : null
  ),
});

/**
 * End every live tree of `agent`, in a transaction of the caller's, who may write rows
 * of its own in it: a `TREE_END_TRANSACTION` (`agent-tree-end.ts`) that holds the
 * agent's row (`agents.lockOwned`, `agents.lock`) and no lock that comes after it. Once
 * it has committed, call `settleAgent`, which puts the ended tokens on the denylist and
 * tells the receivers of the ends. The role `admin` may write the denylist alone
 * (`denylistRevoked`), and the job `agent-end-announcement` tells of them. The deletion
 * of an account leaves the denylist to its job too, `agent-denylist-repair`.
 *
 * The locks go on from there in the order of `agent-token-ledger.ts`: the codes, the
 * owner's token lock, those of the clients, then the trees. The issue of a code
 * for the agent and its redemption hold the agent's row too (`lockRootAgent`). So each has
 * committed, and its code or its tree is found here, or it waits: a redemption finds its
 * code spent, and a code issued afterwards is an approval from after this.
 *
 * `user.agent_authority_ended` commits with it, once for the call, when it ended
 * anything.
 */
export async function endAgentAuthority(
  request: FastifyRequest,
  agent: Pick<AgentRecord, 'id' | 'realmId' | 'ownerUserId' | 'handle'>,
  reason: AgentAuthorityEndReason,
  { endedBy, actor, clientId }: AgentAuthorityActor,
  tx: EventTransaction
): Promise<EndedAgentAuthority> {
  const { repositories } = request.server;
  const { id: agentId, realmId, ownerUserId, handle } = agent;
  const codes = await repositories.authorizationCodes.invalidateForUserAndAgent(
    ownerUserId,
    agentId,
    tx
  );
  await repositories.refreshTokens.lockForRevocation(ownerUserId, tx);
  await repositories.refreshTokens.lockClientsOfAgentForRevocation(
    ownerUserId,
    agentId,
    tx
  );
  const ended = await repositories.agentTokenLedger.endTreesOfAgent(
    // The time is read under the locks, so that no token is newer than it.
    { realmId, agentId, endedBy, reason, at: Date.now() },
    tx
  );
  if (ended.trees > 0 || codes > 0) {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.agent_authority_ended:v1-rc.0',
      {
        agentId,
        handle,
        endedSessions: ended.trees,
        endedNodes: ended.nodes,
        reason,
      },
      { tx, realmId, userId: ownerUserId, clientId, actor }
    );
  }
  return { ...ended, codes };
}
