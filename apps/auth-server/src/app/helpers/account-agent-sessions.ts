import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import type { AgentOwner } from './account-agents';
import {
  denylistPerson,
  denylistTree,
  type EndedAgents,
  type EndedNodes,
  endEveryTree,
  endTreeCounted,
  TREE_END_TRANSACTION,
} from './agent-tree-end';
import { requestRealm } from './request-realm';
import { emitUserEvent } from './user-events';

/**
 * A PERSON'S AGENT SESSIONS, as the account API shows and ends them (#1713;
 * ADR-014 §6, ADR-015 Decision 3). A session is an Authority Tree that started at
 * the person's consent. Each function acts on the trees of the person the token
 * names and on no other.
 *
 * - To a read, another person's tree is `NotFoundError`, as one that does not exist.
 * - An end never says so: for another person's tree or token, an unknown one and one
 *   that has ended it ends nothing, and the caller cannot tell them apart. The ids of
 *   a tree and of a token are public.
 */

type Ledger = FastifyInstance['repositories']['agentTokenLedger'];

/** The first row of a tree, which says whose it is. */
type TreeRoot = NonNullable<Awaited<ReturnType<Ledger['findRoot']>>>;

/** One session, and a node of it, as the ledger has them for their person. */
export type AgentSession = Awaited<ReturnType<Ledger['pageTrees']>>[number];
export type AgentSessionNode = Awaited<
  ReturnType<Ledger['pageNodes']>
>['nodes'][number];

type Owner = Pick<AgentOwner, 'realmId' | 'userId'>;

/** How many of a node's newest tokens the read of its tree shows. */
export const NEWEST_TOKENS = 20;

/** The root of the tree `treeId` when it is `owner`'s; `undefined` for another's and for none. */
export async function ownTree(
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  { realmId, userId }: Owner,
  treeId: string
): Promise<TreeRoot | undefined> {
  const root = await repositories.agentTokenLedger.findRoot(realmId, treeId);
  return root?.userId === userId ? root : undefined;
}

/** Whose trees a read is of, judged now. */
const treesOf = (
  request: FastifyRequest,
  { realmId, userId }: Owner,
  now: number
): Parameters<Ledger['findTree']>[0] => ({
  realmId,
  userId,
  now,
  ssoMaxLifespan: requestRealm(request).ssoMaxLifespan,
});

/** A page of the person's sessions, the live ones first, then the newest first. */
export const pageOwnSessions = (
  request: FastifyRequest,
  owner: Owner,
  page: Parameters<Ledger['pageTrees']>[1]
): Promise<AgentSession[]> =>
  request.server.repositories.agentTokenLedger.pageTrees(
    treesOf(request, owner, Date.now()),
    page
  );

/**
 * One session of the person with a page of its nodes.
 *
 * @throws NotFoundError when the person has no such session
 */
export async function readOwnSession(
  request: FastifyRequest,
  owner: Owner,
  treeId: string,
  page: Pick<Parameters<Ledger['pageNodes']>[2], 'limit' | 'after'>
): Promise<{
  readonly session: AgentSession;
  readonly nodes: readonly AgentSessionNode[];
  /** How many nodes it has in all. */
  readonly total: number;
}> {
  const ledger = request.server.repositories.agentTokenLedger;
  const now = Date.now();
  const session = await ledger.findTree(treesOf(request, owner, now), treeId);
  if (session === undefined) throw new NotFoundError('Agent session', treeId);
  return {
    session,
    ...(await ledger.pageNodes(owner.realmId, treeId, {
      ...page,
      now,
      tokens: NEWEST_TOKENS,
    })),
  };
}

/** What a call names: a whole session, or the node of one of its tokens. */
type Named = Pick<TreeRoot, 'treeId'> &
  (
    | { readonly nodeId?: never; readonly jti?: never; readonly depth?: never }
    | Pick<TreeRoot, 'nodeId' | 'jti' | 'depth'>
  );

/**
 * End `named` of the owner's tree in one transaction with its event, and then put
 * the ended tokens on the denylist.
 *
 * It writes the denylist also where nothing was left to end: the call before may have
 * failed there, and was answered 503.
 */
async function endOwn(
  request: FastifyRequest,
  { realmId, userId, clientId }: AgentOwner,
  { treeId, nodeId, jti, depth }: Named
): Promise<EndedNodes> {
  const { server } = request;
  const ended = await server.db.transaction(async (tx) => {
    const end = await endTreeCounted(
      server,
      {
        realmId,
        userId,
        treeId,
        nodeId,
        jti,
        endedBy: `user:${userId}`,
        reason: 'owner_revocation',
      },
      tx
    );
    if (end.nodes > 0) {
      await emitUserEvent(
        request,
        'urn:qauth:event:user.agent_session_ended:v1-rc.0',
        {
          treeId,
          // The root's node is the only one with none above it.
          wholeSession: nodeId === undefined || depth === 0,
          endedNodes: end.nodes,
        },
        { tx, realmId, userId, clientId, actor: 'user' }
      );
    }
    return end;
  }, TREE_END_TRANSACTION);
  await denylistTree(server, { realmId, treeId });
  return ended;
}

const NOTHING_ENDED: EndedNodes = { nodes: 0, lastExpiresAt: null };

/**
 * End a session of the person: every node of it, and its refresh token.
 *
 * @throws TemporarilyUnavailableError when it has ended and the denylist could not be
 *   written
 */
export async function endOwnSession(
  request: FastifyRequest,
  owner: AgentOwner,
  treeId: string
): Promise<EndedNodes> {
  const root = await ownTree(request.server, owner, treeId);
  return root === undefined
    ? NOTHING_ENDED
    : endOwn(request, owner, { treeId: root.treeId });
}

/**
 * End every live session of the person at once, and every refresh token of an agent
 * that is in none (#1727). An agent's code and a token in no session from before are
 * good for nothing afterwards. In one transaction with its event, which is recorded
 * when anything ended.
 *
 * It writes the denylist for every ended session of the person, as {@link endOwn} does
 * for one.
 *
 * @throws TemporarilyUnavailableError as {@link endOwnSession}
 */
export async function endEveryOwnSession(
  request: FastifyRequest,
  { realmId, userId, clientId }: AgentOwner
): Promise<EndedAgents> {
  const { server } = request;
  const ended = await server.db.transaction(async (tx) => {
    const end = await endEveryTree(
      server,
      {
        realmId,
        userId,
        endedBy: `user:${userId}`,
        reason: 'owner_revocation',
      },
      tx
    );
    if (end.trees > 0 || end.families > 0) {
      await emitUserEvent(
        request,
        'urn:qauth:event:user.agent_sessions_ended:v1-rc.0',
        {
          endedSessions: end.trees,
          endedNodes: end.nodes,
          endedRefreshFamilies: end.families,
        },
        { tx, realmId, userId, clientId, actor: 'user' }
      );
    }
    return end;
  }, TREE_END_TRANSACTION);
  await denylistPerson(server, { realmId, userId });
  return ended;
}

/**
 * End the node of a token of the person's sessions with everything below it, and with
 * the root's node the whole session.
 *
 * @throws TemporarilyUnavailableError as {@link endOwnSession}
 */
export async function endNodeOfOwnToken(
  request: FastifyRequest,
  owner: AgentOwner,
  jti: string
): Promise<EndedNodes> {
  const row = await request.server.repositories.agentTokenLedger.findByJti(
    owner.realmId,
    jti
  );
  return row?.userId === owner.userId
    ? endOwn(request, owner, {
        treeId: row.treeId,
        nodeId: row.nodeId,
        jti: row.jti,
        depth: row.depth,
      })
    : NOTHING_ENDED;
}
