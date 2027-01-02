import { randomUUID } from 'node:crypto';

import type { SpawnAssertionClaims } from '@qauth-labs/fastify-plugin-dpop';
import type { AgentTaskDetail } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { decodeJwt } from 'jose';

import { env } from '../../config/env';
import { issuedBeforeAgentSessionsEnded } from './account-validity';
import { MAX_DELEGATION_DEPTH } from './agent-audit';
import { findExceedingAgentScopesForClient } from './client-auth';
import type { EventTransaction } from './user-events';

/**
 * The ledger of an Authority Tree's tokens (ADR-014 §2, #1686): every access
 * token that carries a `tree_id`, and every ID-JAG made from one, has one row in
 * `agent_token_ledger`, written in the transaction that issues it. A token whose
 * row cannot be written is not handed out: ending the tree would not reach a
 * token the ledger does not know.
 *
 * **Lock order.** Every transaction that touches a tree takes its locks in this
 * order, so that no two of them wait for each other:
 *
 * 1. the row of an account that is being changed, then that of a client or an agent
 *    that is being changed or named, then an authorization code's row;
 * 2. the person's token lock (`lockUserTokens`: shared to issue, exclusive to
 *    end);
 * 3. the client's token lock with the realm's (`lockClientTokens`);
 * 4. the tree's `refresh_tokens` rows, for the repeat of a refresh the presented
 *    token's before the live one's (`lockRotation`, #1729);
 * 5. the tree's root row, then the parent's row, then any other row of the tree;
 * 6. the admin audit chain.
 *
 * Several trees go by `tree_id`, after 3 for each client: whoever ends all tokens of a
 * client or a realm takes that lock alone, and locks the rows in any order.
 *
 * A row that is being deleted is locked for that after 2 and 3: an insert that holds
 * one of those locks still needs that row for its foreign key. No trigger and no
 * database function takes 2 or 3, because it runs when rows are locked already.
 *
 * The triggers that end the nodes of a client and the trees of an account (#1725) take
 * 4 and 5 as the row of 1 is written or deleted, so its writer holds 2 or 3 by then
 * (`lockClientsForEnd` in `libs/infra/db`). One that writes several clients takes 3 for
 * all of them first: the trees of one may be those a rotation of another waits for. A
 * mint that starts a node or a tree holds 3 shared as it reads the client again
 * ({@link recordTreeToken}), so it cannot give one to a client that just lost its own.
 *
 * The trigger that ends a tree with its refresh tokens (#1711) takes 5 at the commit,
 * so after 6 in an admin's change, and for several trees in the order they were
 * revoked in. No wait goes round one tree: the transaction holds its 4, which every
 * other end of it takes first, and a mint, which may hold 5 alone, takes no lock
 * after it that such a transaction holds. Of several trees the walks of #1725 and the
 * end of all of a person's trees (#1727) take 4 and 5 by `tree_id`, and a revocation of
 * all the refresh tokens of a person or a realm takes their 4 in no order. Where that
 * one meets a walk on two trees PostgreSQL may end one of them as a deadlock. It has
 * then changed nothing, and can be sent again.
 */

type Ledger = FastifyInstance['repositories']['agentTokenLedger'];
type LedgerRow = NonNullable<Awaited<ReturnType<Ledger['findByJti']>>>;

/** How a token came to be in its tree. */
export type TreeMint =
  | {
      /** The first token of a new tree. */
      readonly kind: 'root';
      /** The subject token, itself in no tree, of the exchange that starts this one. */
      readonly origin?: { readonly jti: string; readonly clientId: string };
      /** The id the agent gave its own session in the authorization request (#1695). No token has it. */
      readonly sessionRef?: string;
      /** The agent the person roots the tree in (#1696), whose row the transaction locked first. */
      readonly agentId?: string;
      readonly spawnReceipt?: SpawnAssertionClaims;
    }
  | {
      readonly kind: 'refresh';
      /**
       * The `jti` of the unused token that this one takes the place of, when the
       * request repeats a refresh whose answer was lost (ADR-015 Decision 2, #1729).
       */
      readonly replaces?: string;
    }
  | {
      /** What an exchange of a token of the tree gives: an access token, or an ID-JAG. */
      readonly kind: 'exchange' | 'id-jag';
      /** The `jti` of the subject token. */
      readonly parentJti: string | undefined;
      /** The verified claims of the spawn assertion it came with (ADR-014 §4, #1694). */
      readonly spawnReceipt?: SpawnAssertionClaims;
    };

/** A token just signed, with what its row says beside its claims. */
export interface TreeToken {
  readonly token: string;
  readonly realmId: string;
  readonly userId: string;
  readonly treeId: string;
  /** The thumbprint of the key the request proved, also where the token names none. */
  readonly proofKey: string | undefined;
  readonly mint: TreeMint;
}

/**
 * The tree gives no more tokens here: a row the token comes from is revoked, or
 * the ledger has none, or the client may not have the token any more (#1725).
 * Thrown in the transaction of the mint, which so rolls back; the caller answers
 * `invalid_grant` or `invalid_request`.
 */
export class TreeEndedError extends Error {
  constructor() {
    super('the Authority Tree has ended, or the ledger does not know it');
    this.name = 'TreeEndedError';
  }
}

/** Why an exchange may not start or go on with a node, as its event has it, and what its caller is told. */
const SPAWN_REFUSALS = {
  spawn_node_revoked: 'the node of this DPoP key has ended',
  spawn_node_expired: 'the node of this DPoP key has ended',
  spawn_node_of_another_client:
    'this DPoP key belongs to another node of the Authority Tree',
  spawn_node_of_another_parent:
    'this DPoP key belongs to another node of the Authority Tree',
  spawn_too_deep: 'the Authority Tree may not grow deeper',
  spawn_too_many_nodes: 'the Authority Tree has as many live nodes as it may',
  narrowed_too_often: 'subject_token was narrowed as often as it may be',
  issued_before_agent_sessions_ended:
    'subject_token was issued before its user ended every agent session',
} as const;

/**
 * How many times in a row a node may narrow its token, each narrowed from the one
 * before (ADR-014 §4, "Two counts", #1700). Nothing else bounds them: a narrow adds
 * neither an actor nor a node.
 */
export const MAX_NARROWS_IN_A_ROW = 8;

/**
 * The tree takes no such node (ADR-014 §4, GATE 3d), or no such token of one, or none
 * may start from the subject token (ADR-014 §1, #1727).
 * Thrown in the transaction of the mint, which so rolls back; the caller answers
 * `invalid_request`.
 */
export class SpawnRefusedError extends Error {
  readonly reason: keyof typeof SPAWN_REFUSALS;

  constructor(reason: keyof typeof SPAWN_REFUSALS) {
    super(SPAWN_REFUSALS[reason]);
    this.name = 'SpawnRefusedError';
    this.reason = reason;
  }
}

/**
 * Whether the person ended every agent session of theirs since `issuedAt`, when they
 * approved the agent or the token it exchanges was issued (ADR-014 §1 and §6, #1727).
 *
 * Ask it in the transaction that gives the agent its access, before it locks or writes
 * anything of a refresh token or of a tree: it takes the person's token lock, shared.
 * So an end of everything that is under way has committed and its time is read here, or
 * it waits for this transaction and finds what that wrote.
 */
export async function agentSessionsEndedSince(
  { repositories }: Pick<FastifyInstance, 'repositories'>,
  {
    realmId,
    userId,
    issuedAt,
  }: {
    readonly realmId: string;
    readonly userId: string;
    /** In epoch ms. */
    readonly issuedAt: number | undefined;
  },
  tx: EventTransaction
): Promise<boolean> {
  await repositories.refreshTokens.lockForIssue(userId, tx);
  const user = await repositories.users.findById(realmId, userId, tx);
  return user === undefined || issuedBeforeAgentSessionsEnded(user, issuedAt);
}

/**
 * The token that a repeated refresh would replace is not unused any more: another
 * one was made from it after the repeat was judged. Thrown in the transaction of
 * the repeat, which so rolls back.
 */
export class RefreshUsedError extends Error {
  constructor() {
    super('the access token that the repeated refresh replaces was used');
    this.name = 'RefreshUsedError';
  }
}

/** What a row says of where its token stands in the tree. */
type Position = Pick<
  Parameters<Ledger['insert']>[0],
  | 'kind'
  | 'nodeId'
  | 'depth'
  | 'agentId'
  | 'parentJti'
  | 'parentNodeId'
  | 'originJti'
  | 'originClientId'
  | 'sessionRef'
>;

/**
 * Whether an exchange of `subject` by `clientId` under `proofKey` is a narrow
 * (ADR-014 §4): the same client and the same key, so the new token stays in the
 * node of the one it is made from. The ledger asks it of the parent's row, and
 * the token endpoint of the subject token's claims, before it signs (#1691): a
 * bound token's `cnf.jkt` is its row's `instanceJkt`.
 */
export function isNarrow(
  subject: {
    readonly clientId?: string;
    readonly instanceJkt?: string | null;
  },
  clientId: string,
  proofKey: string | undefined
): boolean {
  return (
    proofKey !== undefined &&
    subject.instanceJkt === proofKey &&
    subject.clientId === clientId
  );
}

/** `row`, unless there is none or it is revoked. */
function live(row: LedgerRow | undefined): LedgerRow {
  if (row === undefined || row.revokedAt !== null) throw new TreeEndedError();
  return row;
}

/** A mint, with what its token says where the token is not signed yet. */
type Mint = Pick<TreeToken, 'realmId' | 'treeId' | 'proofKey' | 'mint'> & {
  /** The client the token is for. */
  readonly clientId: string;
};

/** How the rows a position rests on are read: under their locks, or as they are. */
interface LedgerReads {
  readonly root: () => Promise<LedgerRow | undefined>;
  readonly byJti: (jti: string) => Promise<LedgerRow | undefined>;
  readonly tx?: EventTransaction;
}

/**
 * The node that an exchange under `proofKey` joins, or `undefined` when it starts
 * one (ADR-014 §4, GATE 3d). A key names one node of a tree for good: another
 * client, or a child of another parent, never gets a token of it, and a revoked
 * node gets none again.
 *
 * A node whose last token expired is not renewed by a spawn assertion: the
 * parent starts the child again, under a new key. An agent that holds its token
 * under no key needs no assertion, and may come back to its node with the key it
 * keeps. The node then counts as a new one, so that no more of them come to life
 * than a tree may have.
 */
async function nodeToJoin(
  ledger: Ledger,
  { realmId, treeId, proofKey, mint, clientId }: Mint,
  parent: LedgerRow,
  { tx }: LedgerReads
): Promise<Pick<Position, 'nodeId' | 'depth'> | undefined> {
  const now = Date.now();
  // A token under no key is a node by itself.
  const node =
    proofKey === undefined
      ? undefined
      : await ledger.findNode(realmId, { treeId, instanceJkt: proofKey }, tx);
  if (node !== undefined) {
    if (node.revoked) throw new SpawnRefusedError('spawn_node_revoked');
    if (node.clientId !== clientId)
      throw new SpawnRefusedError('spawn_node_of_another_client');
    if (node.parentNodeId !== parent.nodeId)
      throw new SpawnRefusedError('spawn_node_of_another_parent');
    if (node.expiresAt > now) return node;
    if (mint.kind === 'exchange' && mint.spawnReceipt !== undefined)
      throw new SpawnRefusedError('spawn_node_expired');
  } else if (parent.depth >= MAX_DELEGATION_DEPTH) {
    throw new SpawnRefusedError('spawn_too_deep');
  }
  const liveNodes = await ledger.countLiveNodes(realmId, treeId, now, tx);
  if (liveNodes >= env.AGENT_TREE_MAX_LIVE_NODES)
    throw new SpawnRefusedError('spawn_too_many_nodes');
  return node;
}

/** Where a token stands in its tree, as `reads` has the rows it rests on. */
async function positionOf(
  ledger: Ledger,
  of: Mint,
  reads: LedgerReads
): Promise<Position> {
  const { mint, clientId, proofKey } = of;
  if (mint.kind === 'root') {
    return {
      kind: 'root',
      nodeId: randomUUID(),
      depth: 0,
      originJti: mint.origin?.jti,
      originClientId: mint.origin?.clientId,
      sessionRef: mint.sessionRef,
      agentId: mint.agentId,
    };
  }

  const root = live(await reads.root());
  const { agentId } = root;
  // Whatever key it proves: the refresh token of a confidential client is bound
  // to the client and not to a key (ADR-014 §3).
  if (mint.kind === 'refresh')
    return { kind: 'refresh', nodeId: root.nodeId, depth: 0, agentId };

  const parent = live(
    mint.parentJti === undefined ? undefined : await reads.byJti(mint.parentJti)
  );
  const derived = {
    agentId,
    parentJti: parent.jti,
    parentNodeId: parent.nodeId,
  };
  const newNode = { nodeId: randomUUID(), depth: parent.depth + 1 };
  if (mint.kind === 'id-jag') return { ...derived, ...newNode, kind: 'id-jag' };
  if (isNarrow(parent, clientId, proofKey)) {
    // Only a token that is narrowed itself can have been so too often.
    if (parent.kind === 'narrow') {
      const path = await ledger.findPath(of.realmId, parent.jti, reads.tx);
      if (path === undefined) throw new TreeEndedError();
      if (path.narrows >= MAX_NARROWS_IN_A_ROW)
        throw new SpawnRefusedError('narrowed_too_often');
    }
    const { nodeId, depth } = parent;
    return { ...derived, nodeId, depth, kind: 'narrow' };
  }
  const { nodeId, depth } =
    (await nodeToJoin(ledger, of, parent, reads)) ?? newNode;
  return { ...derived, nodeId, depth, kind: 'spawn' };
}

/**
 * Whether the tree would take a mint now: the checks of {@link recordTreeToken}
 * without its locks. What refuses a request is so told before its other faults
 * are (ADR-014 §4, "Errors"), and before a token is signed. Only the check under
 * the locks counts, so every mint still goes through that one.
 *
 * @throws {TreeEndedError} or {SpawnRefusedError} as {@link recordTreeToken}
 */
export async function assertTreeTakes(
  fastify: FastifyInstance,
  mint: Mint
): Promise<void> {
  const ledger = fastify.repositories.agentTokenLedger;
  await positionOf(ledger, mint, {
    root: () => ledger.findRoot(mint.realmId, mint.treeId),
    byJti: (jti) => ledger.findByJti(mint.realmId, jti),
  });
}

/**
 * {@link positionOf} under the locks of the tree's root row and of the parent's.
 * The root's lock makes the mints of one tree take turns: two at once that show
 * it a new key make one node, the last free place of a tree goes to one of them,
 * and one that waited for a revocation reads what that wrote.
 */
const lockedPositionOf = (
  ledger: Ledger,
  mint: Mint,
  tx: EventTransaction
): Promise<Position> =>
  positionOf(ledger, mint, {
    root: () => ledger.lockRoot(mint.realmId, mint.treeId, tx),
    byJti: (jti) => ledger.lockByJti(mint.realmId, jti, tx),
    tx,
  });

/**
 * Hold a token that starts a node or a tree to what its client may have now (#1725).
 * The client was read before the token was signed. Its deletion, its suspension or a
 * lower mode may have ended its nodes since, and would miss this one. A refresh needs
 * no such check: what ends its tree revokes the root's row, which it reads.
 *
 * @throws {TreeEndedError} when the client is gone or suspended, or the token holds an
 *   agent mode above the one the client has
 */
async function assertClientMayHold(
  fastify: FastifyInstance,
  {
    realmId,
    clientId,
    scope,
  }: {
    readonly realmId: string;
    readonly clientId: string;
    readonly scope: string | undefined;
  },
  tx: EventTransaction
): Promise<void> {
  const client = await fastify.repositories.oauthClients.lockForTreeToken(
    realmId,
    clientId,
    tx
  );
  if (
    client === undefined ||
    client.suspended ||
    findExceedingAgentScopesForClient(scope, client).length > 0
  )
    throw new TreeEndedError();
}

/**
 * Write the row of a token that was just signed. Every mint in a tree calls it,
 * in the transaction that issues the token and after the refresh token of the
 * grant is stored (the lock order above). Sign before that transaction, never in
 * it: a hybrid signature may wait for the signing pool, and the locks would wait
 * with it.
 *
 * The repeat of a refresh revokes the one token it replaces here, under the lock of
 * the root's row, and no walk runs: that would end the tree.
 *
 * @throws {TreeEndedError} when a row the token comes from is revoked or unknown, or
 *   its client may not have it any more
 * @throws {SpawnRefusedError} when the tree takes no such node
 * @throws {RefreshUsedError} when the token that a repeat replaces was used
 */
export async function recordTreeToken(
  fastify: FastifyInstance,
  token: TreeToken,
  tx: EventTransaction
): Promise<void> {
  const ledger = fastify.repositories.agentTokenLedger;
  // Not verified: this process signed it a moment ago. The table refuses a row
  // that lacks a member the casts below promise.
  const claims = decodeJwt<{
    client_id: string;
    scope?: string;
    authorization_details?: AgentTaskDetail[];
  }>(token.token);
  if (token.mint.kind !== 'refresh')
    await assertClientMayHold(
      fastify,
      {
        realmId: token.realmId,
        clientId: claims.client_id,
        scope: claims.scope,
      },
      tx
    );
  const position = await lockedPositionOf(
    ledger,
    { ...token, clientId: claims.client_id },
    tx
  );
  if (
    token.mint.kind === 'refresh' &&
    token.mint.replaces !== undefined &&
    !(await ledger.revokeUnusedRefresh(token.realmId, token.mint.replaces, tx))
  ) {
    throw new RefreshUsedError();
  }
  await ledger.insert(
    {
      ...position,
      jti: claims.jti as string,
      treeId: token.treeId,
      realmId: token.realmId,
      userId: token.userId,
      clientId: claims.client_id,
      instanceJkt: token.proofKey,
      scope: claims.scope?.split(' ') ?? [],
      aud: [claims.aud ?? []].flat(),
      authorizationDetails: claims.authorization_details,
      spawnReceipt:
        token.mint.kind === 'refresh'
          ? undefined
          : (token.mint.spawnReceipt as Record<string, unknown> | undefined),
      issuedAt: (claims.iat as number) * 1000,
      expiresAt: (claims.exp as number) * 1000,
    },
    tx
  );
}
