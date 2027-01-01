import { randomUUID } from 'node:crypto';

import type { AgentTaskDetail } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { decodeJwt } from 'jose';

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
 * 1. the row of a client or an agent that is being changed or named, then an
 *    authorization code's row;
 * 2. the person's token lock (`lockUserTokens`: shared to issue, exclusive to
 *    end);
 * 3. the client's token lock with the realm's (`lockClientTokens`);
 * 4. the tree's `refresh_tokens` rows;
 * 5. the tree's root row, then the parent's row, then any other row of the tree;
 * 6. the admin audit chain.
 *
 * Several trees go by `tree_id`. A row that is being deleted is locked after 2
 * and 3: an insert that holds one of those locks still needs that row for its
 * foreign key. No trigger and no database function takes 2 or 3, because it runs
 * when rows are locked already.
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
    }
  | { readonly kind: 'refresh' }
  | {
      /** What an exchange of a token of the tree gives: an access token, or an ID-JAG. */
      readonly kind: 'exchange' | 'id-jag';
      /** The `jti` of the subject token. */
      readonly parentJti: string | undefined;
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
 * the ledger has none. Thrown in the transaction of the mint, which so rolls
 * back; the caller answers `invalid_grant` or `invalid_request`.
 */
export class TreeEndedError extends Error {
  constructor() {
    super('the Authority Tree has ended, or the ledger does not know it');
    this.name = 'TreeEndedError';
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

/**
 * Where a token stands in its tree, decided under the locks of the tree's root
 * row and of its parent's. The root's lock makes the mints of one tree take
 * turns: two at once that show it a new key make one node, and one that waited
 * for a revocation reads what that wrote.
 */
async function positionOf(
  ledger: Ledger,
  { realmId, treeId, proofKey, mint }: TreeToken,
  clientId: string,
  tx: EventTransaction
): Promise<Position> {
  if (mint.kind === 'root') {
    return {
      kind: 'root',
      nodeId: randomUUID(),
      depth: 0,
      originJti: mint.origin?.jti,
      originClientId: mint.origin?.clientId,
      sessionRef: mint.sessionRef,
    };
  }

  const root = live(await ledger.lockRoot(realmId, treeId, tx));
  const { agentId } = root;
  // Whatever key it proves: the refresh token of a confidential client is bound
  // to the client and not to a key (ADR-014 §3).
  if (mint.kind === 'refresh')
    return { kind: 'refresh', nodeId: root.nodeId, depth: 0, agentId };

  const parent = live(
    mint.parentJti === undefined
      ? undefined
      : await ledger.lockByJti(realmId, mint.parentJti, tx)
  );
  const derived = {
    agentId,
    parentJti: parent.jti,
    parentNodeId: parent.nodeId,
  };
  const newNode = { nodeId: randomUUID(), depth: parent.depth + 1 };
  if (mint.kind === 'id-jag') return { ...derived, ...newNode, kind: 'id-jag' };
  // A token under no key is a node by itself.
  if (proofKey === undefined) return { ...derived, ...newNode, kind: 'spawn' };
  if (isNarrow(parent, clientId, proofKey)) {
    const { nodeId, depth } = parent;
    return { ...derived, nodeId, depth, kind: 'narrow' };
  }
  const node = await ledger.findNode(
    realmId,
    { treeId, instanceJkt: proofKey, clientId },
    tx
  );
  if (node === undefined) return { ...derived, ...newNode, kind: 'spawn' };
  // A revoked node gets no token again (ADR-014 §4, GATE 3d).
  const { nodeId, depth } = live(node);
  return { ...derived, nodeId, depth, kind: 'spawn' };
}

/**
 * Write the row of a token that was just signed. Every mint in a tree calls it,
 * in the transaction that issues the token and after the refresh token of the
 * grant is stored (the lock order above). Sign before that transaction, never in
 * it: a hybrid signature may wait for the signing pool, and the locks would wait
 * with it.
 *
 * @throws {TreeEndedError} when a row the token comes from is revoked or unknown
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
  await ledger.insert(
    {
      ...(await positionOf(ledger, token, claims.client_id, tx)),
      jti: claims.jti as string,
      treeId: token.treeId,
      realmId: token.realmId,
      userId: token.userId,
      clientId: claims.client_id,
      instanceJkt: token.proofKey,
      scope: claims.scope?.split(' ') ?? [],
      aud: [claims.aud ?? []].flat(),
      authorizationDetails: claims.authorization_details,
      issuedAt: (claims.iat as number) * 1000,
      expiresAt: (claims.exp as number) * 1000,
    },
    tx
  );
}
