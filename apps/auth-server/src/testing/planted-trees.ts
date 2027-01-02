import { randomUUID } from 'node:crypto';

import type { FastifyInstance } from 'fastify';

/** One node of a planted tree. */
export interface PlantedNode {
  /** The `client_id` of its client, which the realm need not hold. */
  readonly client: string;
  /** The node that started it; the root has none. */
  readonly under?: string;
  /** What its token holds; `read` alone unless it says otherwise. */
  readonly scope?: readonly string[];
}

/** An Authority Tree in the ledger. */
export interface PlantedTree {
  /** The names of its nodes that have not ended, by depth. */
  readonly left: () => Promise<string[]>;
  /** Why each of its ends came about, oldest first. */
  readonly reasons: () => Promise<string[]>;
}

/**
 * Write an Authority Tree of these nodes, the root first, straight into the ledger,
 * each with a token that lives for an hour: for a suite of what writes clients,
 * whose server starts no tree (#1725). A tree of real tokens is `buildTree` in
 * `authority-trees.ts`.
 */
export async function plantTree(
  app: FastifyInstance,
  realmId: string,
  nodes: Readonly<Record<string, PlantedNode>>
): Promise<PlantedTree> {
  const treeId = randomUUID();
  const userId = randomUUID();
  const planted = new Map<
    string,
    { readonly jti: string; readonly nodeId: string; readonly depth: number }
  >();
  for (const [name, { client, under, scope = ['read'] }] of Object.entries(
    nodes
  )) {
    const parent = under === undefined ? undefined : planted.get(under);
    const place = {
      jti: randomUUID(),
      nodeId: randomUUID(),
      depth: parent === undefined ? 0 : parent.depth + 1,
    };
    planted.set(name, place);
    await app.repositories.agentTokenLedger.insert({
      ...place,
      treeId,
      realmId,
      userId,
      kind: parent === undefined ? 'root' : 'spawn',
      clientId: client,
      parentJti: parent?.jti,
      parentNodeId: parent?.nodeId,
      // By which `left` names the node.
      spawnReceipt: { name },
      scope: [...scope],
      aud: ['https://api.example.com'],
      issuedAt: Date.now(),
      expiresAt: Date.now() + 3_600_000,
    });
  }
  return {
    left: async () => {
      const { rows } = await app.dbPool.query<{ name: string }>(
        `SELECT spawn_receipt->>'name' AS name FROM agent_token_ledger
          WHERE tree_id = $1 AND revoked_at IS NULL ORDER BY depth, 1`,
        [treeId]
      );
      return rows.map(({ name }) => name);
    },
    reasons: async () => {
      const { rows } = await app.dbPool.query<{ reason: string }>(
        'SELECT reason FROM agent_tree_ends WHERE tree_id = $1 ORDER BY id',
        [treeId]
      );
      return rows.map(({ reason }) => reason);
    },
  };
}
