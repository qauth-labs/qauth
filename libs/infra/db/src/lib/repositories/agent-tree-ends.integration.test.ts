/**
 * Real-Postgres integration tests for the end of authority in an Authority Tree
 * (ADR-014 §6, #1702): the function `agent_tree_end` of migration 0153, the record
 * it writes, and what the denylist is repaired from.
 *
 * What only a database can prove: which rows an end reaches and which it leaves;
 * that a call that changed nothing records nothing; that one in another realm finds
 * nothing; that a child which commits while the walk waits for the tree is marked;
 * and what the locks are taken in front of. What the revocation endpoint answers is
 * in the auth server's `authority-tree-revocation.integration.test.ts`, and the
 * grants of the roles in `../database-users/database-users.integration.test.ts`.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomBytes, randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { DbClient } from '../../types';
import type { AgentTokenKind } from '../schema/enums';
import {
  type AgentTokenLedgerRepository,
  type AgentTreeEnding,
  createAgentTokenLedgerRepository,
  type NewAgentTokenLedgerRow,
} from './agent-token-ledger.repository';
import {
  createOAuthClientsRepository,
  createRealmsRepository,
  createRefreshTokensRepository,
  createUsersRepository,
} from './index';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

const NOW = 1_800_000_000_000;
const MINUTE = 60_000;

describe('the end of authority in an Authority Tree (real Postgres, #1702)', () => {
  let ctx: IntegrationDb | undefined;
  let ledger: AgentTokenLedgerRepository;
  let realmId: string;
  let userId: string;
  let clientRowId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
    ledger = createAgentTokenLedgerRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
    realmId = (await createRealmsRepository(db()).create({ name: 'r' })).id;
    userId = (
      await createUsersRepository(db()).create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
    clientRowId = (
      await createOAuthClientsRepository(db()).create({
        realmId,
        clientId: 'agent',
        clientSecretHash: 'hash',
        name: 'Agent',
        redirectUris: ['https://agent.example.com/cb'],
        scopes: ['read'],
        grantTypes: ['authorization_code', 'refresh_token'],
      })
    ).id;
  });

  const db = () => defined(ctx).database.db;
  const pool = () => defined(ctx).database.pool;

  /** Write a row of a tree; its `jti`. */
  async function mint(
    treeId: string,
    nodeId: string,
    kind: AgentTokenKind,
    row: Partial<NewAgentTokenLedgerRow> = {},
    tx?: DbClient
  ): Promise<string> {
    const { jti } = await ledger.insert(
      {
        jti: randomUUID(),
        treeId,
        nodeId,
        realmId,
        userId,
        kind,
        clientId: 'agent',
        scope: ['read'],
        aud: ['https://api.example.com'],
        depth: 0,
        issuedAt: NOW - MINUTE,
        expiresAt: NOW + 10 * MINUTE,
        ...row,
      },
      tx
    );
    return jti;
  }

  /** A live refresh token of the tree. */
  const refreshToken = (treeId: string) =>
    createRefreshTokensRepository(db()).create({
      userId,
      oauthClientId: clientRowId,
      tokenHash: randomBytes(32).toString('hex'),
      familyCreatedAt: NOW,
      familySessionExpiresAt: null,
      consentBasis: 'user',
      authTime: null,
      amr: null,
      upstream: null,
      treeId,
      grantedAud: ['https://api.example.com'],
      authorizationDetails: null,
      agentId: null,
      expiresAt: NOW + 100 * MINUTE,
    });

  /**
   * A tree of a root that was refreshed, two children and a grandchild under the
   * first, which was renewed and narrowed its token. The first token of the root
   * and that of the first child have expired.
   */
  async function plant() {
    const treeId = randomUUID();
    const [root, first, second, grandchild, leaf] = Array.from(
      { length: 5 },
      () => randomUUID()
    ) as [string, string, string, string, string];
    const expired = { expiresAt: NOW - 1 };
    const rootToken = await mint(treeId, root, 'root', expired);
    const refreshed = await mint(treeId, root, 'refresh');
    const ofRoot = (parentJti: string) => ({
      parentJti,
      parentNodeId: root,
      depth: 1,
    });
    const firstToken = await mint(treeId, first, 'spawn', {
      ...ofRoot(rootToken),
      ...expired,
    });
    const renewed = await mint(treeId, first, 'spawn', ofRoot(refreshed));
    const narrowed = await mint(treeId, first, 'narrow', {
      parentJti: renewed,
      parentNodeId: first,
      depth: 1,
    });
    const secondToken = await mint(treeId, second, 'spawn', ofRoot(refreshed));
    const grandchildToken = await mint(treeId, grandchild, 'spawn', {
      parentJti: narrowed,
      parentNodeId: first,
      depth: 2,
    });
    const assertion = await mint(treeId, leaf, 'id-jag', {
      parentJti: grandchildToken,
      parentNodeId: grandchild,
      depth: 3,
    });
    await refreshToken(treeId);
    return {
      treeId,
      nodes: { root, first, second, grandchild },
      ofRoot: [rootToken, refreshed],
      ofFirst: [firstToken, renewed, narrowed],
      ofSecond: [secondToken],
      below: [grandchildToken, assertion],
    };
  }

  const end = (
    ending: Pick<AgentTreeEnding, 'treeId'> & Partial<AgentTreeEnding>
  ) =>
    db().transaction((tx) =>
      ledger.endTree(
        {
          realmId,
          endedBy: 'client:agent',
          reason: 'client_revocation',
          ...ending,
        },
        tx
      )
    );

  /** The `jti` of each revoked row of the tree. */
  async function revokedOf(treeId: string): Promise<string[]> {
    const { rows } = await pool().query<{ jti: string }>(
      `SELECT jti FROM agent_token_ledger
        WHERE tree_id = $1 AND revoked_at IS NOT NULL`,
      [treeId]
    );
    return rows.map(({ jti }) => jti).sort();
  }

  const refreshTokensOf = async (treeId: string) =>
    (
      await pool().query<{ revoked: boolean; reason: string | null }>(
        'SELECT revoked, revoked_reason AS reason FROM refresh_tokens WHERE tree_id = $1',
        [treeId]
      )
    ).rows;

  const ends = async () =>
    (
      await pool().query<Record<string, unknown>>(
        'SELECT * FROM agent_tree_ends ORDER BY id'
      )
    ).rows;

  it('ends a node with every token it had and everything below it, and leaves the rest', async () => {
    const tree = await plant();
    const other = await plant();
    const before = Date.now();

    const marked = await end({
      treeId: tree.treeId,
      nodeId: tree.nodes.first,
      jti: tree.ofFirst[0],
    });

    expect(marked).toBe(5);
    expect(await revokedOf(tree.treeId)).toEqual(
      [...tree.ofFirst, ...tree.below].sort()
    );
    expect(await revokedOf(other.treeId)).toEqual([]);
    expect(await refreshTokensOf(tree.treeId)).toEqual([
      { revoked: false, reason: null },
    ]);

    const row = defined(
      await ledger.findByJti(realmId, defined(tree.below[0]))
    );
    expect(row).toMatchObject({
      revokedBy: 'client:agent',
      revokeReason: 'client_revocation',
    });
    expect(row.revokedAt).toBeGreaterThanOrEqual(before);
    expect(await ends()).toEqual([
      {
        id: expect.any(String),
        tree_id: tree.treeId,
        realm_id: realmId,
        user_id: userId,
        node_id: tree.nodes.first,
        jti: tree.ofFirst[0],
        whole_tree: false,
        ended_by: 'client:agent',
        reason: 'client_revocation',
        ended_at: String(row.revokedAt),
        announced_at: null,
      },
    ]);
  });

  it.each([
    ['the node of the root, though its first token has expired', true],
    ['no node', false],
  ])('ends the whole tree with its refresh token for %s', async (_, named) => {
    const tree = await plant();
    const other = await plant();

    await end({
      treeId: tree.treeId,
      nodeId: named ? tree.nodes.root : undefined,
    });

    expect(await revokedOf(tree.treeId)).toEqual(
      [...tree.ofRoot, ...tree.ofFirst, ...tree.ofSecond, ...tree.below].sort()
    );
    expect(await refreshTokensOf(tree.treeId)).toEqual([
      { revoked: true, reason: 'client_revocation' },
    ]);
    expect(await refreshTokensOf(other.treeId)).toEqual([
      { revoked: false, reason: null },
    ]);
    expect(await ends()).toMatchObject([
      {
        tree_id: tree.treeId,
        node_id: named ? tree.nodes.root : null,
        jti: null,
        whole_tree: true,
      },
    ]);
  });

  it('marks what is left when more of a tree ends, and keeps who ended the rest', async () => {
    const tree = await plant();
    await end({
      treeId: tree.treeId,
      nodeId: tree.nodes.grandchild,
      endedBy: 'system',
    });

    expect(await end({ treeId: tree.treeId, nodeId: tree.nodes.first })).toBe(
      3
    );

    expect(
      await ledger.findByJti(realmId, defined(tree.below[0]))
    ).toMatchObject({ revokedBy: 'system' });
    expect(await ends()).toMatchObject([
      { node_id: tree.nodes.grandchild, ended_by: 'system' },
      { node_id: tree.nodes.first, ended_by: 'client:agent' },
    ]);
  });

  it('changes nothing and records nothing for what has ended, and for a tree or a node the realm does not have', async () => {
    const tree = await plant();
    const other = (await createRealmsRepository(db()).create({ name: 'other' }))
      .id;
    for (const ending of [
      { treeId: tree.treeId, realmId: other },
      { treeId: tree.treeId, nodeId: randomUUID() },
      { treeId: randomUUID() },
    ])
      expect(await end(ending)).toBe(0);
    expect(await revokedOf(tree.treeId)).toEqual([]);
    expect(await refreshTokensOf(tree.treeId)).toMatchObject([
      { revoked: false },
    ]);
    expect(await ends()).toEqual([]);

    await end({ treeId: tree.treeId });
    for (const nodeId of [undefined, ...Object.values(tree.nodes)])
      expect(await end({ treeId: tree.treeId, nodeId })).toBe(0);
    expect(await ends()).toHaveLength(1);
  });

  it('finds the child of a mint that holds the tree while it waits', async () => {
    const tree = await plant();
    const { first } = tree.nodes;
    let waiting: Promise<number> | undefined;
    const late = await db().transaction(async (tx) => {
      await ledger.lockRoot(realmId, tree.treeId, tx);
      waiting = end({ treeId: tree.treeId, nodeId: first });
      await expect
        .poll(
          async () => {
            const { rows } = await pool().query(
              `SELECT count(*)::int AS waiting FROM pg_stat_activity
                WHERE datname = current_database() AND wait_event_type = 'Lock'`
            );
            return rows[0]?.waiting;
          },
          { timeout: 10_000, interval: 10 }
        )
        .toBe(1);
      return mint(
        tree.treeId,
        randomUUID(),
        'spawn',
        { parentJti: tree.ofFirst[1], parentNodeId: first, depth: 2 },
        tx
      );
    });

    expect(await waiting).toBe(6);
    expect(await revokedOf(tree.treeId)).toContain(late);
  });

  it('refuses a transaction whose snapshot may be older than the last child', async () => {
    const { treeId } = await plant();
    for (const isolationLevel of ['repeatable read', 'serializable'] as const) {
      const refusal = await db()
        .transaction(
          (tx) =>
            ledger.endTree(
              {
                realmId,
                treeId,
                endedBy: 'system',
                reason: 'client_revocation',
              },
              tx
            ),
          { isolationLevel }
        )
        .then(
          () => undefined,
          (error: { code?: string; cause?: { code?: string } }) =>
            error.cause?.code ?? error.code
        );
      expect(refusal, isolationLevel).toBe('25000');
    }
    expect(await revokedOf(treeId)).toEqual([]);
  });

  it('has the time of bulk work, so that no limit meant for a request keeps a large tree alive', async () => {
    const { treeId } = await plant();
    await db().transaction(async (tx) => {
      await tx.execute(
        sql`select set_config(name, '1000', true) from unnest(array['statement_timeout', 'lock_timeout']) as name`
      );
      await ledger.endTree(
        { realmId, treeId, endedBy: 'system', reason: 'client_revocation' },
        tx
      );
      const { rows } = await tx.execute(
        sql`select current_setting('statement_timeout') as statement, current_setting('lock_timeout') as lock`
      );
      expect(rows).toEqual([{ statement: '1h', lock: '1h' }]);
    });
  });

  it('lists the revoked tokens that have not expired, of one tree or of all, page after page', async () => {
    const tree = await plant();
    const other = await plant();
    await end({ treeId: tree.treeId, nodeId: tree.nodes.first });
    await end({ treeId: other.treeId });
    /** All of them, read two at a time. */
    const list = async (of?: { realmId: string; treeId: string }) => {
      const found: string[] = [];
      let after;
      for (;;) {
        const page = await ledger.listRevoked({
          now: NOW,
          tree: of,
          after,
          limit: 2,
        });
        found.push(...page.map(({ jti }) => jti));
        after = page.at(-1);
        if (page.length < 2) return found;
      }
    };
    const unexpired = [...tree.ofFirst.slice(1), ...tree.below];

    expect((await list({ realmId, treeId: tree.treeId })).sort()).toEqual(
      [...unexpired].sort()
    );
    const all = await list();
    expect(all).toHaveLength(unexpired.length + 6);
    expect(new Set(all).size).toBe(all.length);
    expect(await list({ realmId: randomUUID(), treeId: tree.treeId })).toEqual(
      []
    );
    expect(await ledger.listRevoked({ now: NOW, limit: 1 })).toEqual([
      {
        jti: all[0],
        realmId,
        clientId: 'agent',
        expiresAt: NOW + 10 * MINUTE,
      },
    ]);
  });

  it('deletes the records from before the retention, a batch at a time, and a realm’s with the realm', async () => {
    const trees = [await plant(), await plant(), await plant()];
    for (const { treeId } of trees) await end({ treeId });
    const [oldest, older, recent] = (await ends()).map(({ id }) => id);
    for (const [id, endedAt] of [
      [oldest, NOW - 2],
      [older, NOW - 1],
      [recent, NOW],
    ])
      await pool().query(
        'UPDATE agent_tree_ends SET ended_at = $2 WHERE id = $1',
        [id, endedAt]
      );

    const purge = { expiredBefore: NOW, limit: 1 };
    expect(await ledger.deleteOldEnds(purge)).toBe(1);
    expect((await ends()).map(({ id }) => id)).toEqual([older, recent]);
    expect(await ledger.deleteOldEnds(purge)).toBe(1);
    expect(await ledger.deleteOldEnds(purge)).toBe(0);
    expect((await ends()).map(({ id }) => id)).toEqual([recent]);

    await pool().query('DELETE FROM realms WHERE id = $1', [realmId]);
    expect(await ends()).toEqual([]);
  });
});
