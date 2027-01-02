/**
 * Real-Postgres integration tests for the agent token ledger (ADR-014 §2,
 * #1672).
 *
 * What only a database can prove: a tree has one root; the session id of a
 * program stands on a root alone, in printable ASCII; a row outlives the
 * account, the client and the refresh family, and goes with its realm; the path
 * above a token is read whole and in its realm alone (#1690); and the
 * two purges delete what is past the retention and nothing a tree that goes on
 * needs. The grants of the roles are held by
 * `../database-users/database-users.integration.test.ts`.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomBytes, randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { AgentTokenKind } from '../schema/enums';
import {
  type AgentTokenLedgerRepository,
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
const HOUR = 60 * 60_000;
const EXPIRED_BEFORE = NOW - 90 * 24 * HOUR;
/** The expiry of a token past the retention, of one within it, and of one still live. */
const OLD = EXPIRED_BEFORE - HOUR;
const EXPIRED = NOW - HOUR;
const LIVE = NOW + HOUR;
const PURGE = { expiredBefore: EXPIRED_BEFORE, now: NOW, limit: 100 };
const KEY = 'k'.repeat(43);

describe('the agent token ledger (real Postgres, #1672)', () => {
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

  /** A row of a tree, written; its `jti`. */
  async function mint(
    treeId: string,
    kind: AgentTokenKind,
    row: Partial<NewAgentTokenLedgerRow> = {}
  ): Promise<string> {
    const { jti } = await ledger.insert({
      jti: randomUUID(),
      treeId,
      nodeId: randomUUID(),
      realmId,
      userId,
      kind,
      clientId: 'agent',
      scope: ['read'],
      aud: ['https://api.example.com'],
      depth: 0,
      issuedAt: NOW - HOUR,
      expiresAt: LIVE,
      ...row,
    });
    return jti;
  }

  /** A refresh token that names the tree. */
  function refreshToken(
    treeId: string,
    state: { readonly expiresAt: number; readonly revoked?: boolean }
  ) {
    return createRefreshTokensRepository(db()).create({
      userId,
      oauthClientId: clientRowId,
      tokenHash: randomBytes(32).toString('hex'),
      familyCreatedAt: OLD,
      familySessionExpiresAt: null,
      consentBasis: 'user',
      authTime: null,
      amr: null,
      upstream: null,
      treeId,
      grantedAud: ['https://api.example.com'],
      authorizationDetails: null,
      agentId: null,
      ...state,
    });
  }

  /** The `jti` of every row of the tree. */
  async function rowsOf(treeId: string): Promise<string[]> {
    const { rows } = await pool().query<{ jti: string }>(
      'SELECT jti FROM agent_token_ledger WHERE tree_id = $1',
      [treeId]
    );
    return rows.map(({ jti }) => jti).sort();
  }

  /** The constraint that refuses a write. */
  async function refusal(write: Promise<unknown>): Promise<string> {
    const error = await write.then(
      () => {
        throw new Error('expected the database to refuse the row');
      },
      (reason: { cause?: { constraint?: string }; constraint?: string }) =>
        reason
    );
    return defined(error.cause?.constraint ?? error.constraint);
  }

  it('gives a tree one root row', async () => {
    const tree = randomUUID();
    await mint(tree, 'root');
    await mint(tree, 'refresh');

    expect(await refusal(mint(tree, 'root'))).toBe(
      'idx_agent_token_ledger_root_unique'
    );
    await mint(randomUUID(), 'root');
  });

  it('takes a session id on a root row alone, of at most 128 printable ASCII characters', async () => {
    const root = await mint(randomUUID(), 'root', {
      sessionRef: '~ '.repeat(64),
    });
    expect((await ledger.findByJti(realmId, root))?.sessionRef).toHaveLength(
      128
    );

    for (const [kind, sessionRef] of [
      ['refresh', 'session-1'],
      ['spawn', 'session-1'],
      ['root', 'x'.repeat(129)],
      ['root', 'session\u0007'],
      ['root', 'session\n'],
      ['root', 'sessioñ'],
      ['root', ''],
    ] as const) {
      expect(
        await refusal(mint(randomUUID(), kind, { sessionRef })),
        `${kind} ${JSON.stringify(sessionRef)}`
      ).toBe('agent_token_ledger_session_ref_of_root');
    }
  });

  it('refuses a parent on a root or a refresh, and an origin anywhere but on a root', async () => {
    const origin = { originJti: randomUUID(), originClientId: 'app' };
    await mint(randomUUID(), 'root', origin);

    for (const kind of ['root', 'refresh'] as const) {
      expect(
        await refusal(mint(randomUUID(), kind, { parentJti: randomUUID() }))
      ).toBe('agent_token_ledger_parent_of_derived');
      expect(
        await refusal(mint(randomUUID(), kind, { parentNodeId: randomUUID() }))
      ).toBe('agent_token_ledger_parent_of_derived');
    }
    expect(await refusal(mint(randomUUID(), 'spawn', origin))).toBe(
      'agent_token_ledger_origin_of_root'
    );
    expect(
      await refusal(mint(randomUUID(), 'root', { originJti: origin.originJti }))
    ).toBe('agent_token_ledger_origin_of_root');
  });

  it('keeps its rows when the refresh family, the client and the account are deleted, and loses them with the realm', async () => {
    const tree = randomUUID();
    const rows = [await mint(tree, 'root'), await mint(tree, 'refresh')].sort();
    await refreshToken(tree, { expiresAt: LIVE });

    for (const deletion of [
      'DELETE FROM refresh_tokens',
      'DELETE FROM oauth_clients',
      'DELETE FROM users',
    ]) {
      expect((await pool().query(deletion)).rowCount, deletion).toBe(1);
      expect(await rowsOf(tree), deletion).toEqual(rows);
    }

    await pool().query('DELETE FROM realms WHERE id = $1', [realmId]);
    expect(await rowsOf(tree)).toEqual([]);
  });

  it('finds a token, a root and a node in their own realm alone', async () => {
    const other = (await createRealmsRepository(db()).create({ name: 'other' }))
      .id;
    const tree = randomUUID();
    const parentNodeId = randomUUID();
    const root = await mint(tree, 'root', { nodeId: parentNodeId });
    const nodeId = randomUUID();
    const node = { treeId: tree, instanceJkt: KEY };
    const child = { nodeId, instanceJkt: KEY, depth: 1 };
    const below = { ...child, parentJti: root, parentNodeId };
    await mint(tree, 'spawn', { ...below, issuedAt: NOW - 2 * HOUR });
    const renewed = await mint(tree, 'spawn', { ...below, expiresAt: EXPIRED });
    // The newest row of the node, whose parent is in the node itself.
    await mint(tree, 'narrow', {
      ...child,
      parentJti: renewed,
      parentNodeId: nodeId,
      issuedAt: NOW - 1,
      expiresAt: EXPIRED,
    });

    // A leaf of its own, though its request proved the key.
    await mint(tree, 'id-jag', {
      instanceJkt: KEY,
      parentJti: renewed,
      depth: 2,
      issuedAt: NOW,
    });

    // As its tokens say together: the last of them to expire is the first.
    expect(await ledger.findNode(realmId, node)).toEqual({
      nodeId,
      clientId: 'agent',
      parentNodeId,
      depth: 1,
      revoked: false,
      expiresAt: LIVE,
    });
    expect(await ledger.findRoot(realmId, tree)).toMatchObject({ jti: root });
    expect(await ledger.findRoot(other, tree)).toBeUndefined();
    await db().transaction(async (tx) => {
      expect(await ledger.lockRoot(realmId, tree, tx)).toMatchObject({
        jti: root,
      });
      expect(await ledger.lockByJti(realmId, renewed, tx)).toMatchObject({
        parentJti: root,
      });
      expect(await ledger.lockRoot(other, tree, tx)).toBeUndefined();
      expect(await ledger.lockByJti(other, renewed, tx)).toBeUndefined();
    });
    expect(await ledger.findByJti(other, root)).toBeUndefined();
    expect(await ledger.findNode(other, node)).toBeUndefined();
    for (const change of [
      { instanceJkt: 'j'.repeat(43) },
      { treeId: randomUUID() },
    ]) {
      expect(
        await ledger.findNode(realmId, { ...node, ...change })
      ).toBeUndefined();
    }
  });

  it('says that a node was revoked when any of its tokens was, whichever it is', async () => {
    const tree = randomUUID();
    const child = { nodeId: randomUUID(), instanceJkt: KEY, depth: 1 };
    const revokedOf = async () =>
      (await ledger.findNode(realmId, { treeId: tree, instanceJkt: KEY }))
        ?.revoked;

    await mint(tree, 'spawn', { ...child, issuedAt: NOW - 2 * HOUR });
    expect(await revokedOf()).toBe(false);
    const narrowed = await mint(tree, 'narrow', {
      ...child,
      issuedAt: NOW - 3 * HOUR,
      revokedAt: NOW,
    });
    expect(await revokedOf()).toBe(true);
    await pool().query('DELETE FROM agent_token_ledger WHERE jti = $1', [
      narrowed,
    ]);
    expect(await revokedOf()).toBe(false);
  });

  it('counts the live nodes of one tree of one realm: each once, and none that is over', async () => {
    const tree = randomUUID();
    const count = (realm = realmId, treeId = tree) =>
      ledger.countLiveNodes(realm, treeId, NOW);
    expect(await count()).toBe(0);

    const nodeId = randomUUID();
    await mint(tree, 'root', { nodeId });
    await mint(tree, 'refresh', { nodeId });
    await mint(tree, 'spawn');
    // Another tree's, an expired one, one that expires now, a revoked one and an ID-JAG.
    await mint(randomUUID(), 'root');
    await mint(tree, 'spawn', { expiresAt: EXPIRED });
    await mint(tree, 'spawn', { expiresAt: NOW });
    await mint(tree, 'spawn', { revokedAt: NOW });
    await mint(tree, 'id-jag');

    expect(await count()).toBe(2);
    expect(await count(randomUUID())).toBe(0);
    await db().transaction(async (tx) => {
      expect(await ledger.countLiveNodes(realmId, tree, NOW, tx)).toBe(2);
    });
  });

  it('reads where a token stands: its node, and the tokens it comes from, root first', async () => {
    const tree = randomUUID();
    const nodeId = randomUUID();
    await mint(tree, 'root', { nodeId, issuedAt: NOW - 9 * HOUR });
    // The root's node goes on with its refresh, which has no parent.
    const refreshed = await mint(tree, 'refresh', {
      nodeId,
      issuedAt: NOW - 8 * HOUR,
      expiresAt: OLD,
    });
    // The agent the tree roots in, as its row has it (#1696).
    const agentId = randomUUID();
    const child = { nodeId: randomUUID(), depth: 1, clientId: 'aide', agentId };
    const spawned = await mint(tree, 'spawn', {
      ...child,
      parentJti: refreshed,
      issuedAt: NOW - 7 * HOUR,
      instanceJkt: KEY,
      scope: ['read', 'write'],
      revokedAt: NOW,
    });
    const narrowed = await mint(tree, 'narrow', {
      ...child,
      parentJti: spawned,
    });
    // Another child of the same token is above neither.
    await mint(tree, 'spawn', { parentJti: refreshed, depth: 1 });

    const above = [
      {
        jti: refreshed,
        clientId: 'agent',
        instanceJkt: null,
        scope: ['read'],
        issuedAt: NOW - 8 * HOUR,
      },
      {
        jti: spawned,
        clientId: 'aide',
        instanceJkt: KEY,
        scope: ['read', 'write'],
        issuedAt: NOW - 7 * HOUR,
      },
    ];
    expect(await ledger.findPath(realmId, refreshed)).toEqual({
      nodeId,
      parentJti: null,
      depth: 0,
      revokedAt: null,
      agentId: null,
      ancestors: [],
      nodeIds: [nodeId],
      narrows: 0,
    });
    expect(await ledger.findPath(realmId, spawned)).toEqual({
      nodeId: child.nodeId,
      parentJti: refreshed,
      depth: 1,
      revokedAt: NOW,
      agentId,
      ancestors: above.slice(0, 1),
      nodeIds: [nodeId, child.nodeId],
      narrows: 0,
    });
    expect(await ledger.findPath(realmId, narrowed)).toEqual({
      nodeId: child.nodeId,
      parentJti: spawned,
      depth: 1,
      revokedAt: null,
      agentId,
      ancestors: above,
      // The narrow stays in its node, which is named once.
      nodeIds: [nodeId, child.nodeId],
      narrows: 1,
    });
  });

  it('counts the narrows in a row that led to a token, up to the one its node was started or renewed with (#1700)', async () => {
    const tree = randomUUID();
    const row = [await mint(tree, 'root')];
    for (const kind of [
      'narrow',
      'narrow',
      'spawn',
      'narrow',
      'narrow',
      'narrow',
      'id-jag',
    ] as const)
      row.push(await mint(tree, kind, { parentJti: row.at(-1) }));

    const counted = await Promise.all(
      row.map(async (jti) => (await ledger.findPath(realmId, jti))?.narrows)
    );

    expect(counted).toEqual([0, 1, 2, 0, 1, 2, 3, 0]);
  });

  it('reads the whole path of a token, and none of a token of another realm or of no row', async () => {
    const other = (await createRealmsRepository(db()).create({ name: 'other' }))
      .id;
    const tree = randomUUID();
    const path = [await mint(tree, 'root')];
    // The most the mints allow: four spawns, and eight narrows in each node.
    for (let above = 1; above <= 44; above++)
      path.push(await mint(tree, 'narrow', { parentJti: path.at(-1) }));
    const last = defined(path.at(-1));

    const found = defined(await ledger.findPath(realmId, last));
    expect(found.ancestors.map(({ jti }) => jti)).toEqual(path.slice(0, -1));
    expect(found.parentJti).toBe(path.at(-2));

    expect(await ledger.findPath(other, last)).toBeUndefined();
    expect(await ledger.findPath(realmId, randomUUID())).toBeUndefined();
  });

  it('deletes a tree whole, once it has no newer row and no live refresh token', async () => {
    const newer = randomUUID();
    await mint(newer, 'root', { expiresAt: OLD });
    await mint(newer, 'refresh', { expiresAt: EXPIRED });
    const named = randomUUID();
    await mint(named, 'root', { expiresAt: OLD });
    await refreshToken(named, { expiresAt: LIVE });
    const ended = randomUUID();
    const root = await mint(ended, 'root', { expiresAt: OLD });
    await mint(ended, 'spawn', { parentJti: root, expiresAt: OLD });
    await refreshToken(ended, { expiresAt: EXPIRED });
    await refreshToken(ended, { expiresAt: LIVE, revoked: true });

    expect(await ledger.deleteEndedTrees(PURGE)).toBe(2);

    expect(await rowsOf(ended)).toEqual([]);
    expect(await rowsOf(newer)).toHaveLength(2);
    expect(await rowsOf(named)).toHaveLength(1);
    expect(await ledger.deleteEndedTrees(PURGE)).toBe(0);

    // The family ends, and nothing holds the tree any more.
    await pool().query('UPDATE refresh_tokens SET revoked = true');
    expect(await ledger.deleteEndedTrees(PURGE)).toBe(1);
    expect(await rowsOf(named)).toEqual([]);
  });

  it('keeps the root and the path to each unexpired row of a tree refreshed past the retention, which goes on', async () => {
    const tree = randomUUID();
    const nodeId = randomUUID();
    const root = await mint(tree, 'root', { nodeId, expiresAt: OLD });
    await refreshToken(tree, { expiresAt: LIVE });
    // Old renewals and an old leaf, which nothing live descends from.
    await mint(tree, 'refresh', { nodeId, expiresAt: OLD });
    const above = await mint(tree, 'refresh', { nodeId, expiresAt: OLD });
    const parent = await mint(tree, 'spawn', {
      parentJti: above,
      depth: 1,
      expiresAt: OLD,
    });
    await mint(tree, 'spawn', { parentJti: parent, depth: 2, expiresAt: OLD });
    const live = await mint(tree, 'spawn', { parentJti: parent, depth: 2 });
    // Expired, but within the retention.
    const recent = await mint(tree, 'refresh', { nodeId, expiresAt: EXPIRED });

    expect(await ledger.deleteEndedTrees(PURGE)).toBe(0);
    // Batch after batch, as the job asks: a row that stays never fills one.
    expect(await ledger.deleteOldRows({ ...PURGE, limit: 1 })).toBe(1);
    expect(await ledger.deleteOldRows({ ...PURGE, limit: 1 })).toBe(1);
    expect(await ledger.deleteOldRows({ ...PURGE, limit: 1 })).toBe(0);
    expect(await rowsOf(tree)).toEqual(
      [root, above, parent, live, recent].sort()
    );

    // What the next refresh, spawn and introspection ask of the ledger.
    await db().transaction(async (tx) => {
      const held = defined(await ledger.lockRoot(realmId, tree, tx));
      const refreshed = await ledger.insert(
        {
          ...held,
          jti: randomUUID(),
          kind: 'refresh',
          issuedAt: NOW,
          expiresAt: LIVE,
        },
        tx
      );
      expect(refreshed.nodeId).toBe(nodeId);
      const from = defined(await ledger.lockByJti(realmId, live, tx));
      await ledger.insert(
        {
          ...from,
          jti: randomUUID(),
          nodeId: randomUUID(),
          parentJti: from.jti,
          parentNodeId: from.nodeId,
          depth: from.depth + 1,
        },
        tx
      );
    });
    const parentOf = async (jti: string) =>
      (await ledger.findByJti(realmId, jti))?.parentJti;
    expect(await parentOf(live)).toBe(parent);
    expect(await parentOf(parent)).toBe(above);
    expect(await parentOf(above)).toBeNull();
  });

  it('deletes 20000 rows of one ended tree, and a chain of 20000 narrowed tokens, in seconds', async () => {
    const ended = randomUUID();
    const goesOn = randomUUID();
    await mint(ended, 'root', { expiresAt: OLD });
    await mint(goesOn, 'root');
    // Asked of each row, what may go would take minutes to say.
    await pool().query(
      `INSERT INTO agent_token_ledger
         (jti, tree_id, node_id, realm_id, user_id, kind, parent_jti, client_id, scope, aud, depth, issued_at, expires_at)
       SELECT md5(tree || n)::uuid, tree::uuid, $3::uuid, $4::uuid, $5::uuid, 'narrow', md5(tree || (n - 1))::uuid,
              'agent', '[]', '[]', 0, 1, $6::bigint
         FROM unnest(ARRAY[$1::text, $2::text]) AS tree, generate_series(1, 20000) AS n`,
      [ended, goesOn, randomUUID(), realmId, userId, OLD]
    );
    await pool().query('ANALYZE agent_token_ledger');

    expect(await ledger.deleteEndedTrees(PURGE)).toBe(20_001);
    expect(await ledger.deleteOldRows({ ...PURGE, limit: 50_000 })).toBe(
      20_000
    );
    expect(await rowsOf(goesOn)).toHaveLength(1);
  }, 30_000);

  it('leaves a tree whose root a mint has locked to a later run', async () => {
    const ended = randomUUID();
    await mint(ended, 'root', { expiresAt: OLD });
    const goesOn = randomUUID();
    await mint(goesOn, 'root');
    await mint(goesOn, 'refresh', { expiresAt: OLD });

    await db().transaction(async (tx) => {
      await ledger.lockRoot(realmId, ended, tx);
      await ledger.lockRoot(realmId, goesOn, tx);
      expect(await ledger.deleteEndedTrees(PURGE)).toBe(0);
      expect(await ledger.deleteOldRows(PURGE)).toBe(0);
    });

    expect(await ledger.deleteEndedTrees(PURGE)).toBe(1);
    expect(await ledger.deleteOldRows(PURGE)).toBe(1);
  });
});
