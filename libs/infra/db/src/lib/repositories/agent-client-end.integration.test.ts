/**
 * Real-Postgres integration tests for the triggers of migration 0158 (ADR-014 §6,
 * ADR-015 Decisions 1 and 2, #1725): an agent type that is deleted, suspended or
 * lowered loses its nodes, and a deleted account its Authority Trees.
 *
 * What only a database can prove: which nodes a write ends and which it leaves,
 * whoever makes it; that the count the admin API's previews show is what the write
 * then ends; that the client, its mode and the account stay when the walk fails; and
 * that a realm with live trees can be deleted. The admin API, a realm file, the
 * developer API and the races with a refresh are in the auth server's
 * `authority-tree-client-end.integration.test.ts`, and who may ask the count in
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
import { and, eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { setClientSuspension } from '../../scripts/client-suspension';
import type { NewOAuthClient, OAuthClientsRepository } from '../../types';
import { oauthClients, realms, users } from '../schema/core';
import {
  type AgentClientEnding,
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

const HOUR = 3_600_000;
const REALM = 'r';
/** The client that starts the trees, and the agent type whose nodes end. */
const HOST = 'host';
const WORKER = 'worker';

describe('the end of a client’s and an account’s nodes (real Postgres, #1725)', () => {
  let ctx: IntegrationDb | undefined;
  let ledger: AgentTokenLedgerRepository;
  let clients: OAuthClientsRepository;
  let realmId: string;
  let userId: string;
  let ids: Record<typeof HOST | typeof WORKER, string>;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
    ledger = createAgentTokenLedgerRepository(ctx.database.db);
    clients = createOAuthClientsRepository(ctx.database.db);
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
    realmId = (await createRealmsRepository(db()).create({ name: REALM })).id;
    userId = await person();
    ids = { [HOST]: await register(HOST), [WORKER]: await register(WORKER) };
  });

  const db = () => defined(ctx).database.db;
  const pool = () => defined(ctx).database.pool;

  const person = async () =>
    (
      await createUsersRepository(db()).create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;

  /** Store an agent type that may do anything. */
  const register = async (
    clientId: string,
    settings: Partial<NewOAuthClient> = {}
  ) =>
    (
      await clients.create({
        realmId,
        clientId,
        clientSecretHash: 'hash',
        name: clientId,
        redirectUris: [`https://${clientId}.example.com/cb`],
        scopes: ['read'],
        grantTypes: ['authorization_code', 'refresh_token'],
        isAgent: true,
        maxAgentMode: 'exec',
        ...settings,
      })
    ).id;

  /** One node of a planted tree. */
  interface Planted {
    readonly of: typeof HOST | typeof WORKER;
    /** The node that started it; the root has none. */
    readonly under?: string;
    readonly scope?: string[];
    readonly kind?: NewAgentTokenLedgerRow['kind'];
    /** Whether its access token has expired. */
    readonly expired?: boolean;
  }

  /** A tree of these nodes, the root first, with a live refresh token of the root. */
  async function plant(
    shape: Readonly<Record<string, Planted>>,
    { by = userId, refreshScope }: { by?: string; refreshScope?: string[] } = {}
  ): Promise<string> {
    const treeId = randomUUID();
    const planted = new Map<
      string,
      { jti: string; nodeId: string; depth: number }
    >();
    for (const [name, node] of Object.entries(shape)) {
      const above =
        node.under === undefined ? undefined : defined(planted.get(node.under));
      const row = {
        jti: randomUUID(),
        nodeId: randomUUID(),
        depth: above === undefined ? 0 : above.depth + 1,
      };
      planted.set(name, row);
      await ledger.insert({
        ...row,
        treeId,
        realmId,
        userId: by,
        kind: node.kind ?? (above === undefined ? 'root' : 'spawn'),
        clientId: node.of,
        // By which the tests tell what ended.
        spawnReceipt: { name },
        scope: node.scope ?? ['read'],
        aud: ['https://api.example.com'],
        parentJti: above?.jti,
        parentNodeId: above?.nodeId,
        issuedAt: Date.now() - HOUR,
        expiresAt: Date.now() + (node.expired === true ? -1 : HOUR),
      });
    }
    const root = defined(Object.values(shape)[0]);
    await createRefreshTokensRepository(db()).create({
      userId: by,
      oauthClientId: ids[root.of],
      tokenHash: randomBytes(32).toString('hex'),
      familyCreatedAt: Date.now(),
      familySessionExpiresAt: null,
      consentBasis: 'user',
      authTime: null,
      amr: null,
      upstream: null,
      treeId,
      grantedAud: ['https://api.example.com'],
      authorizationDetails: null,
      agentId: null,
      scopes: refreshScope ?? root.scope ?? ['read'],
      expiresAt: Date.now() + HOUR,
    });
    return treeId;
  }

  /** The names of the tree's nodes that are not revoked, and whether its refresh token is live. */
  async function standing(treeId: string) {
    const { rows } = await pool().query<{ name: string }>(
      `SELECT spawn_receipt->>'name' AS name FROM agent_token_ledger
        WHERE tree_id = $1 AND revoked_at IS NULL ORDER BY depth, 1`,
      [treeId]
    );
    const { rows: live } = await pool().query(
      'SELECT 1 FROM refresh_tokens WHERE tree_id = $1 AND NOT revoked',
      [treeId]
    );
    return {
      nodes: rows.map(({ name }) => name),
      refreshes: live.length === 1,
    };
  }

  /** What `agent_tree_ends` has of the tree. */
  const endsOf = async (treeId: string) =>
    (
      await pool().query<Record<string, unknown>>(
        `SELECT whole_tree, ended_by, reason FROM agent_tree_ends
          WHERE tree_id = $1 ORDER BY id`,
        [treeId]
      )
    ).rows;
  const ended = (reason: string, wholeTree: boolean) => ({
    whole_tree: wholeTree,
    ended_by: 'system',
    reason,
  });

  const counted = (...endings: AgentClientEnding[]) =>
    ledger.countNodesEnding(realmId, endings);

  /** A tree of {@link HOST}: a worker with a child of its own, and a child beside it. */
  const MIXED = {
    root: { of: HOST },
    worker: { of: WORKER, under: 'root' },
    below: { of: HOST, under: 'worker' },
    beside: { of: HOST, under: 'root' },
  } as const;
  /** A tree of {@link WORKER}, with a child of the other client. */
  const OWN = {
    root: { of: WORKER },
    child: { of: HOST, under: 'root' },
  } as const;

  describe('when a client is deleted or suspended', () => {
    const WRITES: readonly (readonly [
      what: string,
      reason: string,
      write: () => Promise<unknown>,
    ])[] = [
      [
        'deleted by the repository',
        'client_deleted',
        () => clients.delete(realmId, ids[WORKER]),
      ],
      [
        'deleted by a statement by hand',
        'client_deleted',
        () => db().delete(oauthClients).where(eq(oauthClients.id, ids[WORKER])),
      ],
      [
        'suspended by the admin API’s write',
        'client_suspended',
        () =>
          clients.updateByAdmin(realmId, ids[WORKER], {
            suspended: true,
            suspendedAt: Date.now(),
          }),
      ],
      [
        'suspended by the operator’s tool',
        'client_suspended',
        () =>
          setClientSuspension(db(), {
            realm: REALM,
            clientId: WORKER,
            suspend: true,
          }),
      ],
      [
        'suspended by a statement by hand',
        'client_suspended',
        () =>
          db()
            .update(oauthClients)
            .set({ suspended: true })
            .where(eq(oauthClients.id, ids[WORKER])),
      ],
    ];

    it.each(WRITES)(
      'ends its tree, and its node in another with what is below it: %s',
      async (_, reason, write) => {
        const own = await plant(OWN);
        const mixed = await plant(MIXED);
        const other = await plant({ root: { of: HOST } });
        // Two of its own tree, and the worker with the node below it.
        expect(await counted({ clientId: WORKER, keeps: null })).toBe(4);

        await write();

        expect(await standing(own)).toMatchObject({ nodes: [] });
        expect(await endsOf(own)).toEqual([ended(reason, true)]);
        expect(await standing(mixed)).toEqual({
          nodes: ['root', 'beside'],
          refreshes: true,
        });
        expect(await endsOf(mixed)).toEqual([ended(reason, false)]);
        expect(await standing(other)).toEqual({
          nodes: ['root'],
          refreshes: true,
        });
        expect(await endsOf(other)).toEqual([]);
        const { rows } = await pool().query(
          'SELECT 1 FROM refresh_tokens WHERE tree_id = $1 AND NOT revoked',
          [own]
        );
        expect(rows).toEqual([]);
      }
    );

    it('ends a tree whose root has nothing but its refresh token', async () => {
      const tree = await plant({ root: { of: WORKER, expired: true } });
      expect(await counted({ clientId: WORKER, keeps: null })).toBe(1);

      await clients.delete(realmId, ids[WORKER]);

      expect(await endsOf(tree)).toEqual([ended('client_deleted', true)]);
    });

    it('records nothing of a tree that was over before', async () => {
      const tree = await plant({ root: { of: WORKER, expired: true } });
      await pool().query(
        'UPDATE refresh_tokens SET expires_at = 1 WHERE tree_id = $1',
        [tree]
      );
      expect(await counted({ clientId: WORKER, keeps: null })).toBe(0);

      await clients.delete(realmId, ids[WORKER]);

      expect(await endsOf(tree)).toEqual([]);
    });

    it('ends an ID-JAG of the client, and counts it as no node', async () => {
      const tree = await plant({
        root: { of: HOST },
        assertion: { of: WORKER, under: 'root', kind: 'id-jag' },
      });
      expect(await counted({ clientId: WORKER, keeps: null })).toBe(0);

      await clients.delete(realmId, ids[WORKER]);

      expect((await standing(tree)).nodes).toEqual(['root']);
    });

    it('tells the operator’s tool every refresh token it revoked, those of the trees among them', async () => {
      await plant(OWN);
      await plant(OWN);
      expect(
        await setClientSuspension(db(), {
          realm: REALM,
          clientId: WORKER,
          suspend: true,
        })
      ).toMatchObject({ status: 'suspended', revokedTokens: 2 });
    });

    it('brings no node back when the suspension is lifted', async () => {
      const mixed = await plant(MIXED);
      const tool = (suspend: boolean) =>
        setClientSuspension(db(), { realm: REALM, clientId: WORKER, suspend });
      await tool(true);
      await tool(false);

      expect((await standing(mixed)).nodes).toEqual(['root', 'beside']);
      expect(await endsOf(mixed)).toHaveLength(1);
    });
  });

  describe('when its agent mode is lowered', () => {
    const EXEC = ['read', 'agent:exec'];
    const READONLY = ['read', 'agent:readonly'];

    /** A node of each mode, and one with none, under a root without one. */
    const MODES = {
      root: { of: HOST },
      exec: { of: WORKER, under: 'root', scope: EXEC },
      'below exec': { of: HOST, under: 'exec' },
      plain: { of: WORKER, under: 'root' },
      readonly: { of: WORKER, under: 'root', scope: READONLY },
    } as const;

    const lowered = {
      admin: (data: Parameters<OAuthClientsRepository['updateByAdmin']>[2]) =>
        clients.updateByAdmin(realmId, ids[WORKER], data),
      import: (data: Parameters<OAuthClientsRepository['updateByImport']>[2]) =>
        clients.updateByImport(realmId, ids[WORKER], data),
    };

    it.each(['admin', 'import'] as const)(
      'ends the node above the new one, and leaves the one within it, for the write of the %s',
      async (writer) => {
        const tree = await plant(MODES);
        expect(await counted({ clientId: WORKER, keeps: 'readonly' })).toBe(2);

        await lowered[writer]({ maxAgentMode: 'readonly' });

        expect(await standing(tree)).toEqual({
          nodes: ['root', 'plain', 'readonly'],
          refreshes: true,
        });
        expect(await endsOf(tree)).toEqual([
          ended('agent_mode_lowered', false),
        ]);
      }
    );

    it('ends every node that holds a mode once the client is no agent, or keeps no mode', async () => {
      for (const data of [{ isAgent: false }, { maxAgentMode: null }]) {
        const tree = await plant(MODES);
        expect(await counted({ clientId: WORKER, keeps: 'none' })).toBe(3);

        await lowered.admin(data);

        expect((await standing(tree)).nodes).toEqual(['root', 'plain']);
        expect(await endsOf(tree)).toEqual([
          ended('agent_mode_lowered', false),
          ended('agent_mode_lowered', false),
        ]);
        await lowered.admin({ isAgent: true, maxAgentMode: 'exec' });
      }
    });

    it('ends nothing when the mode is raised, or stays', async () => {
      await lowered.admin({ maxAgentMode: 'admin' });
      const tree = await plant(MODES);

      await lowered.admin({ maxAgentMode: 'exec' });
      await lowered.admin({ maxAgentMode: 'exec', name: 'Renamed' });
      await lowered.admin({ name: 'Renamed again' });

      expect((await standing(tree)).nodes).toHaveLength(5);
      expect(await endsOf(tree)).toEqual([]);
    });

    it('ends the tree of a root whose refresh token still gives the mode', async () => {
      const root = { of: WORKER, scope: READONLY } as const;
      const above = await plant({ root }, { refreshScope: EXEC });
      const waiting = await plant({
        root: { of: WORKER, scope: EXEC, expired: true },
      });
      const within = await plant({ root });
      expect(await counted({ clientId: WORKER, keeps: 'readonly' })).toBe(2);

      await lowered.admin({ maxAgentMode: 'readonly' });

      for (const tree of [above, waiting])
        expect(await endsOf(tree)).toEqual([ended('agent_mode_lowered', true)]);
      expect(await standing(within)).toEqual({
        nodes: ['root'],
        refreshes: true,
      });
    });

    it('ends nothing for a metadata document that stops declaring is_agent, and something for the mode an operator lowers', async () => {
      await pool().query(
        `UPDATE oauth_clients SET metadata = '{"registrationType":"cimd"}' WHERE id = $1`,
        [ids[WORKER]]
      );
      const tree = await plant(MODES);
      const document = defined(await clients.findById(realmId, ids[WORKER]));

      await clients.upsertCimdClient({
        ...document,
        id: undefined,
        isAgent: false,
      });

      expect((await clients.findById(realmId, ids[WORKER]))?.isAgent).toBe(
        false
      );
      expect(await endsOf(tree)).toEqual([]);

      await lowered.admin({ maxAgentMode: 'readonly' });
      expect((await standing(tree)).nodes).toEqual([
        'root',
        'plain',
        'readonly',
      ]);
    });
  });

  it('counts a node once that two changes together would end', async () => {
    await plant(MIXED);
    await plant(OWN);
    expect(
      await counted(
        { clientId: WORKER, keeps: null },
        { clientId: HOST, keeps: null }
      )
    ).toBe(6);
    expect(await counted()).toBe(0);
    expect(await counted({ clientId: 'unknown', keeps: null })).toBe(0);
  });

  it('ends every tree of a deleted account, and no other', async () => {
    const trees = [await plant(MIXED), await plant(OWN)];
    const waiting = await plant({ root: { of: HOST, expired: true } });
    const ofOther = await plant(MIXED, { by: await person() });
    const accounts = createUsersRepository(db());

    await db().transaction(async (tx) => {
      expect(await accounts.lockForDeletion(realmId, userId, tx)).toBe(true);
      expect(await accounts.deleteAccount(realmId, userId, tx)).toBe(true);
    });

    for (const tree of [...trees, waiting]) {
      expect((await standing(tree)).nodes).toEqual([]);
      expect(await endsOf(tree)).toEqual([ended('account_deleted', true)]);
    }
    expect((await standing(ofOther)).nodes).toHaveLength(4);
  });

  it('ends the nodes of the clients that go with their owner’s account', async () => {
    const developer = await person();
    await pool().query(
      'UPDATE oauth_clients SET developer_id = $2 WHERE id = $1',
      [ids[WORKER], developer]
    );
    const mixed = await plant(MIXED);
    const accounts = createUsersRepository(db());

    await db().transaction(async (tx) => {
      expect(await accounts.lockForDeletion(realmId, developer, tx)).toBe(true);
      expect(await accounts.deleteOwnAccount(realmId, developer, tx)).toBe(
        true
      );
    });

    expect((await standing(mixed)).nodes).toEqual(['root', 'beside']);
    expect(await endsOf(mixed)).toEqual([ended('client_deleted', false)]);
  });

  it('keeps the client, its mode and the account when the walk fails', async () => {
    const mixed = await plant({
      ...MIXED,
      worker: { of: WORKER, under: 'root', scope: ['agent:exec'] },
    });
    await pool().query(
      `CREATE FUNCTION walk_fails() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'the walk fails'; END; $$;
       CREATE TRIGGER walk_fails BEFORE UPDATE ON agent_token_ledger
         FOR EACH ROW EXECUTE FUNCTION walk_fails();`
    );
    try {
      for (const write of [
        () => clients.delete(realmId, ids[WORKER]),
        () => clients.updateByAdmin(realmId, ids[WORKER], { suspended: true }),
        () =>
          clients.updateByAdmin(realmId, ids[WORKER], { maxAgentMode: null }),
        () => db().delete(users).where(eq(users.id, userId)),
      ])
        await expect(write()).rejects.toThrow();
    } finally {
      await pool().query('DROP FUNCTION walk_fails() CASCADE');
    }

    expect(await clients.findById(realmId, ids[WORKER])).toMatchObject({
      suspended: false,
      maxAgentMode: 'exec',
    });
    expect(
      await db()
        .select({ id: users.id })
        .from(users)
        .where(and(eq(users.realmId, realmId), eq(users.id, userId)))
    ).toHaveLength(1);
    expect(await standing(mixed)).toMatchObject({ refreshes: true });
    expect((await standing(mixed)).nodes).toHaveLength(4);
    expect(await endsOf(mixed)).toEqual([]);
  });

  it('deletes a realm that has live trees', async () => {
    await plant(MIXED);
    await plant(OWN);

    await db().delete(realms).where(eq(realms.id, realmId));

    for (const table of ['agent_token_ledger', 'agent_tree_ends', 'users']) {
      const { rows } = await pool().query(`SELECT 1 FROM ${table}`);
      expect(rows, table).toEqual([]);
    }
  });
});
