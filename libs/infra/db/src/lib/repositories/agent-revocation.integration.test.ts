/**
 * Real-Postgres integration tests for the end of every live Authority Tree of one agent
 * (ADR-014 §13, #1704): the functions of migration 0162, and the locks their caller
 * takes before them. And for what an admin sees of those trees before (#1730): the
 * functions of migration 0163.
 *
 * What only a database can prove: which trees are the agent's and live, that what is
 * counted is what the owner's list shows as live, that a root on its way is waited for
 * and then found, and that the end of several trees and a revocation of every token of
 * their client do not deadlock. The end of one tree is in
 * `agent-tree-ends.integration.test.ts`, the roles that may call the functions in
 * `../database-users/database-users.integration.test.ts`, and the calls that make all
 * of it in the auth server's `agent-revocation.integration.test.ts`.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { DbClient, RefreshTokensRepository } from '../../types';
import {
  type AgentTokenLedgerRepository,
  createAgentTokenLedgerRepository,
} from './agent-token-ledger.repository';
import {
  type AgentsRepository,
  createAgentsRepository,
} from './agents.repository';
import {
  createAuthorizationCodesRepository,
  createOAuthClientsRepository,
  createRealmsRepository,
  createRefreshTokensRepository,
  createUsersRepository,
} from './index';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

const HOUR = 3_600_000;
const AUD = ['https://api.example.com'];

describe('the end of every live tree of an agent (real Postgres, #1704, #1730)', () => {
  let ctx: IntegrationDb | undefined;
  let ledger: AgentTokenLedgerRepository;
  let tokens: RefreshTokensRepository;
  let agents: AgentsRepository;
  let realmId: string;
  let userId: string;
  let clientRowId: string;
  let agentId: string;
  let otherAgentId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
    ledger = createAgentTokenLedgerRepository(ctx.database.db);
    tokens = createRefreshTokensRepository(ctx.database.db);
    agents = createAgentsRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  const db = () => defined(ctx).database.db;
  const pool = () => defined(ctx).database.pool;

  const agentOf = async (handle: string) => {
    const agent = await agents.create(realmId, {
      handle,
      displayName: handle,
      ownerUserId: userId,
    });
    if (typeof agent === 'string') throw new Error(agent);
    return agent.id;
  };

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
    agentId = await agentOf('release-bot');
    otherAgentId = await agentOf('other-bot');
  });

  /** What a tree of a test is like. */
  interface Planted {
    /** The agent it roots in; none for `null`. */
    readonly agent?: string | null;
    /** When its two access tokens expire. */
    readonly expiresAt?: number;
    /** When its refresh token does; it has none for `null`. */
    readonly refreshUntil?: number | null;
    /** When its family began. */
    readonly familyCreatedAt?: number;
  }

  /** A tree of a root and a child. */
  async function plant(
    {
      agent = agentId,
      expiresAt = Date.now() + HOUR,
      refreshUntil = Date.now() + HOUR,
      familyCreatedAt = Date.now(),
    }: Planted = {},
    tx?: DbClient
  ): Promise<string> {
    const treeId = randomUUID();
    if (refreshUntil !== null)
      await tokens.create(
        {
          userId,
          oauthClientId: clientRowId,
          tokenHash: randomBytes(32).toString('hex'),
          familyCreatedAt,
          familySessionExpiresAt: null,
          consentBasis: 'user',
          authTime: null,
          amr: null,
          upstream: null,
          treeId,
          grantedAud: AUD,
          authorizationDetails: null,
          agentId: agent,
          expiresAt: refreshUntil,
        },
        tx
      );
    const row = {
      treeId,
      realmId,
      userId,
      agentId: agent,
      clientId: 'agent',
      scope: ['read'],
      aud: AUD,
      issuedAt: expiresAt - HOUR,
      expiresAt,
    };
    const root = { jti: randomUUID(), nodeId: randomUUID() };
    await ledger.insert({ ...row, ...root, kind: 'root', depth: 0 }, tx);
    await ledger.insert(
      {
        ...row,
        jti: randomUUID(),
        nodeId: randomUUID(),
        parentJti: root.jti,
        parentNodeId: root.nodeId,
        kind: 'spawn',
        depth: 1,
      },
      tx
    );
    return treeId;
  }

  /** End the agent's trees as `endAgentAuthority` does, in one transaction; `before` runs between the locks and the end. */
  const end = (before?: () => Promise<void>, of = agentId) =>
    db().transaction(async (tx) => {
      const agent = defined(await agents.lock(realmId, of, tx));
      await tokens.lockForRevocation(agent.ownerUserId, tx);
      await tokens.lockClientsOfAgentForRevocation(agent.ownerUserId, of, tx);
      await before?.();
      return ledger.endTreesOfAgent(
        {
          realmId,
          agentId: of,
          endedBy: 'admin:somebody',
          reason: 'admin_revocation',
          at: Date.now(),
        },
        tx
      );
    });

  const count = async (ssoMaxLifespan: number | null = null) => {
    const counted = await ledger.countLiveTreesOfAgents(
      { realmId, now: Date.now(), ssoMaxLifespan },
      [agentId, otherAgentId]
    );
    return [counted.get(agentId), counted.get(otherAgentId)];
  };

  /** The trees the owner's list shows as live for the agent. */
  const listedLive = async (ssoMaxLifespan: number | null = null) =>
    (
      await ledger.pageTrees(
        { realmId, userId, now: Date.now(), ssoMaxLifespan },
        { limit: 100 }
      )
    )
      .filter((tree) => tree.state === 'live' && tree.agent?.id === agentId)
      .map(({ treeId }) => treeId)
      .sort();

  /** The ends recorded for `treeIds`, by tree. */
  async function endsOf(treeIds: readonly string[]) {
    const { rows } = await pool().query<Record<string, unknown>>(
      `SELECT tree_id, whole_tree, ended_by, reason FROM agent_tree_ends
        WHERE tree_id = ANY ($1) ORDER BY tree_id`,
      [treeIds]
    );
    return rows;
  }

  it('ends each live tree of the agent and no other, and records each by the hand that ended it', async () => {
    const lastExpiresAt = Date.now() + 2 * HOUR;
    const live = [
      await plant({ expiresAt: lastExpiresAt }),
      // One that its access tokens alone keep, and one that its refresh token does.
      await plant({ refreshUntil: null }),
      await plant({ expiresAt: Date.now() - 1 }),
    ].sort();
    const expired = await plant({
      expiresAt: Date.now() - HOUR,
      refreshUntil: Date.now() - HOUR,
    });
    const others = [
      await plant({ agent: otherAgentId }),
      await plant({ agent: null }),
    ];

    expect(await end()).toEqual({ trees: 3, nodes: 6, lastExpiresAt });

    expect(await endsOf([...live, expired, ...others])).toEqual(
      live.map((tree_id) => ({
        tree_id,
        whole_tree: true,
        ended_by: 'admin:somebody',
        reason: 'admin_revocation',
      }))
    );
    const { rows } = await pool().query<{ tree_id: string }>(
      'SELECT tree_id FROM refresh_tokens WHERE NOT revoked ORDER BY tree_id'
    );
    expect(rows.map(({ tree_id }) => tree_id)).toEqual(
      [expired, ...others].sort()
    );
    expect(await end()).toEqual({ trees: 0, nodes: 0, lastExpiresAt: null });
  });

  it('ends nothing of an agent for another realm than its own', async () => {
    const tree = await plant();
    const { id: elsewhere } = await createRealmsRepository(db()).create({
      name: 'elsewhere',
    });

    const ended = await db().transaction((tx) =>
      ledger.endTreesOfAgent(
        {
          realmId: elsewhere,
          agentId,
          endedBy: 'admin:somebody',
          reason: 'admin_revocation',
          at: Date.now(),
        },
        tx
      )
    );

    expect(ended.trees).toBe(0);
    expect(await endsOf([tree])).toEqual([]);
    expect(
      await ledger.countLiveTreesOfAgents(
        { realmId: elsewhere, now: Date.now(), ssoMaxLifespan: null },
        [agentId]
      )
    ).toEqual(new Map([[agentId, 0]]));
    expect(
      await db().transaction((tx) => agents.lock(elsewhere, agentId, tx))
    ).toBeUndefined();
  });

  it('ends a tree whose refresh token expired a moment ago, since a refresh that took it may be under way', async () => {
    const expiresAt = Date.now() - 5_000;
    const tree = await plant({ expiresAt, refreshUntil: expiresAt });
    expect(await count()).toEqual([0, 0]);

    expect(await end()).toMatchObject({ trees: 1 });

    expect(await endsOf([tree])).toHaveLength(1);
  });

  it('counts the live trees of each agent as the owner’s list has them, and none after the end', async () => {
    const live = [await plant(), await plant({ refreshUntil: null })].sort();
    // Its family began two hours ago, and only its refresh token keeps it.
    const old = await plant({
      expiresAt: Date.now() - 1,
      familyCreatedAt: Date.now() - 2 * HOUR,
    });
    await plant({ expiresAt: Date.now() - HOUR, refreshUntil: null });
    await plant({ agent: otherAgentId });
    await plant({ agent: null });

    expect(await count()).toEqual([3, 1]);
    expect(await listedLive()).toEqual([...live, old].sort());
    // Under a limit of one hour that family has ended.
    expect(await count(3_600)).toEqual([2, 1]);
    expect(await listedLive(3_600)).toEqual(live);

    await end();
    expect(await count()).toEqual([0, 1]);
    expect(await listedLive()).toEqual([]);
  });

  describe('what an admin sees of its live trees (#1730)', () => {
    const of = (ssoMaxLifespan: number | null = null, realm = realmId) => ({
      realmId: realm,
      agentId,
      now: Date.now(),
      ssoMaxLifespan,
    });

    it('is the trees the owner’s list has live, each with its nodes and its refresh family, and nothing of a node', async () => {
      const spare = { agent: agentId, expiresAt: Date.now() + HOUR };
      await plant(spare);
      await plant({ ...spare, refreshUntil: null });
      const old = await plant({
        // No token of it works, and only its refresh token keeps it.
        expiresAt: Date.now() - 1,
        familyCreatedAt: Date.now() - 2 * HOUR,
      });
      await plant({ expiresAt: Date.now() - HOUR, refreshUntil: null });
      await plant({ agent: otherAgentId });
      await plant({ agent: null });
      const ownerSees = async (ssoMaxLifespan: number | null = null) =>
        (
          await ledger.pageTrees(
            { realmId, userId, now: Date.now(), ssoMaxLifespan },
            { limit: 100 }
          )
        )
          .filter((tree) => tree.state === 'live' && tree.agent?.id === agentId)
          .map(({ treeId, clientId, startedAt, liveNodes, refreshFamily }) => ({
            treeId,
            clientId,
            startedAt,
            liveNodes,
            refreshFamily,
          }));

      const shown = await ledger.pageLiveTreesOfAgent(of(), { limit: 100 });

      expect(shown).toHaveLength(3);
      expect(shown).toEqual(await ownerSees());
      expect(shown.map(({ liveNodes }) => liveNodes).sort()).toEqual([0, 2, 2]);
      expect(await ledger.countLiveOfAgent(of())).toEqual({
        trees: 3,
        nodes: 4,
      });
      // Under a limit of one hour the old family has ended.
      const limited = await ledger.pageLiveTreesOfAgent(of(3_600), {
        limit: 100,
      });
      expect(limited).toEqual(await ownerSees(3_600));
      expect(limited.map(({ treeId }) => treeId)).not.toContain(old);
      expect(await ledger.countLiveOfAgent(of(3_600))).toEqual({
        trees: 2,
        nodes: 4,
      });
    });

    it('comes a page at a time, and no tree twice, also where two started at once', async () => {
      const expiresAt = Date.now() + HOUR;
      const planted = [
        await plant({ expiresAt }),
        await plant({ expiresAt }),
        await plant({ expiresAt: expiresAt + 1_000 }),
      ];
      const seen: string[] = [];
      let after: { at: number; id: string } | undefined;
      for (;;) {
        const [tree] = await ledger.pageLiveTreesOfAgent(of(), {
          limit: 1,
          ...(after === undefined ? {} : { after }),
        });
        if (tree === undefined) break;
        seen.push(tree.treeId);
        after = { at: tree.startedAt, id: tree.treeId };
      }

      expect(seen[0]).toBe(planted[2]);
      expect([...seen].sort()).toEqual([...planted].sort());
    });

    it('counts an ID-JAG as no node, and is nothing in another realm or after the end', async () => {
      const treeId = await plant();
      await pool().query(
        `INSERT INTO agent_token_ledger
           (jti, tree_id, node_id, realm_id, user_id, agent_id, kind, client_id, scope, aud, depth, issued_at, expires_at)
         VALUES (uuidv7(), $1, uuidv7(), $2, $3, $4, 'id-jag', 'agent', '[]', '[]', 1, 1, $5)`,
        [treeId, realmId, userId, agentId, Date.now() + HOUR]
      );
      expect(await ledger.countLiveOfAgent(of())).toEqual({
        trees: 1,
        nodes: 2,
      });
      const { id: elsewhere } = await createRealmsRepository(db()).create({
        name: 'elsewhere',
      });
      const nothing = async (realm?: string) => {
        expect(
          await ledger.pageLiveTreesOfAgent(of(null, realm), { limit: 10 })
        ).toEqual([]);
        expect(await ledger.countLiveOfAgent(of(null, realm))).toEqual({
          trees: 0,
          nodes: 0,
        });
      };
      await nothing(elsewhere);

      await end();

      await nothing();
    });
  });

  it('lists the agent’s revoked tokens that have not expired, a page at a time', async () => {
    await plant();
    await plant({ expiresAt: Date.now() - 1 });
    await plant({ agent: otherAgentId });
    await end();
    await end(undefined, otherAgentId);
    const page = (after?: { jti: string; expiresAt: number }) =>
      ledger.listRevokedOfAgent({
        now: Date.now(),
        agent: { realmId, agentId },
        after,
        limit: 1,
      });

    const [first] = await page();
    const [second] = await page(first);

    expect(await page(second)).toEqual([]);
    const { rows } = await pool().query<{ jti: string }>(
      'SELECT jti FROM agent_token_ledger WHERE agent_id = $1 AND expires_at > $2',
      [agentId, Date.now()]
    );
    expect([first?.jti, second?.jti].sort()).toEqual(
      rows.map(({ jti }) => jti).sort()
    );
    expect(first).toMatchObject({ realmId, clientId: 'agent' });
  });

  it('waits for a root of the agent that is on its way, and ends its tree too', async () => {
    let ended: ReturnType<typeof end> | undefined;
    let late = '';
    await db().transaction(async (mint) => {
      // As the redemption of a code does (`lockRootAgent`).
      defined(await agents.lock(realmId, agentId, mint));
      ended = end();
      await sleep(300);
      late = await plant({}, mint);
    });

    expect(await ended).toMatchObject({ trees: 1 });
    expect(await endsOf([late])).toHaveLength(1);
  });

  it('holds off a revocation of every token of a client until its trees have ended, so that neither deadlocks', async () => {
    const trees = [await plant(), await plant(), await plant()];
    let revoked = false;
    let revoking: Promise<unknown> | undefined;

    const ended = await end(async () => {
      revoking = tokens
        .revokeAllForClient(clientRowId, 'client_suspended')
        .then(() => {
          revoked = true;
        });
      await sleep(300);
      expect(revoked).toBe(false);
    });
    await revoking;

    expect(ended.trees).toBe(3);
    expect(await endsOf(trees)).toHaveLength(3);
  });

  it('waits for no client but those of the agent’s own trees', async () => {
    await plant();
    const other = defined(
      await createOAuthClientsRepository(db()).create({
        realmId,
        clientId: `other-${randomUUID()}`,
        clientSecretHash: 'x',
        name: 'another app of the person',
        redirectUris: ['https://app.example.com/cb'],
      })
    );
    await tokens.create({
      userId,
      oauthClientId: other.id,
      tokenHash: randomBytes(32).toString('hex'),
      familyId: randomUUID(),
      familyCreatedAt: Date.now(),
      scopes: [],
      consentBasis: 'user',
      familySessionExpiresAt: null,
      authTime: null,
      amr: null,
      upstream: null,
      treeId: null,
      grantedAud: null,
      authorizationDetails: null,
      agentId: null,
      expiresAt: Date.now() + HOUR,
    });

    await db().transaction(async (tx) => {
      // Which holds the token lock of that app until it commits.
      await tokens.revokeAllForClient(other.id, 'client_suspended', tx);
      expect(await end()).toMatchObject({ trees: 1 });
    });
  });

  /** Insert an unredeemed code for each agent, which expires at `expiresAt`. */
  const insertCodes = async (
    on: DbClient,
    agentIds: readonly (string | null)[],
    expiresAt = Date.now() + 60_000
  ) => {
    for (const id of agentIds)
      await on.execute(sql`
        INSERT INTO authorization_codes
          (code, oauth_client_id, user_id, redirect_uri, code_challenge, expires_at, agent_client, agent_id)
        VALUES (${randomUUID()}, ${clientRowId}, ${userId}, 'https://agent.example.com/cb', 'c', ${expiresAt}, true, ${id})`);
  };

  it('spends the codes a person holds for the agent, and no other', async () => {
    const codes = createAuthorizationCodesRepository(db());
    await insertCodes(db(), [agentId, otherAgentId, null]);
    // One that has expired could start nothing, and is not counted.
    await insertCodes(db(), [agentId], Date.now() - 1000);

    expect(await codes.invalidateForUserAndAgent(userId, agentId)).toBe(1);
    expect(await codes.invalidateForUserAndAgent(userId, agentId)).toBe(0);

    const { rows } = await pool().query<{ agent_id: string | null }>(
      'SELECT agent_id FROM authorization_codes WHERE NOT used'
    );
    expect(new Set(rows.map(({ agent_id }) => agent_id))).toEqual(
      new Set([otherAgentId, null])
    );
  });

  it('waits for a code for the agent that is on its way, and spends it too', async () => {
    const codes = createAuthorizationCodesRepository(db());
    let spent: Promise<number> | undefined;
    await db().transaction(async (mint) => {
      // As the issue of a code does (`lockRootAgent`).
      defined(await agents.lock(realmId, agentId, mint));
      spent = db().transaction(async (tx) => {
        defined(await agents.lock(realmId, agentId, tx));
        return codes.invalidateForUserAndAgent(userId, agentId, tx);
      });
      await sleep(300);
      await insertCodes(mint, [agentId]);
    });
    expect(await spent).toBe(1);
  });
});
