/**
 * Real-Postgres integration tests for what a person reads of their own Authority
 * Trees (#1713): which trees are live and in which order they come, what a node says
 * of itself, how the pages go on, and what one end is counted as.
 *
 * What the account API makes of it is in the auth server's
 * `account-agent-sessions.integration.test.ts`.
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
import type {
  AgentTree,
  AgentTreePage,
  AgentTreesOf,
} from './agent-tree-reads';
import {
  createAgentsRepository,
  createOAuthClientsRepository,
  createRealmsRepository,
  createRefreshTokensRepository,
  createUsersRepository,
} from './index';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

const NOW = 1_800_000_000_000;
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const KEY = 'k'.repeat(43);

describe('what a person reads of their Authority Trees (real Postgres, #1713)', () => {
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
    userId = await person();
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

  const person = async () =>
    (
      await createUsersRepository(db()).create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;

  /** Write a row of a tree, a live one unless it says otherwise; its `jti`. */
  async function mint(
    treeId: string,
    nodeId: string,
    kind: AgentTokenKind,
    row: Partial<NewAgentTokenLedgerRow> = {}
  ): Promise<string> {
    const { jti } = await ledger.insert({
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
    });
    return jti;
  }

  /** A tree of a root alone, issued so long ago. */
  async function rootOf(
    age: number,
    row: Partial<NewAgentTokenLedgerRow> = {}
  ): Promise<string> {
    const treeId = randomUUID();
    await mint(treeId, randomUUID(), 'root', { issuedAt: NOW - age, ...row });
    return treeId;
  }

  const EXPIRED = { expiresAt: NOW - MINUTE } as const;

  /** A refresh token of the tree, a live one unless it says otherwise. */
  const refreshToken = (
    treeId: string,
    row: { familyCreatedAt?: number; familySessionExpiresAt?: number } = {}
  ) =>
    createRefreshTokensRepository(db()).create({
      userId,
      oauthClientId: clientRowId,
      tokenHash: randomBytes(32).toString('hex'),
      familyCreatedAt: NOW - DAY,
      familySessionExpiresAt: null,
      consentBasis: 'user',
      authTime: null,
      amr: null,
      upstream: null,
      treeId,
      grantedAud: ['https://api.example.com'],
      authorizationDetails: null,
      agentId: null,
      expiresAt: NOW + DAY,
      ...row,
    });

  const of = (rest: Partial<AgentTreesOf> = {}): AgentTreesOf => ({
    realmId,
    userId,
    now: NOW,
    ssoMaxLifespan: null,
    ...rest,
  });
  const idsOf = (trees: readonly AgentTree[]) =>
    trees.map(({ treeId }) => treeId);

  describe('their trees', () => {
    it('are live by a token or by a refresh token, and come first, then the newest first, over pages of any size', async () => {
      const oldLive = await rootOf(3 * DAY);
      const ran = await rootOf(2 * DAY, EXPIRED);
      const refreshed = await rootOf(DAY, EXPIRED);
      await refreshToken(refreshed);
      const ranLater = await rootOf(5 * MINUTE, EXPIRED);
      const order = [refreshed, oldLive, ranLater, ran];

      expect(idsOf(await ledger.pageTrees(of(), { limit: 10 }))).toEqual(order);

      const paged: string[] = [];
      for (let after: AgentTreePage['after']; paged.length < order.length;) {
        const [tree] = await ledger.pageTrees(of(), { limit: 1, after });
        const { treeId, startedAt, state } = defined(tree);
        paged.push(treeId);
        after = { live: state === 'live', startedAt, treeId };
      }
      expect(paged).toEqual(order);
    });

    it('say their state, when they ended and how many nodes work, an ID-JAG not counted', async () => {
      const live = await rootOf(DAY);
      const child = randomUUID();
      await mint(live, child, 'spawn', { depth: 1 });
      await mint(live, child, 'spawn', { depth: 1 });
      await mint(live, randomUUID(), 'spawn', { depth: 1, ...EXPIRED });
      await mint(live, randomUUID(), 'id-jag', { depth: 1 });
      const ran = await rootOf(2 * DAY, { expiresAt: NOW - DAY });
      await mint(ran, randomUUID(), 'spawn', { depth: 1, ...EXPIRED });
      const ended = await rootOf(3 * DAY);
      await refreshToken(ended);
      await db().transaction((tx) =>
        ledger.endTree(
          {
            realmId,
            treeId: ended,
            endedBy: `user:${userId}`,
            reason: 'owner_revocation',
            at: NOW - 5,
          },
          tx
        )
      );

      expect(await ledger.pageTrees(of(), { limit: 10 })).toMatchObject([
        { treeId: live, state: 'live', endedAt: null, liveNodes: 2 },
        {
          treeId: ran,
          state: 'expired',
          endedAt: EXPIRED.expiresAt,
          liveNodes: 0,
        },
        {
          treeId: ended,
          state: 'ended',
          endedAt: NOW - 5,
          liveNodes: 0,
          refreshFamily: null,
        },
      ]);
    });

    it('have what the end of the refresh family is reckoned from, and no family past the realm’s limit', async () => {
      const tree = await rootOf(DAY, EXPIRED);
      await refreshToken(tree, { familySessionExpiresAt: NOW + MINUTE });
      const read = async (ssoMaxLifespan: number | null) =>
        defined(await ledger.findTree(of({ ssoMaxLifespan }), tree));

      const family = {
        createdAt: NOW - DAY,
        sessionExpiresAt: NOW + MINUTE,
        tokenExpiresAt: NOW + DAY,
      };
      expect(await read(null)).toMatchObject({
        state: 'live',
        refreshFamily: family,
      });
      expect((await read(2 * 86_400)).refreshFamily).toEqual(family);
      // The realm lowered its limit: the family is refused at its next use.
      expect(await read(3600)).toMatchObject({
        state: 'expired',
        refreshFamily: null,
      });
    });

    it('name the agent and the session the program gave, and are nobody else’s', async () => {
      const agent = await createAgentsRepository(db()).create(realmId, {
        handle: 'release-bot',
        displayName: 'Release bot',
        ownerUserId: userId,
      });
      if (typeof agent === 'string') throw new Error(agent);
      const tree = await rootOf(0, { agentId: agent.id, sessionRef: 'run 7' });

      expect(await ledger.findTree(of(), tree)).toMatchObject({
        clientId: 'agent',
        sessionRef: 'run 7',
        agent: {
          id: agent.id,
          handle: 'release-bot',
          displayName: 'Release bot',
        },
      });
      const other = of({ userId: await person() });
      expect(await ledger.findTree(other, tree)).toBeUndefined();
      expect(await ledger.pageTrees(other, { limit: 10 })).toEqual([]);
      expect(
        await ledger.findTree(of({ realmId: randomUUID() }), tree)
      ).toBeUndefined();
    });
  });

  describe('the nodes of a tree', () => {
    /** A root that was refreshed, a child that was renewed and narrowed, and an older grandchild. */
    async function family() {
      const treeId = randomUUID();
      const [root, child, grandchild] = [
        randomUUID(),
        randomUUID(),
        randomUUID(),
      ];
      await mint(treeId, root, 'root', { issuedAt: NOW - 9 * MINUTE });
      await mint(treeId, root, 'refresh', { issuedAt: NOW - 8 * MINUTE });
      const spawned = { depth: 1, parentNodeId: root, instanceJkt: KEY };
      await mint(treeId, child, 'spawn', {
        ...spawned,
        issuedAt: NOW - 7 * MINUTE,
        scope: ['read', 'write'],
      });
      const renewed = await mint(treeId, child, 'spawn', {
        ...spawned,
        issuedAt: NOW - 6 * MINUTE,
        scope: ['read', 'write'],
        authorizationDetails: [
          {
            type: 'https://schemas.qauth.dev/agent-task/v1-rc.0',
            purpose: 'Release',
          },
        ],
      });
      const narrowed = await mint(treeId, child, 'narrow', {
        ...spawned,
        parentNodeId: child,
        issuedAt: NOW - 5 * MINUTE,
      });
      await mint(treeId, grandchild, 'spawn', {
        depth: 2,
        parentNodeId: child,
        issuedAt: NOW - 20 * MINUTE,
        ...EXPIRED,
      });
      return { treeId, root, child, grandchild, renewed, narrowed };
    }

    it('come by depth and then by start, each with its parent and what its newest token from above holds', async () => {
      const { treeId, root, child, grandchild, narrowed } = await family();

      const { nodes, total } = await ledger.pageNodes(realmId, treeId, {
        now: NOW,
        limit: 10,
        tokens: 1,
      });

      expect(total).toBe(3);
      expect(nodes).toMatchObject([
        {
          nodeId: root,
          parentNodeId: null,
          instanceJkt: null,
          depth: 0,
          state: 'live',
          startedAt: NOW - 9 * MINUTE,
          tokenCount: 2,
          tokens: [{ kind: 'refresh' }],
        },
        {
          nodeId: child,
          // Not itself, as the row of its narrowed token says.
          parentNodeId: root,
          instanceJkt: KEY,
          scope: ['read', 'write'],
          authorizationDetails: [{ purpose: 'Release' }],
          state: 'live',
          endedAt: null,
          endedBy: null,
          tokenCount: 3,
          tokens: [
            {
              jti: narrowed,
              kind: 'narrow',
              aud: ['https://api.example.com'],
              issuedAt: NOW - 5 * MINUTE,
              expiresAt: NOW + 10 * MINUTE,
            },
          ],
        },
        {
          nodeId: grandchild,
          parentNodeId: child,
          depth: 2,
          state: 'expired',
          endedAt: EXPIRED.expiresAt,
          endedBy: null,
          endReason: null,
        },
      ]);
    });

    it('say what a narrowed token holds once the rows before it are purged, and no parent', async () => {
      const [treeId, nodeId] = [randomUUID(), randomUUID()];
      await mint(treeId, nodeId, 'narrow', {
        depth: 1,
        parentNodeId: nodeId,
        scope: ['less'],
      });
      const { nodes } = await ledger.pageNodes(realmId, treeId, {
        now: NOW,
        limit: 10,
        tokens: 1,
      });
      expect(nodes).toMatchObject([
        { nodeId, parentNodeId: null, scope: ['less'], tokenCount: 1 },
      ]);
    });

    it('go on after the last one of a page, with the same total on each, also on an empty one', async () => {
      const { treeId, root, child, grandchild } = await family();
      const page = (after?: {
        depth: number;
        startedAt: number;
        nodeId: string;
      }) =>
        ledger.pageNodes(realmId, treeId, {
          now: NOW,
          limit: 1,
          tokens: 1,
          after,
        });

      const pages = [await page()];
      for (let node = pages[0]?.nodes[0]; node !== undefined;) {
        const next = await page(node);
        pages.push(next);
        node = next.nodes[0];
      }

      expect(pages.map(({ nodes }) => nodes[0]?.nodeId)).toEqual([
        root,
        child,
        grandchild,
        undefined,
      ]);
      expect(pages.map(({ total }) => total)).toEqual([3, 3, 3, 3]);
      expect(
        await ledger.pageNodes(randomUUID(), treeId, {
          now: NOW,
          limit: 1,
          tokens: 1,
        })
      ).toEqual({ nodes: [], total: 0 });
    });

    it('have their tokens newest first, over pages', async () => {
      const { treeId, child, renewed, narrowed } = await family();
      const node = { treeId, nodeId: child };

      const first = await ledger.pageNodeTokens(realmId, node, { limit: 2 });
      expect(first.map(({ jti }) => jti)).toEqual([narrowed, renewed]);
      const last = defined(first.at(-1));
      expect(
        await ledger.pageNodeTokens(realmId, node, { limit: 2, after: last })
      ).toMatchObject([{ kind: 'spawn', issuedAt: NOW - 7 * MINUTE }]);
      expect(
        await ledger.pageNodeTokens(randomUUID(), node, { limit: 2 })
      ).toEqual([]);
    });

    it('say by whose hand they ended and why, and an end counts those it ended alone', async () => {
      const { treeId, root, child, grandchild } = await family();
      const owner = { realmId, treeId, endedBy: `user:${userId}` } as const;

      const ends = await db().transaction(async (tx) => {
        const first = { ...owner, at: NOW + 1 };
        await ledger.endTree(
          { ...first, nodeId: child, reason: 'owner_revocation' },
          tx
        );
        const second = { ...owner, at: NOW + 2 };
        await ledger.endTree({ ...second, reason: 'owner_revocation' }, tx);
        return [
          await ledger.describeEnd({ ...first, treeIds: [treeId] }, tx),
          await ledger.describeEnd({ ...second, treeIds: [treeId] }, tx),
        ];
      });

      expect(ends).toEqual([
        { nodes: 2, lastExpiresAt: NOW + 10 * MINUTE },
        { nodes: 1, lastExpiresAt: NOW + 10 * MINUTE },
      ]);
      const { nodes } = await ledger.pageNodes(realmId, treeId, {
        now: NOW,
        limit: 10,
        tokens: 1,
      });
      const ended = {
        state: 'ended',
        endedBy: `user:${userId}`,
        endReason: 'owner_revocation',
      };
      expect(nodes).toMatchObject([
        { nodeId: root, endedAt: NOW + 2, ...ended },
        { nodeId: child, endedAt: NOW + 1, ...ended },
        { nodeId: grandchild, endedAt: NOW + 1, ...ended },
      ]);
    });
  });
});
