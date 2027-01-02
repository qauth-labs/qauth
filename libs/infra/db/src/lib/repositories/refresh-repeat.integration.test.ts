/**
 * Real-Postgres integration tests for the repeat of a refresh in an Authority Tree
 * (ADR-015 Decision 2, #1729): what a rotated token was rotated into, and the one
 * access token that the repeat replaces.
 *
 * What only a database can prove: that the requests which present one token take
 * turns, each reading what the one before it stored; that a token made meanwhile
 * keeps the one it was made from; and that the node and the tree go on. Which
 * request is a repeat is decided in the auth server's `refresh-repeat.ts`.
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
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type {
  DbClient,
  RefreshToken,
  RefreshTokensRepository,
} from '../../types';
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

const HOUR = 3_600_000;
const KEY = 'k'.repeat(43);

describe('the repeat of a refresh (real Postgres, #1729)', () => {
  let ctx: IntegrationDb | undefined;
  let ledger: AgentTokenLedgerRepository;
  let tokens: RefreshTokensRepository;
  let realmId: string;
  let userId: string;
  let clientRowId: string;
  let treeId: string;
  let rootNode: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
    ledger = createAgentTokenLedgerRepository(ctx.database.db);
    tokens = createRefreshTokensRepository(ctx.database.db);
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
    treeId = randomUUID();
    rootNode = randomUUID();
  });

  const db = () => defined(ctx).database.db;

  /** One time for every token, as for those of one second. */
  const ISSUED_AT = Math.floor(Date.now() / 1000) * 1000;

  /** Record an access token of the root's node, or of the node `row` names. */
  const mint = (
    kind: NewAgentTokenLedgerRow['kind'],
    row: Partial<NewAgentTokenLedgerRow> = {},
    tx?: DbClient
  ) =>
    ledger.insert(
      {
        jti: randomUUID(),
        treeId,
        nodeId: rootNode,
        realmId,
        userId,
        clientId: 'agent',
        kind,
        instanceJkt: KEY,
        scope: ['read'],
        aud: ['https://api.example.com'],
        depth: 0,
        issuedAt: ISSUED_AT,
        expiresAt: ISSUED_AT + HOUR,
        ...row,
      },
      tx
    );

  /** Store a refresh token of the tree, the first of its family or the one after `before`. */
  const store = (
    before?: RefreshToken,
    accessTokenJti: string | null = null,
    tx?: DbClient
  ) =>
    tokens.create(
      {
        userId,
        oauthClientId: clientRowId,
        tokenHash: randomBytes(32).toString('hex'),
        familyId: before?.familyId,
        previousTokenHash: before?.tokenHash,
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
        accessTokenJti,
        expiresAt: Date.now() + HOUR,
      },
      tx
    );

  /** Rotate `token` in `tx`: its successor, with a new access token. */
  async function rotate(token: RefreshToken, tx: DbClient) {
    expect(await tokens.revokeIfActive(token.id, 'rotated', tx)).toBeDefined();
    const jti = randomUUID();
    const next = await store(token, jti, tx);
    await ledger.lockRoot(realmId, treeId, tx);
    await mint('refresh', { jti }, tx);
    return next;
  }

  /** A root whose refresh token was rotated once. */
  async function rotatedOnce() {
    await mint('root');
    const first = await store();
    const second = await db().transaction((tx) => rotate(first, tx));
    return { first, second };
  }

  const lockRotation = (token: RefreshToken) =>
    db().transaction((tx) => tokens.lockRotation(token, tx));

  describe('what a token was rotated into', () => {
    it('is the live token that names it, and when', async () => {
      const before = Date.now();
      const { first, second } = await rotatedOnce();

      const rotation = defined(await lockRotation(first));

      expect(rotation.successor).toEqual(second);
      expect(second.accessTokenJti).toMatch(/^[0-9a-f-]{36}$/);
      expect(rotation.rotatedAt).toBeGreaterThanOrEqual(before);
      expect(rotation.rotatedAt).toBeLessThanOrEqual(Date.now());
    });

    it('is nothing while the token is live, once its successor was rotated, and for one that is no rotation’s', async () => {
      const { first, second } = await rotatedOnce();
      expect(await lockRotation(second)).toBeUndefined();

      const third = await db().transaction((tx) => rotate(second, tx));
      expect(await lockRotation(first)).toBeUndefined();
      expect(defined(await lockRotation(second)).successor).toEqual(third);

      await tokens.revokeFamily(first.familyId, 'consent_revoked');
      for (const token of [first, second, third])
        expect(await lockRotation(token)).toBeUndefined();
    });

    it('is read once the request before it has stored it: each takes its turn', async () => {
      const { first, second } = await rotatedOnce();
      const order: string[] = [];
      let waiting: Promise<RefreshToken | undefined> | undefined;

      const replaced = await db().transaction(async (tx) => {
        await tokens.lockRotation(first, tx);
        waiting = lockRotation(first).then((rotation) => {
          order.push('second request');
          return rotation?.successor;
        });
        await sleep(300);
        await tokens.revokeIfActive(second.id, 'rotated', tx);
        const next = await store(first, randomUUID(), tx);
        order.push('first request');
        return next;
      });

      expect(await waiting).toEqual(replaced);
      expect(order).toEqual(['first request', 'second request']);
    });

    it('is nothing when the successor is rotated while it waits', async () => {
      const { first, second } = await rotatedOnce();
      let waiting: Promise<unknown> | undefined;

      await db().transaction(async (tx) => {
        await rotate(second, tx);
        waiting = lockRotation(first);
        await sleep(300);
      });

      expect(await waiting).toBeUndefined();
    });
  });

  describe('the access token that a repeat replaces', () => {
    /** Replace the access token `jti`, as a repeat does. */
    const replace = (jti: string) =>
      db().transaction(async (tx) => {
        await ledger.lockRoot(realmId, treeId, tx);
        return ledger.revokeUnusedRefresh(realmId, jti, tx);
      });

    it('is revoked alone, and the node and the tree go on', async () => {
      const root = await mint('root');
      const older = await mint('refresh');
      // The greater id of one second, which the reads of a node take for its newest.
      const lost = await mint('refresh', {
        jti: 'ffffffff-ffff-4fff-bfff-ffffffffffff',
      });
      expect(await ledger.findUnusedRefresh(realmId, lost.jti)).toMatchObject({
        jti: lost.jti,
        instanceJkt: KEY,
      });

      expect(await replace(lost.jti)).toBe(true);
      await mint('refresh');

      expect(await ledger.findByJti(realmId, lost.jti)).toMatchObject({
        revokedAt: expect.any(Number),
        revokedBy: 'system',
        revokeReason: 'refresh_repeated',
      });
      for (const { jti } of [root, older])
        expect(await ledger.findByJti(realmId, jti)).toMatchObject({
          revokedAt: null,
        });
      expect(
        await ledger.findNode(realmId, { treeId, instanceJkt: KEY })
      ).toMatchObject({ nodeId: rootNode, revoked: false });
      const { nodes } = await ledger.pageNodes(realmId, treeId, {
        now: Date.now(),
        limit: 10,
        tokens: 10,
      });
      expect(nodes).toMatchObject([
        {
          nodeId: rootNode,
          state: 'live',
          endedAt: null,
          endedBy: null,
          endReason: null,
          tokenCount: 4,
        },
      ]);
      const { rows } = await defined(ctx).database.pool.query(
        'SELECT 1 FROM agent_tree_ends'
      );
      expect(rows).toEqual([]);
      // It is what the denylist still needs.
      expect(
        (await ledger.listRevoked({ now: Date.now(), limit: 10 })).map(
          ({ jti }) => jti
        )
      ).toEqual([lost.jti]);
    });

    it('is none that was replaced before, that made a token, that no refresh gave, or of another realm', async () => {
      const root = await mint('root');
      const replaced = await mint('refresh');
      expect(await replace(replaced.jti)).toBe(true);
      const used = await mint('refresh');
      await mint('narrow', { parentJti: used.jti, parentNodeId: rootNode });
      const other = await mint('refresh');

      for (const { jti } of [root, replaced, used]) {
        expect(await ledger.findUnusedRefresh(realmId, jti)).toBeUndefined();
        expect(await replace(jti)).toBe(false);
      }
      expect(
        await ledger.findUnusedRefresh(randomUUID(), other.jti)
      ).toBeUndefined();
      expect(await ledger.findByJti(realmId, used.jti)).toMatchObject({
        revokedAt: null,
      });
    });

    it('stays when a mint that holds the tree makes a token from it', async () => {
      await mint('root');
      const lost = await mint('refresh');
      let replacing: Promise<boolean> | undefined;

      await db().transaction(async (tx) => {
        await ledger.lockRoot(realmId, treeId, tx);
        expect(await ledger.findUnusedRefresh(realmId, lost.jti)).toBeDefined();
        replacing = replace(lost.jti);
        await sleep(300);
        await mint(
          'spawn',
          {
            nodeId: randomUUID(),
            depth: 1,
            parentJti: lost.jti,
            parentNodeId: rootNode,
          },
          tx
        );
      });

      expect(await replacing).toBe(false);
    });
  });
});
