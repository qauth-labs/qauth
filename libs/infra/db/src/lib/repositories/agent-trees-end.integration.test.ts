/**
 * Real-Postgres integration tests for the end of everything a person's agents hold
 * (ADR-014 §6, ADR-015 Decision 1, #1727): every live Authority Tree, every refresh
 * family of an agent in none, and the time that later grants are held to.
 *
 * What only a database can prove: which trees are live and which are left; that two
 * grants at once, and an end beside another writer of the same rows, take turns and
 * never deadlock. The order the calls come in is `endEveryTree`'s, in the auth server's
 * `helpers/agent-tree-end.ts`; what the account API makes of it is in
 * `account-agent-sessions-revoke-all.integration.test.ts` there.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomBytes, randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { DbClient, RefreshTokensRepository } from '../../types';
import { users } from '../schema/core';
import { refreshTokens } from '../schema/tokens';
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
  type UsersRepository,
} from './index';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
/** How often two writers of the same rows are started at once. */
const RUNS = 20;

describe('the end of everything a person’s agents hold (real Postgres, #1727)', () => {
  let ctx: IntegrationDb | undefined;
  let ledger: AgentTokenLedgerRepository;
  let tokens: RefreshTokensRepository;
  let people: UsersRepository;
  let realmId: string;
  let userId: string;
  let agentRowId: string;
  let appRowId: string;
  let now: number;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
    ledger = createAgentTokenLedgerRepository(ctx.database.db);
    tokens = createRefreshTokensRepository(ctx.database.db);
    people = createUsersRepository(ctx.database.db);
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
    now = Date.now();
    realmId = (await createRealmsRepository(db()).create({ name: 'r' })).id;
    userId = await person();
    agentRowId = await client('agent', true);
    appRowId = await client('app', false);
  });

  const db = () => defined(ctx).database.db;
  const pool = () => defined(ctx).database.pool;

  const person = async () =>
    (await people.create({ realmId }, testPrimaryCredential())).id;

  const client = async (clientId: string, isAgent: boolean) =>
    (
      await createOAuthClientsRepository(db()).create({
        realmId,
        clientId,
        clientSecretHash: 'hash',
        name: clientId,
        redirectUris: [`https://${clientId}.example.com/cb`],
        scopes: ['read'],
        grantTypes: ['authorization_code', 'refresh_token'],
        isAgent,
      })
    ).id;

  /** Store a refresh token of `treeId`, or of none: a live one of the agent unless it says otherwise. */
  const store = (
    treeId: string | null,
    {
      of = userId,
      oauthClientId = agentRowId,
      expiresAt = now + HOUR,
    }: { of?: string; oauthClientId?: string; expiresAt?: number } = {}
  ) =>
    tokens.create({
      userId: of,
      oauthClientId,
      tokenHash: randomBytes(32).toString('hex'),
      familyCreatedAt: now,
      familySessionExpiresAt: null,
      consentBasis: 'user',
      authTime: null,
      amr: null,
      upstream: null,
      treeId,
      grantedAud: treeId === null ? null : ['https://api.example.com'],
      authorizationDetails: null,
      agentId: null,
      expiresAt,
    });

  /** A tree of a root and a child, live unless `row` says otherwise; its id. */
  async function plant(
    row: Partial<NewAgentTokenLedgerRow> = {},
    tx?: DbClient
  ): Promise<string> {
    const treeId = randomUUID();
    const of = {
      treeId,
      realmId,
      userId,
      clientId: 'agent',
      scope: ['read'],
      aud: ['https://api.example.com'],
      issuedAt: now - MINUTE,
      expiresAt: now + 5 * MINUTE,
      ...row,
    };
    const root = { jti: randomUUID(), nodeId: randomUUID() };
    await ledger.insert({ ...of, ...root, kind: 'root', depth: 0 }, tx);
    await ledger.insert(
      {
        ...of,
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

  /** End what `of`'s agents hold, as `endEveryTree` of the auth server does. `recorded` runs once the time is written. */
  const endAll = (of = userId, recorded?: () => Promise<void>) =>
    db().transaction(async (tx) => {
      await people.lockForAgentSessionsRevoked(realmId, of, tx);
      await tokens.lockForRevocation(of, tx);
      const at = Date.now();
      await people.recordAgentSessionsRevoked(realmId, of, at, tx);
      await recorded?.();
      await tokens.lockClientsForRevocation(of, tx);
      const families = await tokens.revokeAgentFamiliesOutsideTrees(
        of,
        'owner_revocation',
        tx
      );
      const ended = await ledger.endTreesOf(
        {
          realmId,
          userId: of,
          endedBy: `user:${of}`,
          reason: 'owner_revocation',
          at,
        },
        tx
      );
      return { at, families, ...ended };
    });

  /** The trees with a row that is not revoked. */
  async function going(): Promise<unknown[]> {
    const { rows } = await pool().query<{ tree_id: string }>(
      'SELECT DISTINCT tree_id FROM agent_token_ledger WHERE revoked_at IS NULL'
    );
    return rows.map((row) => row.tree_id).sort();
  }

  /** Wait until `count` sessions of the suite's database wait for a lock. */
  const waiting = (count: number) =>
    expect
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
      .toBe(count);

  const revokedAtOf = async (id: string) =>
    (await people.findById(realmId, id))?.agentSessionsRevokedAt;

  it('ends every live tree of the person, and leaves one that ran out, one that had ended and another person’s', async () => {
    const other = await person();
    const live = [
      await plant(),
      await plant({ expiresAt: now + 9 * MINUTE }),
      // No access token of it works any more, but its refresh token does.
      await plant({ expiresAt: now - MINUTE }),
      // A refresh may have read this one just before it expired.
      await plant({ expiresAt: now - MINUTE }),
    ];
    await store(defined(live[0]));
    await store(defined(live[2]));
    await store(defined(live[3]), { expiresAt: now - 1000 });
    const ranOut = await plant({ expiresAt: now - MINUTE });
    await store(ranOut, { expiresAt: now - 10 * MINUTE });
    const theirs = await plant({ userId: other });
    await store(theirs, { of: other });
    const before = await plant();
    await db().transaction((tx) =>
      ledger.endTree(
        {
          realmId,
          treeId: before,
          endedBy: 'system',
          reason: 'client_revocation',
        },
        tx
      )
    );

    const ended = await endAll();

    expect(ended).toMatchObject({
      trees: 4,
      nodes: 8,
      lastExpiresAt: now + 9 * MINUTE,
      families: 0,
    });
    expect(await going()).toEqual([ranOut, theirs].sort());
    const { rows } = await pool().query(
      `SELECT tree_id, whole_tree, ended_by, reason, ended_at::text
         FROM agent_tree_ends WHERE ended_by <> 'system' ORDER BY tree_id`
    );
    expect(rows).toEqual(
      [...live].sort().map((tree_id) => ({
        tree_id,
        whole_tree: true,
        ended_by: `user:${userId}`,
        reason: 'owner_revocation',
        ended_at: String(ended.at),
      }))
    );
    expect(
      (await tokens.findByUserId(userId)).map(({ treeId }) => treeId)
    ).toEqual([]);

    // Nothing is left for a second one.
    expect(await endAll()).toMatchObject({
      trees: 0,
      nodes: 0,
      lastExpiresAt: null,
      families: 0,
    });
    expect(await endAll(other)).toMatchObject({ trees: 1, nodes: 2 });
  });

  it('ends nothing of a person in another realm', async () => {
    const treeId = await plant();
    const elsewhere = (
      await createRealmsRepository(db()).create({ name: 'other' })
    ).id;
    const at = Date.now();
    await db().transaction(async (tx) => {
      await people.recordAgentSessionsRevoked(elsewhere, userId, at, tx);
      expect(
        await ledger.endTreesOf(
          {
            realmId: elsewhere,
            userId,
            endedBy: `user:${userId}`,
            reason: 'owner_revocation',
            at,
          },
          tx
        )
      ).toEqual({ trees: 0, nodes: 0, lastExpiresAt: null });
    });
    expect(await going()).toEqual([treeId]);
    expect(await revokedAtOf(userId)).toBeNull();
  });

  it('ends the refresh families of agents in no tree, and counts those that worked', async () => {
    const other = await person();
    const family = await store(null);
    const second = await store(null);
    const expired = await store(null, { expiresAt: now - MINUTE });
    const ofApp = await store(null, { oauthClientId: appRowId });
    const theirs = await store(null, { of: other });

    expect(await endAll()).toMatchObject({ trees: 0, families: 2 });

    const rows = await db()
      .select({
        id: refreshTokens.id,
        revoked: refreshTokens.revoked,
        reason: refreshTokens.revokedReason,
      })
      .from(refreshTokens);
    const revoked = { revoked: true, reason: 'owner_revocation' };
    const left = { revoked: false, reason: null };
    expect(Object.fromEntries(rows.map(({ id, ...row }) => [id, row]))).toEqual(
      {
        [family.id]: revoked,
        [second.id]: revoked,
        [expired.id]: revoked,
        [ofApp.id]: left,
        [theirs.id]: left,
      }
    );
  });

  it('keeps the time with the account, moves it only forward, and changes nothing else of it', async () => {
    const before = await people.findById(realmId, userId);
    expect(before?.agentSessionsRevokedAt).toBeNull();

    const { at } = await endAll();
    expect(await people.findById(realmId, userId)).toEqual({
      ...before,
      agentSessionsRevokedAt: expect.any(Number),
    });
    const kept = Number(await revokedAtOf(userId));
    expect(kept).toBeGreaterThanOrEqual(at);

    const record = (time: number) =>
      db().transaction((tx) =>
        people.recordAgentSessionsRevoked(realmId, userId, time, tx)
      );
    // A server whose clock is behind: the database's, which dates the codes, counts.
    await record(at - HOUR);
    const later = Number(await revokedAtOf(userId));
    expect(later).toBeGreaterThanOrEqual(kept);
    expect(later).toBeLessThan(at + HOUR);
    // One whose clock is ahead, and then one that is right.
    await record(at + HOUR);
    await record(at);
    expect(await revokedAtOf(userId)).toBe(at + HOUR);
  });

  it('finds the tree of a grant that holds the person’s lock, and a grant that waits for it finds the time', async () => {
    let end: ReturnType<typeof endAll> | undefined;
    await db().transaction(async (tx) => {
      await tokens.lockForIssue(userId, tx);
      end = endAll();
      await waiting(1);
      await plant({}, tx);
    });
    expect(await end).toMatchObject({ trees: 1 });
    expect(await going()).toEqual([]);

    let read: Promise<number | null | undefined> | undefined;
    await endAll(userId, async () => {
      read = db().transaction(async (tx) => {
        await tokens.lockForIssue(userId, tx);
        return (await people.findById(realmId, userId, tx))
          ?.agentSessionsRevokedAt;
      });
      await waiting(1);
    });
    expect(await read).toEqual(expect.any(Number));
    expect(await read).toBe(await revokedAtOf(userId));
  });

  it('takes turns with a disablement of the account and with the end of a whole client, and never deadlocks', async () => {
    const plantAll = async () => {
      for (let tree = 0; tree < 3; tree += 1) await store(await plant());
      await store(null);
    };
    /** As an admin disables an account: its row first, then its tokens. */
    const disable = () =>
      db().transaction(async (tx) => {
        await tx
          .update(users)
          .set({ enabled: false })
          .where(eq(users.id, userId));
        await tokens.revokeAllForUser(
          userId,
          'account_disabled',
          { trees: 'end' },
          tx
        );
      });
    const suspend = () =>
      tokens.revokeAllForClient(agentRowId, 'client_suspended');
    for (const beside of [disable, suspend]) {
      for (let run = 0; run < RUNS; run += 1) {
        await plantAll();
        // A deadlock would fail the one or the other.
        await Promise.all([endAll(), beside()]);
        expect(await going()).toEqual([]);
        await db()
          .update(users)
          .set({ enabled: true })
          .where(eq(users.id, userId));
      }
    }
  }, 120_000);

  it('lists the revoked tokens of one person', async () => {
    const other = await person();
    await plant();
    await plant({ userId: other });
    const { at } = await endAll();
    await endAll(other);
    const page = (person: { realmId: string; userId: string }) =>
      ledger.listRevoked({ now: at, person, limit: 10 });

    expect(await page({ realmId, userId })).toHaveLength(2);
    expect(await page({ realmId: randomUUID(), userId })).toEqual([]);
    expect(await ledger.listRevoked({ now: at, limit: 10 })).toHaveLength(4);
  });
});
