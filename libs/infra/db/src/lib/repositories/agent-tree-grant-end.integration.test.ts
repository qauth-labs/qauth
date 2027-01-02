/**
 * Real-Postgres integration tests for the trigger of migration 0155 (ADR-015
 * Decision 1, #1711): an Authority Tree ends when a transaction leaves it no live
 * refresh token.
 *
 * What only a database can prove: that the rule holds for the write, whoever makes
 * it, and not for a rotation or the purge; that it is asked at the commit; that a
 * token a rotation of an earlier release wrote ends with the tree; and that the
 * grant stays when the walk fails. Each cause that revokes a family is in the auth
 * server's `authority-tree-revocation.integration.test.ts`, and the roles that fire
 * the trigger are in `../database-users/database-users.integration.test.ts`.
 *
 * And which tokens a sweep that spares trees leaves alone (ADR-014 decision 1,
 * #1726), which keeps the trigger from ending their tree.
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
import { eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type {
  DbClient,
  RefreshToken,
  RefreshTokensRepository,
} from '../../types';
import { oauthClients, users } from '../schema/core';
import { sessionRefreshFamilies } from '../schema/sessions';
import { refreshTokens } from '../schema/tokens';
import {
  type AgentTokenLedgerRepository,
  createAgentTokenLedgerRepository,
} from './agent-token-ledger.repository';
import {
  createOAuthClientsRepository,
  createRealmsRepository,
  createRefreshTokensRepository,
  createSessionsRepository,
  createUsersRepository,
} from './index';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';

const HOUR = 3_600_000;

describe('the end of a root’s grant (real Postgres, #1711)', () => {
  let ctx: IntegrationDb | undefined;
  let ledger: AgentTokenLedgerRepository;
  let tokens: RefreshTokensRepository;
  let realmId: string;
  let userId: string;
  let clientRowId: string;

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
  });

  const db = () => defined(ctx).database.db;
  const pool = () => defined(ctx).database.pool;

  /** Store a refresh token of `tree`, or of none, in a family of its own or that of `before`. */
  const store = (
    treeId: string | null,
    {
      before,
      expiresAt = Date.now() + HOUR,
      client = clientRowId,
      authTime = null,
    }: {
      before?: RefreshToken;
      expiresAt?: number;
      client?: string;
      authTime?: number | null;
    } = {},
    tx?: DbClient
  ) =>
    tokens.create(
      {
        userId,
        oauthClientId: client,
        tokenHash: randomBytes(32).toString('hex'),
        familyId: before?.familyId,
        previousTokenHash: before?.tokenHash,
        familyCreatedAt: Date.now(),
        familySessionExpiresAt: null,
        consentBasis: 'user',
        authTime,
        amr: null,
        upstream: null,
        treeId,
        grantedAud: treeId === null ? null : ['https://api.example.com'],
        authorizationDetails: null,
        agentId: null,
        expiresAt,
      },
      tx
    );

  /** A tree with a child, and the refresh token of its root. */
  async function plant(
    expiresAt?: number,
    of: { client?: string; authTime?: number } = {}
  ) {
    const treeId = randomUUID();
    const row = {
      treeId,
      realmId,
      userId,
      clientId: 'agent',
      scope: ['read'],
      aud: ['https://api.example.com'],
      issuedAt: Date.now(),
      expiresAt: Date.now() + HOUR,
    };
    const root = { jti: randomUUID(), nodeId: randomUUID() };
    await ledger.insert({ ...row, ...root, kind: 'root', depth: 0 });
    await ledger.insert({
      ...row,
      jti: randomUUID(),
      nodeId: randomUUID(),
      parentJti: root.jti,
      parentNodeId: root.nodeId,
      kind: 'spawn',
      depth: 1,
    });
    return { treeId, token: await store(treeId, { expiresAt, ...of }) };
  }

  /** What is left of a tree, and the record of its end. */
  async function stateOf(treeId: string) {
    const live = await ledger.countLiveNodes(realmId, treeId, Date.now());
    const { rows } = await pool().query<Record<string, unknown>>(
      `SELECT node_id, jti, whole_tree, ended_by, reason
         FROM agent_tree_ends WHERE tree_id = $1`,
      [treeId]
    );
    return { live, ends: rows };
  }

  const ALIVE = { live: 2, ends: [] };
  const endedFor = (reason: string) => ({
    live: 0,
    ends: [
      {
        node_id: null,
        jti: null,
        whole_tree: true,
        ended_by: 'system',
        reason,
      },
    ],
  });

  /** Why the stored token was revoked; `undefined` while it is live. */
  async function revokedFor({ id }: RefreshToken): Promise<unknown> {
    const [row] = await db()
      .select()
      .from(refreshTokens)
      .where(eq(refreshTokens.id, id));
    return defined(row).revoked ? defined(row).revokedReason : undefined;
  }

  /** What a rotation does to the presented token, in the transaction that stores the next one. */
  const rotate = (before: RefreshToken, tx: DbClient) =>
    tokens.revokeIfActive(before.id, 'rotated', tx);

  it.each([
    ['with a reason', `, revoked_reason = 'by_hand'`, 'by_hand'],
    ['without one', '', 'unknown'],
  ])(
    'ends the tree of a family that a plain UPDATE revokes %s, and no other tree',
    async (_, reason, recorded) => {
      const tree = await plant();
      const other = await plant();

      await pool().query(
        `UPDATE refresh_tokens SET revoked = true${reason} WHERE family_id = $1`,
        [tree.token.familyId]
      );

      expect(await stateOf(tree.treeId)).toEqual(endedFor(recorded));
      expect(await stateOf(other.treeId)).toEqual(ALIVE);
      expect(await revokedFor(other.token)).toBeUndefined();
    }
  );

  it('ends nothing for a rotation, and asks when it commits', async () => {
    const tree = await plant();

    const next = await db().transaction(async (tx) => {
      await rotate(tree.token, tx);
      return store(tree.treeId, { before: tree.token }, tx);
    });

    expect(await stateOf(tree.treeId)).toEqual(ALIVE);
    await tokens.revokeFamily(next.familyId, 'replay_detected');
    expect(await stateOf(tree.treeId)).toEqual(endedFor('replay_detected'));
  });

  it('ends the tree and the new token for a rotation that names no tree, as one of an earlier release', async () => {
    const tree = await plant();

    const next = await db().transaction(async (tx) => {
      await rotate(tree.token, tx);
      return store(null, { before: tree.token }, tx);
    });

    expect(await stateOf(tree.treeId)).toEqual(endedFor('rotated'));
    expect(await revokedFor(next)).toBe('rotated');
  });

  it('does not count a token that has expired as live', async () => {
    const tree = await plant();
    const expired = await store(tree.treeId, { expiresAt: Date.now() - 1 });

    await tokens.revoke(tree.token.id, 'user_disabled');

    expect(await stateOf(tree.treeId)).toEqual(endedFor('user_disabled'));
    expect(await revokedFor(expired)).toBe('user_disabled');
  });

  it('ends nothing when the purge deletes the expired tokens', async () => {
    const tree = await plant(Date.now() - 1);

    expect(await tokens.deleteExpired()).toBe(1);

    expect(await stateOf(tree.treeId)).toEqual(ALIVE);
  });

  it('ends the tree of an account whose tokens are revoked and which is then deleted, once and for the deletion', async () => {
    const tree = await plant();

    await db().transaction(async (tx) => {
      await tokens.revokeAllForUser(
        userId,
        'credentials_removed',
        { trees: 'end' },
        tx
      );
      await tx.delete(users).where(eq(users.id, userId));
    });

    // The deletion ends it as it runs (#1725); this trigger asks at the commit, and
    // finds nothing left to end.
    expect(await stateOf(tree.treeId)).toEqual(endedFor('account_deleted'));
  });

  it('records the one end of a tree that was ended through the ledger', async () => {
    const tree = await plant();

    await db().transaction((tx) =>
      ledger.endTree(
        {
          realmId,
          treeId: tree.treeId,
          endedBy: 'client:agent',
          reason: 'client_revocation',
        },
        tx
      )
    );

    expect(await stateOf(tree.treeId)).toMatchObject({
      live: 0,
      ends: [{ ended_by: 'client:agent' }],
    });
  });

  it('keeps the grant when the walk fails', async () => {
    const tree = await plant();

    // The walk refuses a snapshot that may be older than the last child.
    await expect(
      db().transaction(
        (tx) => tokens.revokeFamily(tree.token.familyId, 'logout', tx),
        { isolationLevel: 'repeatable read' }
      )
    ).rejects.toThrow();

    expect(await revokedFor(tree.token)).toBeUndefined();
    expect(await stateOf(tree.treeId)).toEqual(ALIVE);
  });

  it('waits for a mint that holds the tree longer than a request may, and ends its child too', async () => {
    const tree = await plant();
    let ending: Promise<unknown> | undefined;
    await db().transaction(async (mint) => {
      const root = defined(await ledger.lockRoot(realmId, tree.treeId, mint));
      ending = db().transaction(async (tx) => {
        await tx.execute(
          sql`select set_config(name, '1000', true) from unnest(array['statement_timeout', 'lock_timeout']) as name`
        );
        await tokens.revokeFamily(tree.token.familyId, 'logout', tx);
      });
      await sleep(1500);
      await ledger.insert(
        {
          ...root,
          jti: randomUUID(),
          nodeId: randomUUID(),
          parentJti: root.jti,
          parentNodeId: root.nodeId,
          kind: 'spawn',
          depth: 1,
        },
        mint
      );
    });
    await ending;

    expect(await stateOf(tree.treeId)).toEqual(endedFor('logout'));
  });

  it('names each tree once that the end of a person’s grant to a client ended', async () => {
    const trees = [await plant(), await plant()];
    await store(defined(trees[0]).treeId, { before: defined(trees[0]).token });
    await store(null);

    const { revokedCount, treeIds } = await tokens.revokeAllForUserAndClient(
      userId,
      clientRowId,
      'consent_revoked'
    );

    expect(revokedCount).toBe(4);
    expect([...treeIds].sort()).toEqual(
      trees.map(({ treeId }) => treeId).sort()
    );
    for (const { treeId } of trees)
      expect(await stateOf(treeId)).toEqual(endedFor('consent_revoked'));
  });

  describe('a sweep of the person’s tokens (#1726)', () => {
    const AUTH_TIME = Date.now() - 60_000;

    /**
     * What the person has of one sign-in: the tree of an agent, a token of that
     * agent in no tree, the tree of a client that is an agent no more, and the
     * token of an app.
     */
    async function signIn() {
      const other = async (clientId: string) =>
        (
          await createOAuthClientsRepository(db()).create({
            realmId,
            clientId,
            clientSecretHash: 'hash',
            name: clientId,
            redirectUris: ['https://app.example.com/cb'],
            scopes: ['read'],
            grantTypes: ['authorization_code', 'refresh_token'],
          })
        ).id;
      await db()
        .update(oauthClients)
        .set({ isAgent: true })
        .where(eq(oauthClients.id, clientRowId));
      const authTime = AUTH_TIME;
      const agent = await plant(undefined, { authTime });
      const treeless = await store(null, { authTime });
      const former = await plant(undefined, {
        client: await other('former-agent'),
        authTime,
      });
      const app = await store(null, { client: await other('app'), authTime });
      const session = await createSessionsRepository(db()).create({
        realmId,
        userId,
        authTime,
        amr: ['pwd'],
        expiresAt: Date.now() + HOUR,
      });
      await db()
        .insert(sessionRefreshFamilies)
        .values(
          [agent.token, treeless, former.token, app].map(({ familyId }) => ({
            sessionId: session.id,
            familyId,
          }))
        );
      return { agent, treeless, former, app, sessionId: session.id };
    }

    const SWEEPS: readonly (readonly [
      method: string,
      sweep: (sessionId: string, trees: 'spare' | 'end') => Promise<number>,
    ])[] = [
      [
        'revokeAllForUser',
        (_, trees) => tokens.revokeAllForUser(userId, 'swept', { trees }),
      ],
      [
        'revokeFamiliesOfSignIns',
        (_, trees) =>
          tokens.revokeFamiliesOfSignIns(userId, [AUTH_TIME], 'swept', {
            trees,
          }),
      ],
      [
        'revokeFamiliesOfSession',
        (sessionId, trees) =>
          tokens.revokeFamiliesOfSession(userId, sessionId, 'swept', { trees }),
      ],
    ];

    it.each(SWEEPS)(
      '%s spares the tree of an agent alone',
      async (_, sweep) => {
        const { agent, treeless, former, app, sessionId } = await signIn();

        expect(await sweep(sessionId, 'spare')).toBe(3);

        expect(await revokedFor(agent.token)).toBeUndefined();
        expect(await stateOf(agent.treeId)).toEqual(ALIVE);
        for (const token of [treeless, former.token, app])
          expect(await revokedFor(token)).toBe('swept');
        expect(await stateOf(former.treeId)).toEqual(endedFor('swept'));
      }
    );

    it.each(SWEEPS)('%s ends every tree when told to', async (_, sweep) => {
      const { agent, treeless, former, app, sessionId } = await signIn();

      expect(await sweep(sessionId, 'end')).toBe(4);

      for (const token of [agent.token, treeless, former.token, app])
        expect(await revokedFor(token)).toBe('swept');
      for (const { treeId } of [agent, former])
        expect(await stateOf(treeId)).toEqual(endedFor('swept'));
    });
  });
});
