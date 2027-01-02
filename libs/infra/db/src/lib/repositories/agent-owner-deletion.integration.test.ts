/**
 * Real-Postgres integration tests for the deletion of an account that owns agents
 * (ADR-014 §13, #1715): the functions of migration 0163, and the lock of the agents
 * before them.
 *
 * What only a database can prove: that neither function deletes half of an account, that
 * a person's own takes no active agent, also where one is made active while the deletion
 * waits, what stays of an agent that is gone, and that the deletion and a change of an
 * agent do not wait for each other. The accounts each function refuses for another
 * reason are in `self-deletion.integration.test.ts` and
 * `user-deletion.integration.test.ts`, the roles that may call them in
 * `../database-users/database-users.integration.test.ts`, and the calls that make all of
 * it in the auth server's `agent-owner-deletion.integration.test.ts`.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { createAgentAvatarsRepository } from './agent-avatars.repository';
import { createAgentBindingsRepository } from './agent-bindings.repository';
import { createAgentTokenLedgerRepository } from './agent-token-ledger.repository';
import {
  type AgentRecord,
  type AgentsRepository,
  createAgentsRepository,
} from './agents.repository';
import { createRealmsRepository, createRefreshTokensRepository } from './index';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createUsersRepository,
  type UsersRepository,
} from './users.repository';

const HOUR = 3_600_000;

describe('the deletion of an account that owns agents (real Postgres, #1715)', () => {
  let ctx: IntegrationDb | undefined;
  let agents: AgentsRepository;
  let users: UsersRepository;
  let realmId: string;
  let ownerId: string;
  let neighbourId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
    agents = createAgentsRepository(ctx.database.db);
    users = createUsersRepository(ctx.database.db);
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
    ownerId = await person();
    neighbourId = await person();
  });

  const db = () => defined(ctx).database.db;
  const pool = () => defined(ctx).database.pool;
  const person = async () =>
    (await users.create({ realmId }, testPrimaryCredential())).id;

  async function agentOf(
    handle: string,
    { owner = ownerId, active = true } = {}
  ): Promise<AgentRecord> {
    const agent = await agents.create(realmId, {
      handle,
      displayName: handle,
      ownerUserId: owner,
    });
    if (typeof agent === 'string') throw new Error(agent);
    return active ? agent : defined(await setActive(agent, false));
  }

  async function setActive(agent: AgentRecord, active: boolean) {
    const written = await agents.update(
      realmId,
      agent.id,
      { active },
      agent.version
    );
    if (typeof written === 'string') throw new Error(written);
    return written;
  }

  /** Lock, then delete, in one transaction, as the account API and the admin API do. */
  const remove = (how: 'deleteOwnAccount' | 'deleteAccount', id = ownerId) =>
    db().transaction(async (tx) => {
      await users.lockForDeletion(realmId, id, tx);
      return users[how](realmId, id, tx);
    });

  const handlesRetired = async () =>
    (
      await pool().query<{ handle: string }>(
        'SELECT handle FROM agent_handles_retired WHERE realm_id = $1 ORDER BY handle',
        [realmId]
      )
    ).rows.map(({ handle }) => handle);

  /** A live root of a tree in the agent, as the ledger has one. */
  async function plantRoot(agentId: string): Promise<string> {
    const treeId = randomUUID();
    await createAgentTokenLedgerRepository(db()).insert({
      jti: randomUUID(),
      treeId,
      nodeId: randomUUID(),
      realmId,
      userId: ownerId,
      agentId,
      kind: 'root',
      clientId: 'agent',
      scope: ['read'],
      aud: ['https://api.example.com'],
      depth: 0,
      issuedAt: Date.now(),
      expiresAt: Date.now() + HOUR,
    });
    return treeId;
  }

  it('is refused to a person while an agent is active, and then takes each agent with what it has', async () => {
    const first = await agentOf('first-bot');
    const second = await agentOf('second-bot', { active: false });
    const other = await agentOf('other-bot', { owner: neighbourId });
    await createAgentAvatarsRepository(db()).put(
      realmId,
      second.id,
      {
        width: 1,
        height: 1,
        image: Buffer.from('png'),
        sha256: 'a'.repeat(64),
      },
      null
    );
    await createAgentBindingsRepository(db()).create(realmId, second.id, {
      platform: 'github',
      externalId: '1',
      upstreamId: null,
      externalLogin: null,
      externalEmail: null,
      adapterRef: 'main',
      proof: {},
    });
    expect(await agents.countByOwner(realmId, ownerId)).toBe(2);
    expect(await agents.countActiveByOwner(realmId, ownerId)).toBe(1);

    expect(await remove('deleteOwnAccount')).toBe(false);
    expect(await users.findById(realmId, ownerId)).toBeDefined();
    expect(await agents.listByOwner(realmId, ownerId)).toHaveLength(2);
    expect(await handlesRetired()).toEqual([]);

    await setActive(first, false);
    expect(await agents.countActiveByOwner(realmId, ownerId)).toBe(0);
    expect(await remove('deleteOwnAccount')).toBe(true);
    expect(await users.findById(realmId, ownerId)).toBeUndefined();
    for (const table of ['agent_avatars', 'agent_bindings']) {
      const { rowCount } = await pool().query(`SELECT 1 FROM ${table}`);
      expect(rowCount, table).toBe(0);
    }
    const { rows } = await pool().query('SELECT id FROM agents');
    expect(rows).toEqual([{ id: other.id }]);
  });

  it('keeps each handle taken in the realm, and nothing of the person or the agent with it', async () => {
    await agentOf('first-bot', { active: false });
    await agentOf('second-bot', { active: false });
    expect(await remove('deleteOwnAccount')).toBe(true);

    expect(await handlesRetired()).toEqual(['first-bot', 'second-bot']);
    const { rows } = await pool().query('SELECT * FROM agent_handles_retired');
    expect(Object.keys(defined(rows[0])).sort()).toEqual([
      'handle',
      'realm_id',
      'retired_at',
    ]);
    expect(
      await agents.create(realmId, {
        handle: 'first-bot',
        displayName: 'Mine now',
        ownerUserId: neighbourId,
      })
    ).toBe('handle_taken');
    // Another realm's agents have handles of their own.
    const elsewhere = await createRealmsRepository(db()).create({ name: 's' });
    const stranger = await users.create(
      { realmId: elsewhere.id },
      testPrimaryCredential()
    );
    expect(
      await agents.create(elsewhere.id, {
        handle: 'first-bot',
        displayName: 'Another',
        ownerUserId: stranger.id,
      })
    ).toMatchObject({ handle: 'first-bot' });
  });

  it('takes active agents where an admin deletes, ends their trees and keeps the ledger', async () => {
    const agent = await agentOf('busy-bot');
    await agentOf('idle-bot', { active: false });
    const treeId = await plantRoot(agent.id);

    expect(await remove('deleteAccount')).toBe(true);

    expect(await users.findById(realmId, ownerId)).toBeUndefined();
    expect(await agents.findById(realmId, agent.id)).toBeUndefined();
    expect(await handlesRetired()).toEqual(['busy-bot', 'idle-bot']);
    const { rows } = await pool().query(
      'SELECT agent_id, user_id, revoke_reason FROM agent_token_ledger WHERE tree_id = $1',
      [treeId]
    );
    expect(rows).toEqual([
      {
        agent_id: agent.id,
        user_id: ownerId,
        revoke_reason: 'account_deleted',
      },
    ]);
  });

  it('keeps every agent of an account it does not delete', async () => {
    const agent = await agentOf('kept-bot', { active: false });
    await pool().query(
      `INSERT INTO admin_grants (user_id, built_in_role, target_realm_id) VALUES ($1, 'viewer', $2)`,
      [ownerId, realmId]
    );
    for (const how of ['deleteOwnAccount', 'deleteAccount'] as const)
      expect(await remove(how), how).toBe(false);
    expect(await agents.findById(realmId, agent.id)).toBeDefined();
    expect(await handlesRetired()).toEqual([]);
  });

  it('refuses a person whose agent is made active while the deletion waits for it, whoever calls the function', async () => {
    const agent = await agentOf('woken-bot', { active: false });
    const owner = await pool().connect();
    try {
      await owner.query('BEGIN');
      await owner.query('UPDATE agents SET active = true WHERE id = $1', [
        agent.id,
      ]);
      let settled = false;
      // The function alone, without the locks its caller takes first.
      const deletion = db()
        .transaction((tx) => users.deleteOwnAccount(realmId, ownerId, tx))
        .finally(() => {
          settled = true;
        });
      await sleep(300);
      expect(settled).toBe(false);
      await owner.query('COMMIT');
      expect(await deletion).toBe(false);
    } finally {
      owner.release();
    }
    expect(await agents.findById(realmId, agent.id)).toMatchObject({
      active: true,
    });
    expect(await users.findById(realmId, ownerId)).toBeDefined();
  });

  it('lets a change of an agent under way finish first, though it takes the token lock of the owner', async () => {
    const agent = await agentOf('changing-bot', { active: false });
    const tokens = createRefreshTokensRepository(db());
    let locked: () => void = () => undefined;
    const holdsAgent = new Promise<void>((resolve) => {
      locked = resolve;
    });
    let proceed: () => void = () => undefined;
    const deletionWaits = new Promise<void>((resolve) => {
      proceed = resolve;
    });
    // As the end of an agent's sessions locks: the agent, then its owner's tokens.
    const change = db().transaction(async (tx) => {
      await agents.lockOwned(realmId, ownerId, agent.id, tx);
      locked();
      await deletionWaits;
      await tokens.lockForRevocation(ownerId, tx);
    });
    await holdsAgent;
    const deletion = remove('deleteAccount');
    await sleep(300);
    proceed();
    await change;
    expect(await deletion).toBe(true);
  });
});
