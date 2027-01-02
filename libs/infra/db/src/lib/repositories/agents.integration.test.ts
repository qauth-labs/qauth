/**
 * Real-Postgres integration tests for the agents of a realm, their avatars and
 * their bindings (ADR-014 §13, #1654).
 *
 * What only a database can prove: the form of a handle, that it is unique in
 * its realm, fixed by the first binding and never one of a removed agent, also
 * against a transaction that runs at the same time; that an agent and its owner
 * share a realm, and the owner stays while the agent does; and that one
 * upstream identity serves one agent. The grants of the roles are held by
 * `../database-users/database-users.integration.test.ts`, and the deletion of a
 * realm by `realm-lifecycle-functions.integration.test.ts`.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { randomUUID } from 'node:crypto';

import { extractConstraintName } from '@qauth-labs/shared-errors';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { createAgentAvatarsRepository } from './agent-avatars.repository';
import {
  createAgentBindingsRepository,
  type NewAgentBinding,
} from './agent-bindings.repository';
import {
  type AgentRecord,
  createAgentsRepository,
  type NewAgent,
} from './agents.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createRealmsRepository } from './realms.repository';
import { createUsersRepository } from './users.repository';

describe('the agents of a realm (real Postgres, #1654)', () => {
  let ctx: IntegrationDb | undefined;
  let realmId: string;
  let ownerUserId: string;
  let otherRealmId: string;
  let otherOwnerId: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    ctx = await setupIntegrationDb();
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
    [realmId, ownerUserId] = await realmWithUser('a');
    [otherRealmId, otherOwnerId] = await realmWithUser('b');
  });

  const db = () => defined(ctx).database.db;
  const pool = () => defined(ctx).database.pool;
  const agents = () => createAgentsRepository(db());
  const avatars = () => createAgentAvatarsRepository(db());
  const bindings = () => createAgentBindingsRepository(db());

  async function realmWithUser(name: string): Promise<[string, string]> {
    const { id } = await createRealmsRepository(db()).create({ name });
    return [id, await userOf(id)];
  }

  async function userOf(realm: string): Promise<string> {
    const user = await createUsersRepository(db()).create(
      { realmId: realm },
      testPrimaryCredential()
    );
    return user.id;
  }

  const settings = (handle: string, rest: Partial<NewAgent> = {}) => ({
    handle,
    displayName: 'Release bot',
    ownerUserId,
    ...rest,
  });

  /** An agent of the realm, created. */
  async function agentOf(
    handle: string,
    rest: Partial<NewAgent> = {},
    realm = realmId
  ): Promise<AgentRecord> {
    const agent = await agents().create(realm, settings(handle, rest));
    if (agent === 'handle_taken') throw new Error(`${handle} is taken`);
    return agent;
  }

  const identity = (rest: Partial<NewAgentBinding> = {}): NewAgentBinding => ({
    platform: 'github',
    externalId: randomUUID(),
    upstreamId: '42',
    externalLogin: 'release-bot[bot]',
    externalEmail: null,
    adapterRef: randomUUID(),
    proof: { id: 42 },
    ...rest,
  });

  const retire = (handle: string) =>
    pool().query(
      'INSERT INTO agent_handles_retired (realm_id, handle) VALUES ($1, $2)',
      [realmId, handle]
    );

  /** The constraint a statement is refused by. */
  async function refusalOf(
    promise: Promise<unknown>
  ): Promise<string | undefined> {
    try {
      await promise;
    } catch (error) {
      return extractConstraintName(error);
    }
    throw new Error('expected the statement to be refused');
  }

  /**
   * What `statement` comes to when it starts while `first` has run in a
   * transaction that is still open, which then commits.
   */
  async function against<Result>(
    first: readonly (readonly [sql: string, values: unknown[]])[],
    statement: () => Promise<Result>
  ): Promise<Result> {
    const client = await pool().connect();
    try {
      await client.query('BEGIN');
      for (const [sql, values] of first) await client.query(sql, values);
      const second = statement();
      // It waits for the lock the open transaction holds.
      await expect
        .poll(
          async () => {
            const { rows } = await client.query<{ waiting: number }>(
              `SELECT count(*)::int AS waiting FROM pg_locks WHERE NOT granted
                AND pg_backend_pid() = ANY(pg_blocking_pids(pid))`
            );
            return rows[0]?.waiting;
          },
          { timeout: 10_000 }
        )
        .toBeGreaterThan(0);
      await client.query('COMMIT');
      return await second;
    } finally {
      // Closed, not returned: a failed wait leaves its transaction open.
      client.release(true);
    }
  }

  describe('a handle', () => {
    it('is unique in its realm, and free in another', async () => {
      await agentOf('release-bot');

      expect(await agents().create(realmId, settings('release-bot'))).toBe(
        'handle_taken'
      );
      const other = await agentOf(
        'release-bot',
        { ownerUserId: otherOwnerId },
        otherRealmId
      );

      expect(other.realmId).toBe(otherRealmId);
      // Found in the realm that is asked for alone.
      expect(
        (await agents().findByHandle(realmId, 'release-bot'))?.ownerUserId
      ).toBe(ownerUserId);
      expect(
        (await agents().findByHandle(otherRealmId, 'release-bot'))?.ownerUserId
      ).toBe(otherOwnerId);
    });

    it('finds an agent for anybody while it is public and its owner is enabled (#1666)', async () => {
      const agent = await agentOf('release-bot');
      await agentOf('private-bot', { profileVisibility: 'private' });
      const found = (handle: string, realm = realmId) =>
        agents().findPublicByHandle(realm, handle);

      expect(await found('release-bot')).toEqual({
        id: agent.id,
        handle: 'release-bot',
        displayName: 'Release bot',
        description: null,
        active: true,
        ownerUserId,
      });
      expect(await found('private-bot')).toBeUndefined();
      expect(await found('nobody')).toBeUndefined();
      expect(await found('release-bot', otherRealmId)).toBeUndefined();

      const enable = (enabled: boolean) =>
        pool().query('UPDATE users SET enabled = $2 WHERE id = $1', [
          ownerUserId,
          enabled,
        ]);
      await enable(false);
      expect(await found('release-bot')).toBeUndefined();
      await enable(true);
      expect(await found('release-bot')).toMatchObject({ id: agent.id });
    });

    it.each([
      ['Release_Bot', 'agents_handle_format'],
      ['a.b', 'agents_handle_format'],
      ['a+b', 'agents_handle_format'],
      ['a', 'agents_handle_format'],
      ['-bot', 'agents_handle_format'],
      ['bot\n', 'agents_handle_format'],
      ['0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b', 'agents_handle_not_uuid'],
      ['0190f5a87c3e7d108a4b3c2d1e0f9a8b', 'agents_handle_not_uuid'],
    ])('is refused as %j', async (handle, constraint) => {
      expect(await refusalOf(agents().create(realmId, settings(handle)))).toBe(
        constraint
      );

      const agent = await agentOf('release-bot');
      expect(
        await refusalOf(agents().update(realmId, agent.id, { handle }, 1))
      ).toBe(constraint);
    });

    it('is not one of a removed agent of the realm, for a new agent or a changed one', async () => {
      await retire('builder');
      const agent = await agentOf('release-bot');

      expect(await agents().create(realmId, settings('builder'))).toBe(
        'handle_taken'
      );
      expect(
        await agents().update(realmId, agent.id, { handle: 'builder' }, 1)
      ).toBe('handle_taken');
      expect(await agents().findById(realmId, agent.id)).toEqual(agent);

      await agentOf('builder', { ownerUserId: otherOwnerId }, otherRealmId);
    });

    it('changes before the first binding, and never after it', async () => {
      const agent = await agentOf('release-bot');

      expect(
        await agents().update(realmId, agent.id, { handle: 'builder' }, 1)
      ).toMatchObject({ handle: 'builder', version: 2 });

      const binding = defined(
        await bindings().create(realmId, agent.id, identity())
      );
      expect(
        await agents().update(realmId, agent.id, { handle: 'other' }, 2)
      ).toBe('handle_fixed');
      // The rest still changes, also where the caller names the handle it has.
      expect(
        await agents().update(
          realmId,
          agent.id,
          { handle: 'builder', displayName: 'Builder' },
          2
        )
      ).toMatchObject({ displayName: 'Builder', version: 3 });

      // What the agent did under the handle outlives the binding.
      await bindings().delete(realmId, agent.id, binding.id);
      expect(
        await agents().update(realmId, agent.id, { handle: 'other' }, 3)
      ).toBe('handle_fixed');
      // And nobody takes the mark away first.
      expect(
        await refusalOf(
          pool().query('UPDATE agents SET handle_fixed = false WHERE id = $1', [
            agent.id,
          ])
        )
      ).toBe('agents_handle_fixed');
    });

    it('is fixed by a binding that is made at the same time', async () => {
      const agent = await agentOf('release-bot');

      expect(
        await against(
          [
            [
              `INSERT INTO agent_bindings
                 (agent_id, realm_id, platform, external_id, adapter_ref, proof)
               VALUES ($1, $2, 'github', '1', 'main', '{}')`,
              [agent.id, realmId],
            ],
          ],
          () => agents().update(realmId, agent.id, { handle: 'builder' }, 1)
        )
      ).toBe('handle_fixed');
    });

    it.each(['a new agent', 'a changed one'])(
      'is not taken by %s from an agent that is removed at the same time',
      async (taker) => {
        const agent = await agentOf('release-bot');
        const other = await agentOf('builder');

        expect(
          await against(
            [
              ['DELETE FROM agents WHERE id = $1', [agent.id]],
              [
                'INSERT INTO agent_handles_retired (realm_id, handle) VALUES ($1, $2)',
                [realmId, 'release-bot'],
              ],
            ],
            () =>
              taker === 'a new agent'
                ? agents().create(realmId, settings('release-bot'))
                : agents().update(
                    realmId,
                    other.id,
                    { handle: 'release-bot' },
                    1
                  )
          )
        ).toBe('handle_taken');
      }
    );
  });

  it('starts active, with a public profile and a ceiling that allows nothing', async () => {
    const agent = await agentOf('release-bot');

    expect(agent).toMatchObject({
      active: true,
      profileVisibility: 'public',
      rootCeiling: { scopes: [], rights: {} },
      description: null,
      handleFixed: false,
      version: 1,
    });
    expect(await agents().listByOwner(realmId, ownerUserId)).toEqual([agent]);
    expect(await agents().listByOwner(otherRealmId, ownerUserId)).toEqual([]);
  });

  it('is its owner’s alone: nobody else finds, locks or lists it (#1664)', async () => {
    const { id } = await agentOf('release-bot');
    const neighbour = await userOf(realmId);

    expect(await agents().findOwned(realmId, ownerUserId, id)).toMatchObject({
      id,
    });
    expect(await agents().ownsAny(realmId, ownerUserId)).toBe(true);
    expect(await agents().countByOwner(realmId, ownerUserId)).toBe(1);
    for (const [realm, user] of [
      [realmId, neighbour],
      [otherRealmId, ownerUserId],
    ] as const) {
      expect(await agents().findOwned(realm, user, id)).toBeUndefined();
      expect(
        await db().transaction((tx) => agents().lockOwned(realm, user, id, tx))
      ).toBeUndefined();
      expect(await agents().pageByOwner(realm, user, { limit: 5 })).toEqual([]);
      expect(await agents().ownsAny(realm, user)).toBe(false);
      expect(await agents().countByOwner(realm, user)).toBe(0);
    }
  });

  it('pages an owner’s agents newest first, each once (#1664)', async () => {
    const created: string[] = [];
    for (const handle of ['one', 'two', 'three'])
      created.push((await agentOf(handle)).id);
    const newestFirst = (await agents().listByOwner(realmId, ownerUserId)).map(
      ({ id }) => id
    );
    expect([...newestFirst].sort()).toEqual([...created].sort());

    const first = await agents().pageByOwner(realmId, ownerUserId, {
      limit: 2,
    });
    const last = defined(first.at(-1));
    const second = await agents().pageByOwner(realmId, ownerUserId, {
      limit: 2,
      after: { at: last.createdAt, id: last.id },
    });

    expect([...first, ...second].map(({ id }) => id)).toEqual(newestFirst);
  });

  it('is changed only at the version that was read, in its realm', async () => {
    const { id } = await agentOf('release-bot');
    const rootCeiling = {
      scopes: ['repo:read'],
      rights: { github: { locations: ['acme/widgets'], actions: ['read'] } },
    };

    expect(
      await agents().update(otherRealmId, id, { active: false }, 1)
    ).toBeUndefined();
    expect(
      await agents().update(realmId, id, { active: false, rootCeiling }, 1)
    ).toMatchObject({ active: false, rootCeiling, version: 2 });
    expect(
      await agents().update(realmId, id, { active: true }, 1)
    ).toBeUndefined();
    expect(await agents().findById(realmId, id)).toMatchObject({
      active: false,
      version: 2,
    });
  });

  it.each([
    'null',
    '[]',
    '{}',
    '{"scopes": []}',
    '{"scopes": {}, "rights": {}}',
  ])('takes no root ceiling of the shape %s', async (rootCeiling) => {
    expect(
      await refusalOf(
        pool().query(
          `INSERT INTO agents (realm_id, handle, display_name, owner_user_id, root_ceiling)
             VALUES ($1, 'release-bot', 'Bot', $2, $3::jsonb)`,
          [realmId, ownerUserId, rootCeiling]
        )
      )
    ).toBe('agents_root_ceiling_shape');
  });

  it('has an owner of its own realm, who is not deleted while it is there', async () => {
    expect(
      await refusalOf(
        agents().create(
          realmId,
          settings('release-bot', { ownerUserId: otherOwnerId })
        )
      )
    ).toBe('agents_owner_realm_fk');

    await agentOf('release-bot');
    expect(
      await refusalOf(
        pool().query('DELETE FROM users WHERE id = $1', [ownerUserId])
      )
    ).toBe('agents_owner_realm_fk');
  });

  it('has at most one avatar, replaced only by who read the one it has', async () => {
    const { id } = await agentOf('release-bot');
    const avatar = (fill: string) => ({
      width: 1,
      height: 2,
      image: Buffer.from(fill),
      sha256: fill.repeat(64),
    });

    expect(await avatars().put(realmId, id, avatar('a'), 'b'.repeat(64))).toBe(
      undefined
    );
    expect(await avatars().put(realmId, id, avatar('a'), null)).toMatchObject({
      size: 1,
      sha256: 'a'.repeat(64),
    });
    expect(await avatars().put(realmId, id, avatar('b'), null)).toBeUndefined();
    expect(
      await avatars().put(realmId, id, avatar('b'), 'a'.repeat(64))
    ).toMatchObject({ sha256: 'b'.repeat(64) });

    expect(await avatars().findImage(otherRealmId, id)).toBeUndefined();
    expect(await avatars().findImage(realmId, id)).toEqual({
      image: Buffer.from('b'),
      sha256: 'b'.repeat(64),
    });
    expect(
      await refusalOf(
        avatars().put(
          realmId,
          id,
          { ...avatar('c'), image: Buffer.alloc(512 * 1024 + 1) },
          'b'.repeat(64)
        )
      )
    ).toBe('agent_avatars_image_size');

    expect(await avatars().delete(otherRealmId, id)).toBeUndefined();
    expect(await avatars().delete(realmId, id)).toMatchObject({ size: 1 });
    expect(await avatars().find(realmId, id)).toBeUndefined();
    // An agent has an avatar in its own realm alone.
    expect(
      await refusalOf(avatars().put(otherRealmId, id, avatar('c'), null))
    ).toBe('agent_avatars_agent_realm_fk');
  });

  it('is bound once on a platform, as an identity no other agent has', async () => {
    const first = await agentOf('first');
    const second = await agentOf('second');
    const elsewhere = await agentOf(
      'first',
      { ownerUserId: otherOwnerId },
      otherRealmId
    );
    const bound = identity();
    const bind = (agent: AgentRecord, changes: Partial<NewAgentBinding> = {}) =>
      bindings().create(
        agent.realmId,
        agent.id,
        identity({ ...bound, ...changes })
      );

    const binding = await bind(first);
    expect(binding).toMatchObject({
      ...bound,
      realmId,
      agentId: first.id,
    });

    // A second one on the platform, for the agent.
    expect(await bindings().create(realmId, first.id, identity())).toBe(
      undefined
    );
    // The same reference in the realm, and the same identity in any realm.
    expect(await bind(second, { externalId: 'another' })).toBeUndefined();
    expect(await bind(second, { adapterRef: 'another' })).toBeUndefined();
    expect(await bind(elsewhere, { adapterRef: 'another' })).toBeUndefined();
    // A reference names an entry of one realm's configuration.
    expect(await bind(elsewhere, { externalId: 'another' })).toBeDefined();
    // Another platform has identities of its own, and one has one spelling.
    expect(await bind(second, { platform: 'gitlab' })).toBeDefined();
    expect(await refusalOf(bind(second, { platform: 'GitHub' }))).toBe(
      'agent_bindings_platform_format'
    );

    expect(await bindings().listByAgent(realmId, first.id)).toEqual([binding]);
    expect(
      await bindings().find(otherRealmId, first.id, 'github')
    ).toBeUndefined();
    // An agent is bound in its own realm alone.
    expect(
      await refusalOf(bindings().create(otherRealmId, second.id, identity()))
    ).toBe('agent_bindings_agent_realm_fk');
  });
});
