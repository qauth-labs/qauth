/**
 * Real-DB integration tests for the required-actions repository (#635).
 *
 * Exercises what the recording-client tests cannot: the unique index that
 * makes a second write idempotent, the CHECKs that close `action` and
 * `source`, the foreign key that holds a user to its realm, and the cascade
 * from the user and the realm.
 *
 * Requires Docker; self-skips without it and fails on CI
 * (`requireDockerOrSkip`).
 */
import { NotFoundError } from '@qauth-labs/shared-errors';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { eq } from 'drizzle-orm';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import {
  adminGrants,
  groupMembers,
  groups,
  realms,
  requiredActionJobs,
  userRequiredActions,
  users,
} from '../schema';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createUserRequiredActionsRepository,
  type UserRequiredActionsRepository,
} from './user-required-actions.repository';

describe('user required actions repository integration (real Postgres, #635)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let repository: UserRequiredActionsRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    repository = createUserRequiredActionsRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
  });

  function db() {
    if (!ctx) throw new Error('integration db not initialised');
    return ctx.database.db;
  }

  async function seedUser(name: string) {
    const [realm] = await db()
      .insert(realms)
      .values({ name })
      .returning({ id: realms.id });
    assert.isDefined(realm);
    const [user] = await db()
      .insert(users)
      .values({ realmId: realm.id })
      .returning();
    assert.isDefined(user);
    return { realmId: realm.id, userId: user.id };
  }

  it('adds an action and lists it', async () => {
    const { realmId, userId } = await seedUser('realm-add');

    await expect(
      repository.add({
        realmId,
        userId,
        action: 'update_password',
        source: 'admin',
      })
    ).resolves.toBe(true);

    const pending = await repository.listForUser(realmId, userId);
    expect(pending).toEqual([
      {
        id: expect.any(String),
        action: 'update_password',
        source: 'admin',
        requestedBy: null,
        createdAt: expect.any(Number),
      },
    ]);
  });

  it('keeps the admin who asked (#700), and refuses half of who asked', async () => {
    const { realmId, userId } = await seedUser('realm-requester');

    await repository.add({
      realmId,
      userId,
      action: 'setup_passkey',
      source: 'admin',
      requestedBy: { type: 'client', id: 'ops-robot' },
    });

    expect(await repository.listForUser(realmId, userId)).toEqual([
      {
        id: expect.any(String),
        action: 'setup_passkey',
        source: 'admin',
        requestedBy: { type: 'client', id: 'ops-robot' },
        createdAt: expect.any(Number),
      },
    ]);
    await expect(
      db().insert(userRequiredActions).values({
        realmId,
        userId,
        action: 'setup_mfa',
        source: 'admin',
        requestedByType: 'user',
      })
    ).rejects.toThrow();
    // An id with no type: the CHECK holds the type to a value, never to NULL.
    await expect(
      db().insert(userRequiredActions).values({
        realmId,
        userId,
        action: 'setup_mfa',
        source: 'admin',
        requestedById: 'ops-robot',
      })
    ).rejects.toThrow();
  });

  it('keeps the first row when the same action is added again', async () => {
    const { realmId, userId } = await seedUser('realm-idempotent');
    await repository.add({
      realmId,
      userId,
      action: 'update_password',
      source: 'admin',
    });
    const [first] = await repository.listForUser(realmId, userId);

    await expect(
      repository.add({
        realmId,
        userId,
        action: 'update_password',
        source: 'admin',
        requestedBy: { type: 'client', id: 'ops-robot' },
      })
    ).resolves.toBe(false);

    const rows = await repository.listForUser(realmId, userId);
    expect(rows).toEqual([first]);
  });

  it('marks what an admin asked for as reported once the person reports it, and never back', async () => {
    const { realmId, userId } = await seedUser('realm-reported');
    await repository.add({
      realmId,
      userId,
      action: 'update_password',
      source: 'admin',
      requestedBy: { type: 'client', id: 'ops-robot' },
    });
    const [asked] = await repository.listForUser(realmId, userId);
    const reported = [{ ...asked, source: 'user_report' }];

    const report = {
      realmId,
      userId,
      action: 'update_password',
      source: 'user_report',
    } as const;
    await expect(repository.add(report)).resolves.toBe(false);
    expect(await repository.listForUser(realmId, userId)).toEqual(reported);

    // A removal of what an admin asked for no longer finds it.
    await expect(
      repository.remove(realmId, userId, 'update_password', undefined, 'admin')
    ).resolves.toBe(false);

    // In a caller's transaction too, and an admin's later request changes nothing.
    await db().transaction((tx) => repository.add(report, tx));
    await repository.add({ ...report, source: 'admin' });
    expect(await repository.listForUser(realmId, userId)).toEqual(reported);
  });

  it('lists the pending actions of one user, oldest first', async () => {
    const { realmId, userId } = await seedUser('realm-order');
    const other = await seedUser('realm-order-other');
    await repository.add({
      realmId,
      userId,
      action: 'setup_mfa',
      source: 'admin',
    });
    await repository.add({
      realmId,
      userId,
      action: 'update_password',
      source: 'user_report',
    });
    await repository.add({
      realmId: other.realmId,
      userId: other.userId,
      action: 'complete_profile',
      source: 'admin',
    });
    // Equal clocks within a second must not reorder: the id breaks the tie.
    await db()
      .update(userRequiredActions)
      .set({ createdAt: 1_700_000_000_000 })
      .where(eq(userRequiredActions.userId, userId));

    const pending = await repository.listForUser(realmId, userId);

    expect(pending.map((row) => row.action)).toEqual([
      'setup_mfa',
      'update_password',
    ]);
    expect(await repository.listForUser(realmId, randomMissingUser())).toEqual(
      []
    );
  });

  it("refuses a user that is not of the realm, and answers another realm's list as empty", async () => {
    const a = await seedUser('realm-a');
    const b = await seedUser('realm-b');

    await expect(
      repository.add({
        realmId: b.realmId,
        userId: a.userId,
        action: 'update_password',
        source: 'admin',
      })
    ).rejects.toBeInstanceOf(NotFoundError);
    expect(await db().select().from(userRequiredActions)).toHaveLength(0);

    await repository.add({
      realmId: a.realmId,
      userId: a.userId,
      action: 'update_password',
      source: 'admin',
    });
    expect(await repository.listForUser(b.realmId, a.userId)).toEqual([]);
    await expect(
      repository.remove(b.realmId, a.userId, 'update_password')
    ).resolves.toBe(false);
    expect(await repository.listForUser(a.realmId, a.userId)).toHaveLength(1);
  });

  it('removes an action once, and says whether it deleted one', async () => {
    const { realmId, userId } = await seedUser('realm-remove');
    await repository.add({
      realmId,
      userId,
      action: 'update_password',
      source: 'admin',
    });
    await repository.add({
      realmId,
      userId,
      action: 'setup_mfa',
      source: 'admin',
    });

    await expect(
      repository.remove(realmId, userId, 'update_password')
    ).resolves.toBe(true);
    await expect(
      repository.remove(realmId, userId, 'update_password')
    ).resolves.toBe(false);

    expect(
      (await repository.listForUser(realmId, userId)).map((row) => row.action)
    ).toEqual(['setup_mfa']);
  });

  it('works inside a transaction, and a rollback takes the row with it', async () => {
    const { realmId, userId } = await seedUser('realm-tx');

    await db()
      .transaction(async (tx) => {
        await repository.add(
          { realmId, userId, action: 'update_password', source: 'admin' },
          tx
        );
        expect(await repository.listForUser(realmId, userId, tx)).toHaveLength(
          1
        );
        throw new Error('rollback');
      })
      .catch(() => undefined);

    expect(await repository.listForUser(realmId, userId)).toEqual([]);
  });

  it('refuses an action or a source outside the closed sets', async () => {
    const { realmId, userId } = await seedUser('realm-closed');

    await expect(
      db()
        .insert(userRequiredActions)
        // @ts-expect-error not one of USER_REQUIRED_ACTIONS
        .values({
          realmId,
          userId,
          action: 'reset_everything',
          source: 'admin',
        })
    ).rejects.toMatchObject({
      cause: {
        code: '23514',
        constraint: 'user_required_actions_action_known',
      },
    });
    await expect(
      db()
        .insert(userRequiredActions)
        // @ts-expect-error not one of USER_REQUIRED_ACTION_SOURCES
        .values({ realmId, userId, action: 'update_password', source: 'cron' })
    ).rejects.toMatchObject({
      cause: {
        code: '23514',
        constraint: 'user_required_actions_source_known',
      },
    });
  });

  it("refuses a row whose user is of another realm, even written past the repository's check", async () => {
    const a = await seedUser('realm-fk-a');
    const b = await seedUser('realm-fk-b');

    await expect(
      db().insert(userRequiredActions).values({
        realmId: b.realmId,
        userId: a.userId,
        action: 'update_password',
        source: 'admin',
      })
    ).rejects.toMatchObject({
      cause: {
        code: '23503',
        constraint: 'user_required_actions_user_realm_fk',
      },
    });
  });

  it('deletes the rows with the user and with the realm', async () => {
    const first = await seedUser('realm-cascade-user');
    const second = await seedUser('realm-cascade-realm');
    for (const { realmId, userId } of [first, second]) {
      await repository.add({
        realmId,
        userId,
        action: 'update_password',
        source: 'admin',
      });
    }

    await db().delete(users).where(eq(users.id, first.userId));
    expect(await repository.listForUser(first.realmId, first.userId)).toEqual(
      []
    );
    expect(
      await repository.listForUser(second.realmId, second.userId)
    ).toHaveLength(1);

    await db().delete(realms).where(eq(realms.id, second.realmId));
    expect(await db().select().from(userRequiredActions)).toHaveLength(0);
  });

  describe('a bulk job over a group (#700)', () => {
    const ADMIN = {
      type: 'user',
      id: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0faaaa',
    } as const;

    /**
     * A realm with a group of `count` members, ids in insertion order. The
     * member at `serviceAccountAt` is a service account's: the mark is set
     * when an account is created, and never changes.
     */
    async function seedGroup(
      name: string,
      count: number,
      serviceAccountAt?: number
    ) {
      const [realm] = await db()
        .insert(realms)
        .values({ name })
        .returning({ id: realms.id });
      assert.isDefined(realm);
      const [group] = await db()
        .insert(groups)
        .values({ realmId: realm.id, name: 'staff' })
        .returning({ id: groups.id });
      assert.isDefined(group);
      if (count === 0)
        return { realmId: realm.id, groupId: group.id, userIds: [] };
      const members = await db()
        .insert(users)
        .values(
          Array.from({ length: count }, (_, index) => ({
            realmId: realm.id,
            isServiceAccount: index === serviceAccountAt,
          }))
        )
        .returning({ id: users.id });
      await db()
        .insert(groupMembers)
        .values(
          members.map(({ id }) => ({
            realmId: realm.id,
            groupId: group.id,
            userId: id,
          }))
        );
      return {
        realmId: realm.id,
        groupId: group.id,
        userIds: members.map(({ id }) => id),
      };
    }

    async function runToEnd(realmId: string, jobId: string, batchSize: number) {
      for (;;) {
        const job = await repository.runJobBatch(realmId, jobId, batchSize);
        if (job === undefined || job.state !== 'running') return job;
      }
    }

    it('writes the action for every member once, in batches, and counts each', async () => {
      // One member owes it already; one is a service account's; one is an admin.
      const { realmId, groupId, userIds } = await seedGroup(
        'realm-bulk',
        25,
        1
      );
      await repository.add({
        realmId,
        userId: defined(userIds[0]),
        action: 'setup_mfa',
        source: 'admin',
      });
      await db()
        .insert(adminGrants)
        .values({
          userId: defined(userIds[2]),
          builtInRole: 'viewer',
          targetRealmId: realmId,
        });

      const started = await repository.startJob({
        realmId,
        groupId,
        action: 'setup_mfa',
        requestedBy: ADMIN,
        total: 25,
      });
      expect(started).toMatchObject({
        state: 'running',
        total: 25,
        processed: 0,
      });

      const done = await runToEnd(realmId, started.id, 10);

      expect(done).toMatchObject({
        state: 'completed',
        total: 25,
        processed: 25,
        added: 22,
        alreadyPending: 1,
        skipped: 2,
        finishedAt: expect.any(Number),
      });
      expect(
        await repository.listForUser(realmId, defined(userIds[3]))
      ).toEqual([
        {
          id: expect.any(String),
          action: 'setup_mfa',
          source: 'admin',
          requestedBy: ADMIN,
          createdAt: expect.any(Number),
        },
      ]);
      expect(
        await repository.listForUser(realmId, defined(userIds[1]))
      ).toEqual([]);
      expect(
        await repository.listForUser(realmId, defined(userIds[2]))
      ).toEqual([]);

      // Run again: nothing is written twice.
      const again = await repository.startJob({
        realmId,
        groupId,
        action: 'setup_mfa',
        requestedBy: ADMIN,
        total: 25,
      });
      expect(await runToEnd(realmId, again.id, 10)).toMatchObject({
        state: 'completed',
        added: 0,
        alreadyPending: 23,
        skipped: 2,
      });
      const rows = await db()
        .select()
        .from(userRequiredActions)
        .where(eq(userRequiredActions.realmId, realmId));
      expect(rows).toHaveLength(23);
    });

    it('reads a member who joined behind its cursor, as an imported account that kept its id can (#1341)', async () => {
      const { realmId, groupId } = await seedGroup('realm-bulk-kept', 4);
      const job = await repository.startJob({
        realmId,
        groupId,
        action: 'setup_mfa',
        requestedBy: ADMIN,
        total: 4,
      });
      await repository.runJobBatch(realmId, job.id, 2);

      // Every UUIDv7 of today comes after these. The third is a service account's.
      const kept = [
        '00000000-0000-4000-8000-000000000001',
        '00000000-0000-4000-8000-000000000002',
        '00000000-0000-4000-8000-000000000003',
      ];
      await db()
        .insert(users)
        .values(
          kept.map((id, index) => ({
            id,
            realmId,
            isServiceAccount: index === 2,
          }))
        );
      await db()
        .insert(groupMembers)
        .values(kept.map((userId) => ({ realmId, groupId, userId })));

      expect(await runToEnd(realmId, job.id, 2)).toMatchObject({
        state: 'completed',
        processed: 6,
        added: 6,
        alreadyPending: 0,
        skipped: 0,
      });
      expect(
        await repository.listForUser(realmId, defined(kept[0]))
      ).toHaveLength(1);
      expect(
        await repository.listForUser(realmId, defined(kept[1]))
      ).toHaveLength(1);
      expect(await repository.listForUser(realmId, defined(kept[2]))).toEqual(
        []
      );
    });

    it('runs one job per group and action, finds it only in its realm and group, and fails one', async () => {
      const { realmId, groupId } = await seedGroup('realm-bulk-one', 2);
      const other = await seedGroup('realm-bulk-other', 1);
      const job = await repository.startJob({
        realmId,
        groupId,
        action: 'setup_passkey',
        requestedBy: ADMIN,
        total: 2,
      });

      await expect(
        repository.startJob({
          realmId,
          groupId,
          action: 'setup_passkey',
          requestedBy: ADMIN,
          total: 2,
        })
      ).rejects.toThrow();
      expect(
        (await repository.findRunningJob(realmId, groupId, 'setup_passkey'))?.id
      ).toBe(job.id);
      expect(
        await repository.findRunningJob(realmId, groupId, 'setup_mfa')
      ).toBeUndefined();
      expect(
        await repository.findJob(other.realmId, groupId, job.id)
      ).toBeUndefined();
      expect(
        await repository.findJob(realmId, other.groupId, job.id)
      ).toBeUndefined();
      expect(
        await repository.takeOverJob(other.realmId, job.id, 0)
      ).toBeUndefined();
      // A job a batch moved a moment ago still moves: no request takes it over.
      expect(
        await repository.takeOverJob(realmId, job.id, 60_000)
      ).toBeUndefined();
      expect(await repository.takeOverJob(realmId, job.id, 0)).toMatchObject({
        state: 'running',
      });

      await repository.failJob(realmId, job.id);
      expect(await repository.findJob(realmId, groupId, job.id)).toMatchObject({
        state: 'failed',
        finishedAt: expect.any(Number),
      });
      expect(await repository.runJobBatch(realmId, job.id, 10)).toBeUndefined();
      expect(await repository.takeOverJob(realmId, job.id, 0)).toBeUndefined();
    });

    it('refuses a group of another realm, and goes with its group', async () => {
      const a = await seedGroup('realm-bulk-a', 0);
      const b = await seedGroup('realm-bulk-b', 0);
      await expect(
        repository.startJob({
          realmId: b.realmId,
          groupId: a.groupId,
          action: 'update_password',
          requestedBy: ADMIN,
          total: 0,
        })
      ).rejects.toThrow();

      const job = await repository.startJob({
        realmId: a.realmId,
        groupId: a.groupId,
        action: 'update_password',
        requestedBy: ADMIN,
        total: 0,
      });
      expect(await runToEnd(a.realmId, job.id, 10)).toMatchObject({
        state: 'completed',
        processed: 0,
      });
      await db().delete(groups).where(eq(groups.id, a.groupId));
      expect(await db().select().from(requiredActionJobs)).toEqual([]);
    });
  });
});

/** A well-formed user id no row has. */
function randomMissingUser(): string {
  return '0190f5a8-7c3e-7d10-8a4b-3c2d1e0fffff';
}
