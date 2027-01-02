import {
  NotFoundError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import type { DbClient } from '../db';
import { createUsersRepository, USER_ID_CONSTRAINT } from './users.repository';

/**
 * A malformed id never reaches PostgreSQL (#754).
 *
 * `users.id` is a `uuid` column; PostgreSQL rejects any other shape as a query
 * parameter (22P02), which surfaced as a 500 when `/oauth/userinfo` looked up a
 * `client_credentials` token's `sub` (a `client_id`). These tests pin that the
 * id-keyed methods answer "no such user" without issuing a query.
 */

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

/** A `pg` client that records queries instead of running them. */
function createRecordingDb(): { db: DbClient; queries: CapturedQuery[] } {
  const queries: CapturedQuery[] = [];
  const client = {
    query: (
      config: { text?: string; values?: unknown[] } | string,
      values?: unknown[]
    ) => {
      const text = typeof config === 'string' ? config : (config.text ?? '');
      const params =
        typeof config === 'string'
          ? (values ?? [])
          : (config.values ?? values ?? []);
      queries.push({ text, values: params });
      return Promise.resolve({
        rows: [],
        rowCount: 0,
        fields: [],
        command: '',
        oid: 0,
      });
    },
  };
  return {
    db: drizzle(client as unknown as Pool) as unknown as DbClient,
    queries,
  };
}

const REALM_ID = '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b';

/** What calls a function of an account, but for the locks before its deletion (`client-end-locks.test.ts`). */
const afterTokenLocks = (queries: readonly CapturedQuery[]) =>
  queries.filter(
    ({ text }) =>
      text.includes('"users_') && !text.includes('"users_lock_for_change"')
  );

const MALFORMED_IDS = [
  'reporting-service',
  'https://app.example.com/client.json',
  '',
  '0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11',
  "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11' OR '1'='1",
];

describe('createUsersRepository — malformed ids', () => {
  it.each(MALFORMED_IDS)(
    'findById(%j) answers undefined without querying',
    async (id) => {
      const { db, queries } = createRecordingDb();

      await expect(
        createUsersRepository(db).findById(REALM_ID, id)
      ).resolves.toBeUndefined();

      expect(queries).toEqual([]);
    }
  );

  it.each(MALFORMED_IDS)(
    'findByIdOrThrow(%j) throws NotFoundError without querying',
    async (id) => {
      const { db, queries } = createRecordingDb();

      await expect(
        createUsersRepository(db).findByIdOrThrow(REALM_ID, id)
      ).rejects.toBeInstanceOf(NotFoundError);

      expect(queries).toEqual([]);
    }
  );

  it('update, updateLastLogin and delete refuse a malformed id without querying', async () => {
    const { db, queries } = createRecordingDb();
    const users = createUsersRepository(db);

    await expect(
      users.update(REALM_ID, 'reporting-service', { firstName: 'x' })
    ).rejects.toBeInstanceOf(NotFoundError);
    await expect(
      users.updateLastLogin(REALM_ID, 'reporting-service')
    ).rejects.toBeInstanceOf(NotFoundError);
    await expect(users.delete(REALM_ID, 'reporting-service')).resolves.toBe(
      false
    );

    expect(queries).toEqual([]);
  });

  it.each(MALFORMED_IDS)(
    'lockForDeletion and deleteAccount answer no account for %j without querying (#681)',
    async (id) => {
      const { db, queries } = createRecordingDb();
      const users = createUsersRepository(db);

      await expect(users.lockForDeletion(REALM_ID, id, db)).resolves.toBe(
        false
      );
      await expect(users.deleteAccount(REALM_ID, id, db)).resolves.toBe(false);

      expect(queries).toEqual([]);
    }
  );

  it('locks and deletes through the definer functions of migration 0080, by the realm (#681)', async () => {
    const { db, queries } = createRecordingDb();
    const users = createUsersRepository(db);
    const id = '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f70';

    // The recording database returns no row: the realm holds no such account.
    await expect(users.lockForDeletion(REALM_ID, id, db)).resolves.toBe(false);
    await expect(users.deleteAccount(REALM_ID, id, db)).resolves.toBe(false);

    const calls = afterTokenLocks(queries);
    expect(calls.map((query) => query.text)).toEqual([
      'select "id" from "users_lock_for_deletion"($1::uuid, $2::uuid)',
      'select "id" from "users_delete_account"($1::uuid, $2::uuid)',
    ]);
    for (const query of calls) expect(query.values).toEqual([REALM_ID, id]);
  });

  it('locks the agents of an account it deletes after the account and before every token lock, in id order (#1715)', async () => {
    const { db, queries } = createRecordingDb();
    const users = createUsersRepository(db);
    const id = '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f70';

    await users.lockForDeletion(REALM_ID, id, db);
    const at = (text: string) =>
      queries.findIndex((query) => query.text.includes(text));
    const agents = at('"agents_lock"');
    expect(agents).toBeGreaterThan(at('"users_lock_for_change"'));
    expect(at('pg_advisory_xact_lock')).toBeGreaterThan(agents);
    expect(at('"oauth_clients"')).toBeGreaterThan(agents);
    expect(queries[agents]).toMatchObject({
      text: expect.stringContaining('order by "id" offset 0'),
      values: [REALM_ID, id],
    });

    // Nobody verified an unclaimed account, so it owns no agent.
    queries.length = 0;
    await users.lockUnclaimed(REALM_ID, id, 'ada@example.com', db);
    expect(at('"agents_lock"')).toBe(-1);
  });

  it('asks and deletes a person’s own account through the definer functions of migration 0120, by the realm (#692)', async () => {
    const { db, queries } = createRecordingDb();
    const users = createUsersRepository(db);
    const id = '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f70';

    // The recording database returns no row: no such account, so neither.
    await expect(users.selfDeletionAllowed(REALM_ID, id)).resolves.toBe(false);
    await expect(users.deleteOwnAccount(REALM_ID, id, db)).resolves.toBe(false);
    // A malformed id reaches no function.
    await expect(
      users.selfDeletionAllowed(REALM_ID, 'not-an-id')
    ).resolves.toBe(false);
    await expect(
      users.deleteOwnAccount(REALM_ID, 'not-an-id', db)
    ).resolves.toBe(false);

    expect(queries.map((query) => query.text)).toEqual([
      'select "users_self_deletion_allowed"($1::uuid, $2::uuid) as "allowed"',
      'select "id" from "users_delete_own_account"($1::uuid, $2::uuid)',
    ]);
    for (const query of queries) expect(query.values).toEqual([REALM_ID, id]);
  });

  it('locks and ends an unclaimed account through the definer functions of migration 0104, by the realm and the address (#641)', async () => {
    const { db, queries } = createRecordingDb();
    const users = createUsersRepository(db);
    const id = '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f70';

    // The recording database returns no row: the account is not unclaimed.
    await expect(
      users.lockUnclaimed(REALM_ID, id, 'ada@example.com', db)
    ).resolves.toBe(false);
    await expect(
      users.endUnclaimed(REALM_ID, id, 'ada@example.com', db)
    ).resolves.toBeNull();
    // A malformed id reaches no function.
    await expect(
      users.lockUnclaimed(REALM_ID, 'not-an-id', 'ada@example.com', db)
    ).resolves.toBe(false);
    await expect(
      users.endUnclaimed(REALM_ID, 'not-an-id', 'ada@example.com', db)
    ).resolves.toBeNull();

    const calls = afterTokenLocks(queries);
    expect(calls.map((query) => query.text)).toEqual([
      'select "id" from "users_lock_unclaimed"($1::uuid, $2::uuid, $3::varchar)',
      'select "id", "successor" from "users_end_unclaimed"($1::uuid, $2::uuid, $3::varchar)',
    ]);
    for (const query of calls)
      expect(query.values).toEqual([REALM_ID, id, 'ada@example.com']);
  });

  it.each([
    // A uuidv7, as `users.id` defaults to.
    '019a0b9e-4c2f-7d31-9f6e-2b8c4d5e6f70',
    // Version and variant bits PostgreSQL accepts but RFC 9562 does not
    // define: such a row must stay reachable.
    '11111111-1111-1111-1111-111111111111',
    // PostgreSQL reads uuid input case-insensitively.
    'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11',
  ])('findById(%j) queries the users table of the realm', async (id) => {
    const { db, queries } = createRecordingDb();

    await createUsersRepository(db).findById(REALM_ID, id);

    expect(queries).toHaveLength(1);
    expect(queries[0]?.text).toContain('from "users"');
    expect(queries[0]?.text).toContain('"users"."realm_id" = $');
    expect(queries[0]?.values).toContain(id);
    expect(queries[0]?.values).toContain(REALM_ID);
  });
});

describe('createUsersRepository — an account that keeps its id (#1341)', () => {
  const ID = '9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f';

  it('asks for ids in every realm, and for the events and the clients of this one', async () => {
    const { db, queries } = createRecordingDb();
    await expect(
      createUsersRepository(db).idsInUse(REALM_ID, [ID, ...MALFORMED_IDS])
    ).resolves.toEqual(new Set());

    const [holders, clients, former] = queries;
    expect(queries).toHaveLength(3);
    // `users.id` is one key for all realms.
    expect(holders?.values).toEqual([ID]);
    expect(holders?.text).toContain('from "users"');
    expect(clients?.values).toEqual([REALM_ID, ID]);
    expect(clients?.text).toContain('from "oauth_clients"');
    expect(former?.values).toEqual([REALM_ID, 'user', ID]);
    expect(former?.text).toContain('from "events"');
  });

  it('asks nothing for no id', async () => {
    const { db, queries } = createRecordingDb();
    await expect(
      createUsersRepository(db).idsInUse(REALM_ID, MALFORMED_IDS)
    ).resolves.toEqual(new Set());
    expect(queries).toEqual([]);
  });

  it('says that the id is taken, by the constraint, when another account has it', async () => {
    const client = {
      query: () =>
        Promise.reject(
          Object.assign(new Error('duplicate key'), { code: '23505' })
        ),
    };
    const db = drizzle(client as unknown as Pool) as unknown as DbClient;
    const created = createUsersRepository(db).create(
      { id: ID, realmId: REALM_ID },
      {
        providerType: 'password',
        externalSub: 'ada@example.com',
        credentialData: {},
      },
      db
    );
    await expect(created).rejects.toBeInstanceOf(UniqueConstraintError);
    await expect(created).rejects.toMatchObject({
      constraint: USER_ID_CONSTRAINT,
    });
  });
});
