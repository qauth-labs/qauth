import { BadRequestError } from '@qauth-labs/shared-errors';
import { defined } from '@qauth-labs/shared-testing/defined';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { describe, expect, it } from 'vitest';

import type { DbClient } from '../db';
import {
  createRealmsRepository,
  type NewRealm,
  type UpdateRealm,
} from './realms.repository';

/**
 * The realm policy seeds and the event retention limits (#536, ADR-019
 * Decision 10): a new realm gets the environment's seeds for the policies
 * its creator leaves out, and no create or update keeps admin events fewer
 * than 90 days. A refused value never reaches PostgreSQL.
 */

/** An insert that returns the row it wrote: the client answers it with one row of no values. */
const INSERT_RETURNING = /^insert\b[\s\S]*\breturning\b/i;

interface CapturedQuery {
  readonly text: string;
  readonly values: readonly unknown[];
}

/** A `pg` client that records queries and answers each but such an insert with no row. */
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
      const rows = INSERT_RETURNING.test(text) ? [[]] : [];
      return Promise.resolve({
        rows,
        rowCount: rows.length,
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

/** The value an INSERT into `realms` bound for one column. */
function insertedValue(query: CapturedQuery, column: string): unknown {
  const columns = /insert into "realms" \(([^)]*)\)/.exec(query.text)?.[1];
  if (columns === undefined)
    throw new Error(`not an insert into realms: ${query.text}`);
  const names = columns.split(', ').map((name) => name.replaceAll('"', ''));
  const values =
    defined(/values \(([^)]*)\)/.exec(query.text)?.[1]).split(', ') ?? [];
  const placeholder = values[names.indexOf(column)];
  if (placeholder === 'default') return 'default';
  return query.values[Number(placeholder?.slice(1)) - 1];
}

/**
 * A policy document with every column-backed field (#516, #695), as the policy
 * store hands `writePolicies` one, with `overrides` merged one group deep.
 */
function policyDocument(
  overrides: Record<string, Record<string, unknown>> = {}
): Record<string, unknown> {
  const base: Record<string, Record<string, unknown>> = {
    tokens: {
      accessTokenLifespanSeconds: 900,
      refreshTokenLifespanSeconds: 604800,
    },
    sessions: { maxLifespanSeconds: null, idleTimeoutSeconds: null },
    registration: { dynamicRegistrationAllowedScopes: ['openid'] },
    posture: { maxEnvironmentLaxity: 'production' },
    retention: { userEventDays: 90, adminEventDays: 365 },
  };
  for (const [group, members] of Object.entries(overrides)) {
    base[group] = { ...base[group], ...members };
  }
  return base;
}

const REALM_ID = '0192e000-0000-7000-8000-000000000001';

describe('createRealmsRepository — event retention (#536)', () => {
  it('seeds a new realm with the retention the environment sets', async () => {
    const { db, queries } = createRecordingDb();
    const realms = createRealmsRepository(db, {
      seeds: { userEventRetentionDays: 30, adminEventRetentionDays: 400 },
    });

    await realms.create({ name: 'seeded' });

    expect(
      insertedValue(defined(queries[0]), 'user_event_retention_days')
    ).toBe(30);
    expect(
      insertedValue(defined(queries[0]), 'admin_event_retention_days')
    ).toBe(400);
  });

  // Since #695 the retention is a realm policy: only the policy seed and
  // `writePolicies` write it, never the creator.
  it('keeps the seed whatever the creator passes', async () => {
    const { db, queries } = createRecordingDb();
    const realms = createRealmsRepository(db, {
      seeds: { userEventRetentionDays: 30, adminEventRetentionDays: 400 },
    });

    await realms.create({
      name: 'own',
      adminEventRetentionDays: 120,
    } as unknown as NewRealm);

    expect(
      insertedValue(defined(queries[0]), 'user_event_retention_days')
    ).toBe(30);
    expect(
      insertedValue(defined(queries[0]), 'admin_event_retention_days')
    ).toBe(400);
  });

  it('leaves the column defaults to a realm without seeds', async () => {
    const { db, queries } = createRecordingDb();

    await createRealmsRepository(db).create({ name: 'plain' });

    expect(
      insertedValue(defined(queries[0]), 'user_event_retention_days')
    ).toBe('default');
    expect(
      insertedValue(defined(queries[0]), 'admin_event_retention_days')
    ).toBe('default');
  });

  it('refuses an admin retention of 89 days in a policy write, and accepts 90', async () => {
    const { db, queries } = createRecordingDb();
    const realms = createRealmsRepository(db);
    const write = (adminEventDays: number) =>
      realms.writePolicies(REALM_ID, {
        document: policyDocument({ retention: { adminEventDays } }),
        schemaVersion: '1-rc.3',
        expectedVersion: 1,
      });

    await expect(write(89)).rejects.toThrow(
      new BadRequestError(
        'Realm event retention is out of range: adminEventRetentionDays: must be at least 90 days'
      )
    );
    expect(queries).toEqual([]);

    // 90 days passes the check and reaches the database, which has no such realm here.
    await expect(write(90)).resolves.toBeUndefined();
    expect(queries).toHaveLength(1);
  });

  it('refuses a plain update that names a retention column', async () => {
    const { db, queries } = createRecordingDb();
    const realms = createRealmsRepository(db);

    for (const column of [
      'userEventRetentionDays',
      'adminEventRetentionDays',
    ]) {
      await expect(
        realms.update(REALM_ID, { [column]: 400 } as unknown as UpdateRealm),
        column
      ).rejects.toThrow(TypeError);
    }
    expect(queries).toEqual([]);
  });

  it('refuses seeds out of range when the repository is made', () => {
    const { db } = createRecordingDb();
    expect(() =>
      createRealmsRepository(db, { seeds: { adminEventRetentionDays: 89 } })
    ).toThrow(
      'createRealmsRepository: adminEventRetentionDays: must be at least 90 days'
    );
    expect(() =>
      createRealmsRepository(db, { seeds: { userEventRetentionDays: 0 } })
    ).toThrow(TypeError);
  });
});

describe('createRealmsRepository — sso_max_lifespan (#552)', () => {
  const MESSAGE =
    'Realm sso_max_lifespan must be a positive whole number of seconds, or null for no limit';

  // Since #695 the limit is a realm policy (`sessions.maxLifespanSeconds`): only the
  // policy seed and `writePolicies` write it.
  it.each([0, -1, -3600, 1.5])(
    'refuses %s seconds in a policy write before the database sees it',
    async (value) => {
      const { db, queries } = createRecordingDb();
      const realms = createRealmsRepository(db);

      await expect(
        realms.writePolicies(REALM_ID, {
          document: policyDocument({ sessions: { maxLifespanSeconds: value } }),
          schemaVersion: '1-rc.3',
          expectedVersion: 1,
        })
      ).rejects.toThrow(new BadRequestError(MESSAGE));
      await expect(
        realms.update(REALM_ID, {
          ssoMaxLifespan: value,
        } as unknown as UpdateRealm)
      ).rejects.toThrow(TypeError);
      expect(queries).toEqual([]);
    }
  );

  it('accepts a positive limit and null, which means no limit', async () => {
    const { db, queries } = createRecordingDb();
    const realms = createRealmsRepository(db);

    // Both pass the check and reach the database, which has no such realm here.
    for (const value of [3600, null]) {
      await expect(
        realms.writePolicies(REALM_ID, {
          document: policyDocument({ sessions: { maxLifespanSeconds: value } }),
          schemaVersion: '1-rc.3',
          expectedVersion: 1,
        })
      ).resolves.toBeUndefined();
    }
    expect(queries).toHaveLength(2);
  });
});

describe('createRealmsRepository — dynamic registration allowlist (#507)', () => {
  const id = '0192e000-0000-7000-8000-000000000001';

  /**
   * A whole policy document whose allowlist is `scopes`. Since #516 only the
   * policy seed and `writePolicies` write the allowlist.
   */
  const documentWith = (scopes: string[]) =>
    policyDocument({
      registration: { dynamicRegistrationAllowedScopes: scopes },
    });

  it.each([
    ['openid', 'qauth:admin:read'],
    ['qauth:admin:security'],
    ['openid', 'QAuth:Admin:Write'],
  ])('refuses %j before the database sees it', async (...scopes) => {
    const { db, queries } = createRecordingDb();
    const message =
      /^Realm dynamic_registration_allowed_scopes must not hold a scope in the "qauth:" namespace/;
    const seeded = createRealmsRepository(db, {
      seeds: {
        policies: { document: documentWith(scopes), schemaVersion: '1-rc.0' },
      },
    });

    await expect(
      createRealmsRepository(db).writePolicies(id, {
        document: documentWith(scopes),
        schemaVersion: '1-rc.0',
        expectedVersion: 0,
      })
    ).rejects.toThrow(BadRequestError);
    await expect(seeded.create({ name: 'admin' })).rejects.toThrow(message);
    await expect(
      seeded.createWithPrimaryHost(
        { name: 'admin', issuer: 'https://admin.example.com' },
        'admin.example.com'
      )
    ).rejects.toThrow(message);
    expect(queries).toEqual([]);
  });

  // Other servers' admin: scopes are ordinary scopes.
  it('accepts admin: scopes and scopes that only contain "qauth"', async () => {
    const { db, queries } = createRecordingDb();

    // It passes the check and reaches the database, which has no such realm here.
    await expect(
      createRealmsRepository(db).writePolicies(id, {
        document: documentWith([
          'openid',
          'admin:read',
          'admin:org',
          'example:qauth',
        ]),
        schemaVersion: '1-rc.0',
        expectedVersion: 0,
      })
    ).resolves.toBeUndefined();
    expect(queries).toHaveLength(1);
  });
});

describe('createRealmsRepository — sso_idle_timeout (#552)', () => {
  const MESSAGE =
    'Realm sso_idle_timeout must be a positive whole number of seconds, or null for no limit';

  // Since #695 the limit is a realm policy (`sessions.idleTimeoutSeconds`): only the
  // policy seed and `writePolicies` write it.
  it.each([0, -1, -900, 2.5])(
    'refuses %s seconds in a policy write before the database sees it',
    async (value) => {
      const { db, queries } = createRecordingDb();
      const realms = createRealmsRepository(db);

      await expect(
        realms.writePolicies(REALM_ID, {
          document: policyDocument({ sessions: { idleTimeoutSeconds: value } }),
          schemaVersion: '1-rc.3',
          expectedVersion: 1,
        })
      ).rejects.toThrow(new BadRequestError(MESSAGE));
      await expect(
        realms.update(REALM_ID, {
          ssoIdleTimeout: value,
        } as unknown as UpdateRealm)
      ).rejects.toThrow(TypeError);
      expect(queries).toEqual([]);
    }
  );

  it('accepts a positive timeout and null, which means no limit', async () => {
    const { db, queries } = createRecordingDb();
    const realms = createRealmsRepository(db);

    // Both pass the check and reach the database, which has no such realm here.
    for (const value of [1800, null]) {
      await expect(
        realms.writePolicies(REALM_ID, {
          document: policyDocument({ sessions: { idleTimeoutSeconds: value } }),
          schemaVersion: '1-rc.3',
          expectedVersion: 1,
        })
      ).resolves.toBeUndefined();
    }
    expect(queries).toHaveLength(2);
  });
});

describe('createRealmsRepository — the locked policy read (#516)', () => {
  it('locks the row FOR NO KEY UPDATE, which a foreign key check does not wait for', async () => {
    const { db, queries } = createRecordingDb();
    const id = '0192e000-0000-7000-8000-000000000001';

    expect(
      await createRealmsRepository(db).lockPolicyRecord(id, db)
    ).toBeUndefined();

    expect(queries).toHaveLength(1);
    const text = defined(queries[0]).text.toLowerCase();
    expect(text).toMatch(/ for no key update$/);
    expect(text).not.toMatch(/ for update$/);
    expect(queries[0]?.values).toEqual([id]);
  });
});
