/**
 * Seed-then-migrate test for migration 0102 (#1224): QAuth 1.0 drops
 * `audit_logs`, its indexes, its CHECK, its foreign keys and its column type
 * `audit_event_type`, with its rows. The users and clients the rows named
 * stay. A view of the operator's own over the table stops the migration,
 * which then changes nothing: the drop has no CASCADE.
 *
 * Requires Docker; self-skips without it. The schema is rebuilt from scratch
 * and upgraded through 0101, then 0102, so a later migration cannot change
 * what this test sees.
 */
import { rmSync } from 'node:fs';

import {
  applyQauthMigrations,
  qauthMigrationsFolderWithFirst,
  requireDockerOrSkip,
  type StartedPostgres,
  startPostgresContainer,
} from '@qauth-labs/shared-testing';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

const MIGRATION_IDX = 102;

const TABLE = 'audit_logs';

/** The indexes, the CHECK and the foreign keys the table had before 0102. */
const INDEXES = [
  'audit_logs_pkey',
  'idx_audit_logs_user_id',
  'idx_audit_logs_oauth_client_id',
  'idx_audit_logs_event_type',
  'idx_audit_logs_event',
  'idx_audit_logs_created_at',
  'idx_audit_logs_user_event',
  'idx_audit_logs_failed',
  'idx_audit_logs_ip_address',
  'idx_audit_logs_actor_client_id',
];
const CONSTRAINTS = [
  'audit_logs_pkey',
  'audit_logs_user_id_users_id_fk',
  'audit_logs_oauth_client_id_oauth_clients_id_fk',
  'audit_logs_delegation_chain_is_array',
];

/**
 * The Postgres error in `error` or in its causes: drizzle wraps the driver's
 * error in its own, with the driver's as the cause.
 */
function postgresErrorOf(error: unknown): { code: string; detail?: string } | undefined {
  let current: unknown = error;
  for (let depth = 0; depth < 4 && typeof current === 'object' && current !== null; depth++) {
    const candidate = current as { code?: unknown; detail?: unknown; cause?: unknown };
    if (typeof candidate.code === 'string') {
      return {
        code: candidate.code,
        ...(typeof candidate.detail === 'string' ? { detail: candidate.detail } : {}),
      };
    }
    current = candidate.cause;
  }
  return undefined;
}

describe('migration 0102 — audit_logs dropped (seed-then-migrate)', () => {
  let container: StartedPostgres | undefined;
  let pool: Pool | undefined;
  let dockerUp = false;
  const before = qauthMigrationsFolderWithFirst(MIGRATION_IDX);
  const through = qauthMigrationsFolderWithFirst(MIGRATION_IDX + 1);

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    container = await startPostgresContainer();
    pool = new Pool({ connectionString: container.connectionString, max: 2 });
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await container?.stop();
    rmSync(before, { recursive: true, force: true });
    rmSync(through, { recursive: true, force: true });
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !pool || !container) {
      testCtx.skip();
      return;
    }
    await pool.query(
      'DROP SCHEMA public CASCADE; CREATE SCHEMA public; DROP SCHEMA IF EXISTS drizzle CASCADE;'
    );
    await applyQauthMigrations(container.connectionString, before);
  });

  function db(): Pool {
    if (!pool) throw new Error('no pool');
    return pool;
  }

  async function migrate(): Promise<void> {
    if (!container) throw new Error('no container');
    await applyQauthMigrations(container.connectionString, through);
  }

  /** A realm, a user and a client, and two audit rows that name them. */
  async function seed(): Promise<{ realmId: string; userId: string; clientId: string }> {
    const {
      rows: [realm],
    } = await db().query<{ id: string }>(`INSERT INTO realms (name) VALUES ('r') RETURNING id`);
    const {
      rows: [user],
    } = await db().query<{ id: string }>(`INSERT INTO users (realm_id) VALUES ($1) RETURNING id`, [
      realm.id,
    ]);
    const {
      rows: [client],
    } = await db().query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris)
       VALUES ($1, 'app', 'hash', 'App', '["https://app.example.com/cb"]') RETURNING id`,
      [realm.id]
    );
    await db().query(
      `INSERT INTO audit_logs (user_id, oauth_client_id, event, event_type, success, delegation_chain)
       VALUES ($1, $2, 'user.login.success', 'auth', true, NULL),
              ($1, $2, 'oauth.token.exchange.success', 'token', true, '["agent"]')`,
      [user.id, client.id]
    );
    return { realmId: realm.id, userId: user.id, clientId: client.id };
  }

  /** The table's own objects still in the database: the table, its indexes, constraints and type. */
  async function leftovers(): Promise<{
    table: string | null;
    indexes: string[];
    constraints: string[];
    types: string[];
  }> {
    const {
      rows: [table],
    } = await db().query<{ name: string | null }>(`SELECT to_regclass($1)::text AS name`, [
      `public.${TABLE}`,
    ]);
    const { rows: indexes } = await db().query<{ name: string }>(
      `SELECT indexname AS name FROM pg_indexes WHERE schemaname = 'public' AND indexname = ANY($1)`,
      [INDEXES]
    );
    const { rows: constraints } = await db().query<{ name: string }>(
      `SELECT conname AS name FROM pg_constraint WHERE conname = ANY($1)`,
      [CONSTRAINTS]
    );
    const { rows: types } = await db().query<{ name: string }>(
      `SELECT typname AS name FROM pg_type WHERE typname = 'audit_event_type'`
    );
    return {
      table: table.name,
      indexes: indexes.map((row) => row.name).sort(),
      constraints: constraints.map((row) => row.name).sort(),
      types: types.map((row) => row.name),
    };
  }

  /** How many migrations the journal records as applied. */
  async function appliedCount(): Promise<number> {
    const { rows } = await db().query<{ n: number }>(
      `SELECT count(*)::int AS n FROM drizzle.__drizzle_migrations`
    );
    return rows[0].n;
  }

  it('starts from a database that holds the table and everything of its own', async () => {
    await seed();
    expect(await leftovers()).toEqual({
      table: TABLE,
      indexes: [...INDEXES].sort(),
      constraints: [...CONSTRAINTS].sort(),
      types: ['audit_event_type'],
    });
  });

  it('drops the table with its rows, indexes, constraints and type', async () => {
    await seed();
    await migrate();
    expect(await leftovers()).toEqual({ table: null, indexes: [], constraints: [], types: [] });
    expect(await appliedCount()).toBe(MIGRATION_IDX + 1);
  });

  it('keeps the users and clients the rows named, and the agent_mode type of their columns', async () => {
    const { realmId, userId, clientId } = await seed();
    await migrate();
    const { rows: users } = await db().query<{ id: string }>(
      `SELECT id FROM users WHERE realm_id = $1`,
      [realmId]
    );
    expect(users.map((row) => row.id)).toEqual([userId]);
    const { rows: clients } = await db().query<{ id: string }>(
      `SELECT id FROM oauth_clients WHERE realm_id = $1`,
      [realmId]
    );
    expect(clients.map((row) => row.id)).toEqual([clientId]);
    const { rows: modes } = await db().query<{ name: string }>(
      `SELECT typname AS name FROM pg_type WHERE typname = 'agent_mode'`
    );
    expect(modes).toEqual([{ name: 'agent_mode' }]);
  });

  it("stops at a view of the operator's own over the table, names it and changes nothing", async () => {
    await seed();
    await db().query(`CREATE VIEW operator_audit_report AS SELECT id, event FROM ${TABLE}`);

    const failure = await migrate().then(
      () => undefined,
      (error: unknown) => error
    );
    expect(failure).toBeDefined();
    const pgError = postgresErrorOf(failure);
    // dependent_objects_still_exist, with the view's name in the detail.
    expect(pgError?.code).toBe('2BP01');
    expect(pgError?.detail).toContain('operator_audit_report');

    expect(await leftovers()).toEqual({
      table: TABLE,
      indexes: [...INDEXES].sort(),
      constraints: [...CONSTRAINTS].sort(),
      types: ['audit_event_type'],
    });
    const { rows } = await db().query<{ n: number }>(`SELECT count(*)::int AS n FROM ${TABLE}`);
    expect(rows[0].n).toBe(2);
    expect(await appliedCount()).toBe(MIGRATION_IDX);
  });
});
