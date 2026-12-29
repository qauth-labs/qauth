/**
 * Seed-then-migrate test for migration 0103: the upstream provider a sign-in
 * went through, on the browser session, the authorization code and the
 * refresh family (#1176; ADR-017, the `upstream` step).
 *
 * Forward-only: a session, a code and a refresh token created before the
 * migration come out of it unchanged, naming no provider, so their tokens
 * carry no `qauth_upstream`. From then on the database keeps the value in the
 * form of a provider's type, and on a code or a family only beside an
 * `auth_time`.
 *
 * Requires Docker; self-skips without it. The schema is rebuilt from scratch
 * and upgraded through 0102, then 0103, so a later migration cannot change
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
import { defined } from '@qauth-labs/shared-testing/defined';
import { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

const MIGRATION_IDX = 103;
const AUTH_TIME = 1_797_300_000_000;

/** Values the CHECKs refuse as a provider's type. */
const MALFORMED_TYPES = [
  ['an empty string', ''],
  ['a capital letter', 'OIDC_corp'],
  ['a leading digit', '1oidc'],
  ['a hyphen', 'oidc-corp'],
  ['64 characters', 'o'.repeat(64)],
] as const;

describe('migration 0103 — the upstream provider of a sign-in (seed-then-migrate)', () => {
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

  /** The pool; only called from a test that was not skipped. */
  function db(): Pool {
    if (!pool) throw new Error('no pool');
    return pool;
  }

  /** Apply every migration through 0103. */
  async function migrate(): Promise<void> {
    if (!container) throw new Error('no container');
    await applyQauthMigrations(container.connectionString, through);
  }

  interface Seeded {
    realmId: string;
    userId: string;
    clientId: string;
    sessionId: string;
    codeId: string;
    refreshId: string;
  }

  /**
   * A realm, a user, a client, a browser session, a code minted under it
   * (with its `auth_time` and `amr`) and the refresh token it bought, as 0102
   * left them.
   */
  async function seedGrant(): Promise<Seeded> {
    const {
      rows: [realm],
    } = await db().query<{ id: string }>(
      `INSERT INTO realms (name) VALUES ('r') RETURNING id`
    );
    const {
      rows: [user],
    } = await db().query<{ id: string }>(
      `INSERT INTO users (realm_id) VALUES ($1) RETURNING id`,
      [defined(realm).id]
    );
    const {
      rows: [client],
    } = await db().query<{ id: string }>(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris)
       VALUES ($1, 'app', 'hash', 'App', '["https://app.example.com/cb"]') RETURNING id`,
      [defined(realm).id]
    );
    const {
      rows: [session],
    } = await db().query<{ id: string }>(
      `INSERT INTO sessions (realm_id, user_id, auth_time, amr, expires_at)
       VALUES ($1, $2, $3, '["pwd"]'::jsonb, $3::bigint + 86400000) RETURNING id`,
      [defined(realm).id, defined(user).id, AUTH_TIME]
    );
    const {
      rows: [code],
    } = await db().query<{ id: string }>(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, code_challenge, auth_time, amr, session_id,
          expires_at, used)
       VALUES ('code-1', $1, $2, 'https://app.example.com/cb', 'challenge', $3, '["pwd"]'::jsonb, $4,
               1, true)
       RETURNING id`,
      [defined(client).id, defined(user).id, AUTH_TIME, defined(session).id]
    );
    const {
      rows: [refresh],
    } = await db().query<{ id: string }>(
      `INSERT INTO refresh_tokens
         (token_hash, user_id, oauth_client_id, expires_at, family_created_at, authorization_code_id,
          auth_time, amr)
       VALUES (repeat('a', 64), $1, $2, 1, 1, $3, $4, '["pwd"]'::jsonb) RETURNING id`,
      [defined(user).id, defined(client).id, defined(code).id, AUTH_TIME]
    );
    return {
      realmId: defined(realm).id,
      userId: defined(user).id,
      clientId: defined(client).id,
      sessionId: defined(session).id,
      codeId: defined(code).id,
      refreshId: defined(refresh).id,
    };
  }

  /** Insert a session with `upstream`. */
  function insertSession(seeded: Seeded, upstream: string | null) {
    return db().query(
      `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at, upstream)
       VALUES ($1, $2, $3, $3::bigint + 86400000, $4)`,
      [seeded.realmId, seeded.userId, AUTH_TIME, upstream]
    );
  }

  /** Insert a code with `authTime` and `upstream`. */
  function insertCode(
    seeded: Seeded,
    code: string,
    authTime: number | null,
    upstream: string | null
  ) {
    return db().query(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, code_challenge, auth_time, upstream, expires_at)
       VALUES ($1, $2, $3, 'https://app.example.com/cb', 'challenge', $4, $5, 1)`,
      [code, seeded.clientId, seeded.userId, authTime, upstream]
    );
  }

  /** Insert a refresh token with `authTime` and `upstream`. */
  function insertToken(
    seeded: Seeded,
    tokenHash: string,
    authTime: number | null,
    upstream: string | null
  ) {
    return db().query(
      `INSERT INTO refresh_tokens
         (token_hash, user_id, oauth_client_id, expires_at, family_created_at, auth_time, upstream)
       VALUES ($1, $2, $3, 1, 1, $4, $5)`,
      [tokenHash, seeded.userId, seeded.clientId, authTime, upstream]
    );
  }

  it('leaves a session, a code and a refresh token from before it as they were, naming no provider', async () => {
    const seeded = await seedGrant();
    const read = async () => ({
      session: (
        await db().query('SELECT * FROM sessions WHERE id = $1', [
          seeded.sessionId,
        ])
      ).rows,
      code: (
        await db().query('SELECT * FROM authorization_codes WHERE id = $1', [
          seeded.codeId,
        ])
      ).rows,
      token: (
        await db().query('SELECT * FROM refresh_tokens WHERE id = $1', [
          seeded.refreshId,
        ])
      ).rows,
    });
    const earlier = await read();

    await migrate();

    const later = await read();
    expect(later.session).toEqual([{ ...earlier.session[0], upstream: null }]);
    expect(later.code).toEqual([{ ...earlier.code[0], upstream: null }]);
    expect(later.token).toEqual([{ ...earlier.token[0], upstream: null }]);
  });

  it('adds nullable text columns with no default', async () => {
    await migrate();
    const { rows } = await db().query(
      `SELECT table_name, data_type, is_nullable, column_default
       FROM information_schema.columns
       WHERE column_name = 'upstream'
         AND table_name IN ('sessions', 'authorization_codes', 'refresh_tokens')
       ORDER BY table_name`
    );
    expect(rows).toEqual(
      ['authorization_codes', 'refresh_tokens', 'sessions'].map(
        (table_name) => ({
          table_name,
          data_type: 'text',
          is_nullable: 'YES',
          column_default: null,
        })
      )
    );
  });

  it('keeps working for an insert that names none of the new columns, as the previous release writes', async () => {
    const seeded = await seedGrant();
    await migrate();

    await db().query(
      `INSERT INTO sessions (realm_id, user_id, auth_time, expires_at)
       VALUES ($1, $2, $3, $3::bigint + 86400000)`,
      [seeded.realmId, seeded.userId, AUTH_TIME]
    );
    await db().query(
      `INSERT INTO authorization_codes
         (code, oauth_client_id, user_id, redirect_uri, code_challenge, auth_time, expires_at)
       VALUES ('code-old-release', $1, $2, 'https://app.example.com/cb', 'challenge', $3, 1)`,
      [seeded.clientId, seeded.userId, AUTH_TIME]
    );
    await db().query(
      `INSERT INTO refresh_tokens (token_hash, user_id, oauth_client_id, expires_at, family_created_at)
       VALUES (repeat('b', 64), $1, $2, 1, 1)`,
      [seeded.userId, seeded.clientId]
    );

    const { rows } = await db().query(
      `SELECT (SELECT count(*)::int FROM sessions WHERE upstream IS NOT NULL) AS sessions,
              (SELECT upstream FROM authorization_codes WHERE code = 'code-old-release') AS code,
              (SELECT upstream FROM refresh_tokens WHERE token_hash = repeat('b', 64)) AS token`
    );
    expect(rows).toEqual([{ sessions: 0, code: null, token: null }]);
  });

  it('stores the provider of an upstream sign-in on a session, a code and a family', async () => {
    const seeded = await seedGrant();
    await migrate();

    await insertSession(seeded, 'oidc_corp');
    await insertCode(seeded, 'code-upstream', AUTH_TIME, 'oidc_corp');
    await insertToken(seeded, 'c'.repeat(64), AUTH_TIME, 'o'.repeat(63));
    // A sign-in through no provider, and a code with no sign-in at all.
    await insertCode(seeded, 'code-password', AUTH_TIME, null);
    await insertCode(seeded, 'code-registration', null, null);

    const { rows } = await db().query(
      `SELECT upstream FROM sessions WHERE upstream IS NOT NULL
       UNION ALL SELECT upstream FROM authorization_codes WHERE code = 'code-upstream'
       UNION ALL SELECT upstream FROM refresh_tokens WHERE token_hash = repeat('c', 64)`
    );
    expect(rows).toEqual([
      { upstream: 'oidc_corp' },
      { upstream: 'oidc_corp' },
      { upstream: 'o'.repeat(63) },
    ]);
  });

  it.each(MALFORMED_TYPES)(
    'refuses a session whose provider is %s',
    async (_name, upstream) => {
      const seeded = await seedGrant();
      await migrate();

      await expect(insertSession(seeded, upstream)).rejects.toMatchObject({
        code: '23514',
        constraint: 'sessions_upstream_form',
      });
    }
  );

  it.each([
    ...MALFORMED_TYPES,
    ['a provider with no auth_time', 'oidc_corp'] as const,
  ])('refuses a code whose provider is %s', async (name, upstream) => {
    const seeded = await seedGrant();
    await migrate();

    const authTime = name === 'a provider with no auth_time' ? null : AUTH_TIME;
    await expect(
      insertCode(seeded, 'code-bad', authTime, upstream)
    ).rejects.toMatchObject({
      code: '23514',
      constraint: 'authorization_codes_upstream_valid',
    });
  });

  it.each([
    ...MALFORMED_TYPES,
    ['a provider with no auth_time', 'oidc_corp'] as const,
  ])('refuses a refresh token whose provider is %s', async (name, upstream) => {
    const seeded = await seedGrant();
    await migrate();

    const authTime = name === 'a provider with no auth_time' ? null : AUTH_TIME;
    await expect(
      insertToken(seeded, 'e'.repeat(64), authTime, upstream)
    ).rejects.toMatchObject({
      code: '23514',
      constraint: 'refresh_tokens_upstream_valid',
    });
  });
});
