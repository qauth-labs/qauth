/**
 * Seed-then-migrate test for migration 0095: `consent_basis` on authorization
 * codes and refresh tokens (#958, ADR-017 Decision 9).
 *
 * Every code and refresh token stored before the migration reads `user`. From
 * then on a code inserted without the column, as the previous release inserts
 * it during a rolling upgrade, reads `user`; a refresh token inserted without
 * it that starts a family, from a user code or none, or joins a user family,
 * reads `user`; one that joins an administrative family, or starts a family
 * from a code the administrative consent let through, is refused, since that
 * release checks none of such a family's bounds. A token inserted with the
 * column keeps it. The session links get an index by family.
 *
 * Requires Docker; self-skips without it. The schema is rebuilt from scratch
 * and upgraded through 0094, then 0095, so a later migration cannot change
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

const MIGRATION_IDX = 95;

const FAMILY_A = '0199f9a1-0000-7000-8000-00000000000a';
const FAMILY_B = '0199f9a1-0000-7000-8000-00000000000b';
const FAMILY_C = '0199f9a1-0000-7000-8000-00000000000c';

describe('migration 0095 — consent_basis (seed-then-migrate)', () => {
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

  /** A realm, a user and a client. */
  async function seedOwner(): Promise<{ userId: string; clientId: string }> {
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
    return { userId: defined(user).id, clientId: defined(client).id };
  }

  /**
   * A code with the basis given, or, for `undefined`, as a writer that names
   * no `consent_basis` stores it. Returns its id.
   */
  async function seedCode(
    owner: { userId: string; clientId: string },
    code: string,
    basis?: 'user' | 'administrative'
  ): Promise<string> {
    const {
      rows: [row],
    } = await db().query<{ id: string }>(
      basis === undefined
        ? `INSERT INTO authorization_codes (code, oauth_client_id, user_id, redirect_uri, code_challenge, expires_at)
           VALUES ($1, $2, $3, 'https://app.example.com/cb', repeat('c', 43), $4) RETURNING id`
        : `INSERT INTO authorization_codes (code, oauth_client_id, user_id, redirect_uri, code_challenge, expires_at, consent_basis)
           VALUES ($1, $2, $3, 'https://app.example.com/cb', repeat('c', 43), $4, $5) RETURNING id`,
      basis === undefined
        ? [code, owner.clientId, owner.userId, Date.now() + 60_000]
        : [code, owner.clientId, owner.userId, Date.now() + 60_000, basis]
    );
    return defined(row).id;
  }

  /**
   * The first token of a family started from a code, as the previous release
   * inserts it: naming the code, and no `consent_basis`.
   */
  async function seedTokenFromCode(
    owner: { userId: string; clientId: string },
    hashChar: string,
    familyId: string,
    codeId: string
  ): Promise<void> {
    const now = Date.now();
    await db().query(
      `INSERT INTO refresh_tokens (token_hash, user_id, oauth_client_id, family_id, family_created_at, expires_at, authorization_code_id)
       VALUES (repeat($1, 64), $2, $3, $4, $5, $6, $7)`,
      [
        hashChar,
        owner.userId,
        owner.clientId,
        familyId,
        now,
        now + 1_000_000,
        codeId,
      ]
    );
  }

  /**
   * A refresh token with the basis given, or, for `undefined`, as a writer
   * that names no `consent_basis` stores it.
   */
  async function seedToken(
    owner: { userId: string; clientId: string },
    hashChar: string,
    familyId: string,
    basis?: 'user' | 'administrative'
  ): Promise<void> {
    const now = Date.now();
    if (basis === undefined) {
      await db().query(
        `INSERT INTO refresh_tokens (token_hash, user_id, oauth_client_id, family_id, family_created_at, expires_at)
         VALUES (repeat($1, 64), $2, $3, $4, $5, $6)`,
        [hashChar, owner.userId, owner.clientId, familyId, now, now + 1_000_000]
      );
      return;
    }
    await db().query(
      `INSERT INTO refresh_tokens (token_hash, user_id, oauth_client_id, family_id, family_created_at, expires_at, consent_basis)
       VALUES (repeat($1, 64), $2, $3, $4, $5, $6, $7)`,
      [
        hashChar,
        owner.userId,
        owner.clientId,
        familyId,
        now,
        now + 1_000_000,
        basis,
      ]
    );
  }

  async function tokenBases(): Promise<Record<string, string>> {
    const { rows } = await db().query<{
      token_hash: string;
      consent_basis: string;
    }>(
      'SELECT left(token_hash, 1) AS token_hash, consent_basis FROM refresh_tokens'
    );
    return Object.fromEntries(
      rows.map((row) => [row.token_hash, row.consent_basis])
    );
  }

  it('reads user on every code and refresh token stored before it', async () => {
    const owner = await seedOwner();
    await seedCode(owner, 'code-before');
    await seedToken(owner, 'a', FAMILY_A);
    await migrate();

    const { rows: codes } = await db().query<{ consent_basis: string }>(
      'SELECT consent_basis FROM authorization_codes'
    );
    expect(codes).toEqual([{ consent_basis: 'user' }]);
    expect(await tokenBases()).toEqual({ a: 'user' });
  });

  it('gives the code column the default user and the refresh-token column none', async () => {
    await migrate();

    const { rows } = await db().query(
      `SELECT table_name, udt_name, is_nullable, column_default
       FROM information_schema.columns
       WHERE column_name = 'consent_basis'
       ORDER BY table_name`
    );
    expect(rows).toEqual([
      {
        table_name: 'authorization_codes',
        udt_name: 'consent_basis',
        is_nullable: 'NO',
        column_default: "'user'::consent_basis",
      },
      {
        table_name: 'refresh_tokens',
        udt_name: 'consent_basis',
        is_nullable: 'NO',
        column_default: null,
      },
    ]);
  });

  it('gives a code inserted without the column the basis user', async () => {
    await migrate();
    const owner = await seedOwner();
    await seedCode(owner, 'code-after');

    const { rows } = await db().query<{ consent_basis: string }>(
      'SELECT consent_basis FROM authorization_codes'
    );
    expect(rows).toEqual([{ consent_basis: 'user' }]);
  });

  it('gives a refresh token inserted without the column the basis user, in a new or a user family', async () => {
    await migrate();
    const owner = await seedOwner();
    // A user family as the current release starts it; then a rotation of it
    // as the previous release inserts it, and a family that release starts.
    await seedToken(owner, 'b', FAMILY_B, 'user');
    await seedToken(owner, 'd', FAMILY_B);
    await seedToken(owner, 'e', FAMILY_C);

    expect(await tokenBases()).toEqual({ b: 'user', d: 'user', e: 'user' });
  });

  it('refuses a refresh token inserted without the column into an administrative family', async () => {
    await migrate();
    const owner = await seedOwner();
    await seedToken(owner, 'a', FAMILY_A, 'administrative');

    // The previous release rotating it: it would check neither the session
    // nor the profile the family is bound to.
    await expect(seedToken(owner, 'c', FAMILY_A)).rejects.toMatchObject({
      code: '55000',
      message: expect.stringMatching(/cannot rotate it \(#958\)/),
    });
    expect(await tokenBases()).toEqual({ a: 'administrative' });
  });

  it('refuses a refresh token inserted without the column that starts a family from an administrative code', async () => {
    await migrate();
    const owner = await seedOwner();
    const administrative = await seedCode(
      owner,
      'code-waived',
      'administrative'
    );
    const user = await seedCode(owner, 'code-approved', 'user');

    // The previous release redeeming a waived code under a stored consent:
    // it would bind the family to nothing the waiver's rule asks for.
    await expect(
      seedTokenFromCode(owner, 'a', FAMILY_A, administrative)
    ).rejects.toMatchObject({
      code: '55000',
      message: expect.stringMatching(
        /cannot start its refresh family \(#958\)/
      ),
    });
    await seedTokenFromCode(owner, 'b', FAMILY_B, user);

    expect(await tokenBases()).toEqual({ b: 'user' });
  });

  it('indexes the session links by family', async () => {
    await migrate();

    const { rows } = await db().query<{ indexdef: string }>(
      `SELECT indexdef FROM pg_indexes
       WHERE tablename = 'session_refresh_families' AND indexname = 'idx_session_refresh_families_family_id'`
    );
    expect(rows).toEqual([
      {
        indexdef:
          'CREATE INDEX idx_session_refresh_families_family_id ON public.session_refresh_families USING btree (family_id)',
      },
    ]);
  });

  it('keeps the basis a writer gives', async () => {
    await migrate();
    const owner = await seedOwner();
    await seedToken(owner, 'a', FAMILY_A, 'user');
    await seedToken(owner, 'b', FAMILY_B, 'administrative');

    expect(await tokenBases()).toEqual({ a: 'user', b: 'administrative' });
  });

  it('refuses a value outside the enum', async () => {
    await migrate();
    const owner = await seedOwner();
    await expect(
      db().query(
        `INSERT INTO refresh_tokens (token_hash, user_id, oauth_client_id, family_id, family_created_at, expires_at, consent_basis)
         VALUES (repeat('f', 64), $1, $2, $3, 1, 2, 'operator')`,
        [owner.userId, owner.clientId, FAMILY_C]
      )
    ).rejects.toThrow(/invalid input value for enum consent_basis/);
  });
});
