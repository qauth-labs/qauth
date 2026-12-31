/**
 * Seed-then-migrate test for migration 0144: a linked wallet follows its
 * account to a new address (#1853).
 *
 * The rows that earlier changes left behind move once, and from then on both
 * functions that change an address move the wallet's row with it. What a
 * wallet sign-in makes of the rows is held by the auth server's
 * `wallet-federation.integration.test.ts`.
 *
 * Requires Docker; self-skips without it.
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

const MIGRATION_IDX = 144;

/** What the row of a wallet that an issuer's claim names holds. */
const DIGEST = `isc1:${'a'.repeat(64)}`;

describe('migration 0144 — a wallet follows its account’s address (seed-then-migrate)', () => {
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

  async function seedRealm(name = 'r'): Promise<string> {
    const { rows } = await db().query<{ id: string }>(
      'INSERT INTO realms (name) VALUES ($1) RETURNING id',
      [name]
    );
    return defined(rows[0]).id;
  }

  /** An account: the address its password signs in with, if it has one, and its wallet rows, the one linked last at the end. */
  async function seedAccount(
    realmId: string,
    password: string | null,
    wallets: readonly string[]
  ): Promise<string> {
    const { rows } = await db().query<{ id: string }>(
      'INSERT INTO users (realm_id) VALUES ($1) RETURNING id',
      [realmId]
    );
    const userId = defined(rows[0]).id;
    if (password !== null) {
      await db().query(
        `INSERT INTO user_credentials (realm_id, user_id, provider_type, external_sub, credential_data)
         VALUES ($1, $2, 'password', $3, '{"password_hash": "hash", "email_verified": true}')`,
        [realmId, userId, password]
      );
    }
    for (const [linkedAt, externalSub] of wallets.entries()) {
      await db().query(
        `INSERT INTO user_credentials (realm_id, user_id, provider_type, external_sub, credential_data, updated_at)
         VALUES ($1, $2, 'wallet', $3, '{"wallet_binding": "wb1:binding"}', $4)`,
        [realmId, userId, externalSub, linkedAt]
      );
    }
    return userId;
  }

  /** The `external_sub` of the account's rows of one type, sorted. */
  async function subjectsOf(
    userId: string,
    providerType: 'password' | 'wallet'
  ): Promise<string[]> {
    const { rows } = await db().query<{ external_sub: string }>(
      'SELECT external_sub FROM user_credentials WHERE user_id = $1 AND provider_type = $2',
      [userId, providerType]
    );
    return rows.map((row) => row.external_sub).sort();
  }

  const walletsOf = (userId: string) => subjectsOf(userId, 'wallet');

  describe('the rows that earlier changes left behind', () => {
    it('moves each to the address its account signs in with, whoever has the old one now', async () => {
      const realm = await seedRealm();
      const current = await seedAccount(realm, 'current@example.com', [
        'current@example.com',
      ]);
      const moved = await seedAccount(realm, 'new@example.com', [
        'old@example.com',
      ]);
      // It took the address `moved` left, so its row waits for that one.
      const next = await seedAccount(realm, 'old@example.com', [
        'older@example.com',
      ]);
      const swapped = await seedAccount(realm, 'b@example.com', [
        'a@example.com',
      ]);
      const swappedToo = await seedAccount(realm, 'a@example.com', [
        'b@example.com',
      ]);

      await migrate();

      expect(await walletsOf(current)).toEqual(['current@example.com']);
      expect(await walletsOf(moved)).toEqual(['new@example.com']);
      expect(await walletsOf(next)).toEqual(['old@example.com']);
      expect(await walletsOf(swapped)).toEqual(['b@example.com']);
      expect(await walletsOf(swappedToo)).toEqual(['a@example.com']);
    });

    it('leaves a row an issuer’s claim names, and one of an account without a password', async () => {
      const realm = await seedRealm();
      const both = await seedAccount(realm, 'new@example.com', [
        DIGEST,
        'old@example.com',
      ]);
      const walletOnly = await seedAccount(realm, null, ['held@example.com']);

      await migrate();

      expect(await walletsOf(both)).toEqual([DIGEST, 'new@example.com']);
      expect(await walletsOf(walletOnly)).toEqual(['held@example.com']);
    });

    it('moves none to an address that another wallet row keeps, in its realm alone', async () => {
      const realm = await seedRealm();
      await seedAccount(realm, null, ['held@example.com']);
      const kept = await seedAccount(realm, 'held@example.com', [
        'old@example.com',
      ]);
      const behindIt = await seedAccount(realm, 'old@example.com', [
        'older@example.com',
      ]);
      const elsewhere = await seedAccount(
        await seedRealm('other'),
        'held@example.com',
        ['old@example.com']
      );

      await migrate();

      expect(await walletsOf(kept)).toEqual(['old@example.com']);
      expect(await walletsOf(behindIt)).toEqual(['older@example.com']);
      expect(await walletsOf(elsewhere)).toEqual(['held@example.com']);
    });

    it('moves the one linked last of several, and none where the account linked again since', async () => {
      const realm = await seedRealm();
      const twice = await seedAccount(realm, 'third@example.com', [
        'first@example.com',
        'second@example.com',
      ]);
      const again = await seedAccount(realm, 'now@example.com', [
        'then@example.com',
        'now@example.com',
      ]);

      await migrate();

      expect(await walletsOf(twice)).toEqual([
        'first@example.com',
        'third@example.com',
      ]);
      expect(await walletsOf(again)).toEqual([
        'now@example.com',
        'then@example.com',
      ]);
    });
  });

  describe.each<{
    by: string;
    change: (realmId: string, userId: string, to: string) => Promise<number>;
  }>([
    {
      by: 'the person',
      change: async (realmId, userId, to) =>
        (
          await db().query(
            'SELECT * FROM users_change_own_password_identifier($1, $2, $3, $4)',
            [realmId, userId, 'old@example.com', to]
          )
        ).rows.length,
    },
    {
      by: 'an admin',
      change: async (realmId, userId, to) =>
        (
          await db().query(
            'SELECT * FROM users_change_password_identifier($1, $2, $3)',
            [realmId, userId, to]
          )
        ).rows.length,
    },
  ])('a change of the address by $by', ({ change }) => {
    it('moves the wallet row at the old address, and no other', async () => {
      const realm = await seedRealm();
      await migrate();
      const account = await seedAccount(realm, 'old@example.com', [
        DIGEST,
        'elsewhere@example.com',
        'old@example.com',
      ]);

      expect(await change(realm, account, 'new@example.com')).toBe(1);

      expect(await subjectsOf(account, 'password')).toEqual([
        'new@example.com',
      ]);
      expect(await walletsOf(account)).toEqual([
        'elsewhere@example.com',
        DIGEST,
        'new@example.com',
      ]);
    });

    it('goes through where another account’s wallet row holds the new address, and moves neither row', async () => {
      const realm = await seedRealm();
      await migrate();
      const walletOnly = await seedAccount(realm, null, ['held@example.com']);
      const account = await seedAccount(realm, 'old@example.com', [
        'old@example.com',
      ]);

      expect(await change(realm, account, 'held@example.com')).toBe(1);

      expect(await subjectsOf(account, 'password')).toEqual([
        'held@example.com',
      ]);
      expect(await walletsOf(account)).toEqual(['old@example.com']);
      expect(await walletsOf(walletOnly)).toEqual(['held@example.com']);
      // What the change writes after the wallet's row is written all the same.
      const { rows } = await db().query<{ attr_value: string }>(
        `SELECT attr_value FROM user_attributes WHERE user_id = $1 AND source = 'self_reported' AND attr_key = 'email'`,
        [account]
      );
      expect(rows).toEqual([{ attr_value: 'held@example.com' }]);
    });

    it('moves no wallet row when it is refused, or changes nothing', async () => {
      const realm = await seedRealm();
      await migrate();
      const taken = await seedAccount(realm, 'taken@example.com', []);
      const account = await seedAccount(realm, 'old@example.com', [
        'old@example.com',
      ]);

      await expect(
        change(realm, account, 'taken@example.com')
      ).rejects.toMatchObject({
        code: '23505',
        constraint: 'idx_user_credentials_realm_provider_sub_unique',
      });
      expect(await change(realm, account, 'old@example.com')).toBe(0);

      expect(await subjectsOf(account, 'password')).toEqual([
        'old@example.com',
      ]);
      expect(await walletsOf(account)).toEqual(['old@example.com']);
      expect(await walletsOf(taken)).toEqual([]);
    });
  });
});
