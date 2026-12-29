/**
 * Seed-then-migrate test for migration 0090: `realm_public_keys.pair_id`
 * (#1248).
 *
 * The migration applies to a schema that holds a hybrid set's published keys
 * and a key outside a set: the set's rows get its `pair_id`, the other row
 * none. From then on an insert copies the key row's `pair_id`, whatever the
 * writer passed, also an insert without the column, as the previous release
 * makes during a rolling upgrade; and an update, such as the status change
 * `realm_keys` cascades, keeps it.
 *
 * Requires Docker; self-skips without it. The schema is rebuilt from scratch
 * and upgraded through 0089, then 0090, so a later migration cannot change
 * what this test sees.
 */
import { randomUUID } from 'node:crypto';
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

const MIGRATION_IDX = 90;

describe('migration 0090 — realm_public_keys.pair_id (seed-then-migrate)', () => {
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

  async function seedRealm(): Promise<string> {
    const {
      rows: [realm],
    } = await db().query<{ id: string }>(
      `INSERT INTO realms (name) VALUES ('r') RETURNING id`
    );
    return defined(realm).id;
  }

  /** A published `token_signing` key: its key row, then its public row. */
  async function seedKey(
    realmId: string,
    kid: string,
    algorithm: string,
    pairId: string | null,
    publicPairId?: string | null
  ): Promise<void> {
    await db().query(
      `INSERT INTO realm_keys
         (realm_id, purpose, algorithm, kid, status, pair_id, ciphertext, iv, wrapped_dek, kek_ref, aad_version)
       VALUES ($1, 'token_signing', $2, $3, 'active', $4, '\\x00', '\\x00', '\\x00', 'k', 1)`,
      [realmId, algorithm, kid, pairId]
    );
    const jwk = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: kid });
    if (publicPairId === undefined) {
      await db().query(
        `INSERT INTO realm_public_keys (kid, realm_id, purpose, algorithm, status, public_jwk, publish_at)
         VALUES ($1, $2, 'token_signing', $3, 'active', $4, 0)`,
        [kid, realmId, algorithm, jwk]
      );
    } else {
      await db().query(
        `INSERT INTO realm_public_keys (kid, realm_id, purpose, algorithm, status, public_jwk, publish_at, pair_id)
         VALUES ($1, $2, 'token_signing', $3, 'active', $4, 0, $5)`,
        [kid, realmId, algorithm, jwk, publicPairId]
      );
    }
  }

  async function publicPairIds(
    realmId: string
  ): Promise<Record<string, string | null>> {
    const { rows } = await db().query<{ kid: string; pair_id: string | null }>(
      'SELECT kid, pair_id FROM realm_public_keys WHERE realm_id = $1',
      [realmId]
    );
    return Object.fromEntries(rows.map((row) => [row.kid, row.pair_id]));
  }

  it("backfills each published key of a set with the set's pair_id, and no other key", async () => {
    const realmId = await seedRealm();
    const pairId = randomUUID();
    await seedKey(realmId, 'classical', 'ES384', pairId);
    await seedKey(realmId, 'lattice', 'ML-DSA-87', pairId);
    await seedKey(realmId, 'rsa', 'RS256', null);

    await migrate();

    expect(await publicPairIds(realmId)).toEqual({
      classical: pairId,
      lattice: pairId,
      rsa: null,
    });
  });

  it("copies the key row's pair_id on insert, with the column or without it", async () => {
    await migrate();
    const realmId = await seedRealm();
    const pairId = randomUUID();
    await seedKey(realmId, 'classical', 'ES384', pairId);
    await seedKey(realmId, 'lattice', 'ML-DSA-87', pairId, randomUUID());
    await seedKey(realmId, 'hash-based', 'SLH-DSA-SHA2-128f', pairId, null);
    await seedKey(realmId, 'rsa', 'RS256', null, pairId);

    expect(await publicPairIds(realmId)).toEqual({
      classical: pairId,
      lattice: pairId,
      'hash-based': pairId,
      rsa: null,
    });
  });

  it('keeps the copy through an update, the cascaded status change included', async () => {
    await migrate();
    const realmId = await seedRealm();
    const pairId = randomUUID();
    await seedKey(realmId, 'classical', 'ES384', pairId);

    await db().query(
      `UPDATE realm_keys SET status = 'retired', retire_at = 1 WHERE realm_id = $1 AND kid = 'classical'`,
      [realmId]
    );
    await db().query(
      `UPDATE realm_public_keys SET pair_id = NULL, unpublish_at = 5 WHERE realm_id = $1`,
      [realmId]
    );

    const { rows } = await db().query<{
      status: string;
      pair_id: string | null;
    }>('SELECT status, pair_id FROM realm_public_keys WHERE realm_id = $1', [
      realmId,
    ]);
    expect(rows).toEqual([{ status: 'retired', pair_id: pairId }]);
  });
});
