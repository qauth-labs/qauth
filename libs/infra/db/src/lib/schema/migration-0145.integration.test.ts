/**
 * Seed-then-migrate test for migration 0145: the tree of a refresh-token
 * family (#1672).
 *
 * A token from before it belongs to no tree, and so does one the previous
 * release writes after it. From then on a token has a tree and its granted
 * audience, or neither.
 *
 * Requires Docker; self-skips without it.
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

const MIGRATION_IDX = 145;
const NOW = 1_800_000_000_000;

describe('migration 0145 — the tree of a refresh-token family (seed-then-migrate)', () => {
  let container: StartedPostgres | undefined;
  let pool: Pool;
  let seq = 0;
  const before = qauthMigrationsFolderWithFirst(MIGRATION_IDX);
  const through = qauthMigrationsFolderWithFirst(MIGRATION_IDX + 1);

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    container = await startPostgresContainer();
    pool = new Pool({ connectionString: container.connectionString, max: 2 });
    await applyQauthMigrations(container.connectionString, before);
  }, 180_000);

  afterAll(async () => {
    if (container !== undefined) await pool.end();
    await container?.stop();
    rmSync(before, { recursive: true, force: true });
    rmSync(through, { recursive: true, force: true });
  });

  beforeEach((testCtx) => {
    if (container === undefined) testCtx.skip();
  });

  async function idOf(sql: string, values: unknown[] = []): Promise<string> {
    const { rows } = await pool.query<{ id: string }>(sql, values);
    return defined(rows[0]).id;
  }

  /** A refresh token as the previous release inserts one, naming neither column, or with the `tree` of a later one. */
  function insertToken(
    userId: string,
    clientId: string,
    tree?: readonly [treeId: string | null, grantedAud: string | null]
  ): Promise<string> {
    return idOf(
      `INSERT INTO refresh_tokens
         (token_hash, user_id, oauth_client_id, family_created_at, consent_basis, expires_at
          ${tree === undefined ? '' : ', tree_id, granted_aud'})
       VALUES ($1, $2, $3, $4::bigint, 'user', $4::bigint + 86400000
          ${tree === undefined ? '' : ', $5, $6::jsonb'}) RETURNING id`,
      [String(++seq).padStart(64, '0'), userId, clientId, NOW, ...(tree ?? [])]
    );
  }

  it('gives every token from before it, and one the previous release writes after it, no tree, and refuses half a pair', async () => {
    const realmId = await idOf(
      `INSERT INTO realms (name) VALUES ('r') RETURNING id`
    );
    const userId = await idOf(
      'INSERT INTO users (realm_id) VALUES ($1) RETURNING id',
      [realmId]
    );
    const clientId = await idOf(
      `INSERT INTO oauth_clients (realm_id, client_id, client_secret_hash, name, redirect_uris)
       VALUES ($1, 'app', 'hash', 'App', '["https://app.example.com/cb"]') RETURNING id`,
      [realmId]
    );
    const seeded = [
      await insertToken(userId, clientId),
      await insertToken(userId, clientId),
    ];

    await applyQauthMigrations(defined(container).connectionString, through);

    const later = await insertToken(userId, clientId);
    const { rows } = await pool.query(
      'SELECT id, tree_id, granted_aud FROM refresh_tokens'
    );
    expect(rows).toHaveLength(3);
    expect(rows).toEqual(
      expect.arrayContaining(
        [...seeded, later].map((id) => ({
          id,
          tree_id: null,
          granted_aud: null,
        }))
      )
    );

    for (const tree of [
      [randomUUID(), null],
      [null, '["https://api.example.com"]'],
      // JSON's null is a value, and no list.
      [randomUUID(), 'null'],
      [randomUUID(), '["https://api.example.com", 1]'],
      [randomUUID(), '[["https://api.example.com"]]'],
    ] as const) {
      await expect(
        insertToken(userId, clientId, tree),
        JSON.stringify(tree)
      ).rejects.toMatchObject({
        code: '23514',
        constraint: 'refresh_tokens_tree_granted_aud_paired',
      });
    }
    await insertToken(userId, clientId, [
      randomUUID(),
      '["https://api.example.com"]',
    ]);
  });
});
