/**
 * Seed-then-migrate test for migration 0159: the agent a tree roots in, on
 * authorization codes and refresh tokens (#1696).
 *
 * A row from before it names none, and so does one the previous release writes
 * after it. From then on only an agent's code and the family of a tree name one,
 * which needs no row in `agents`: the id outlives the agent, as the ledger's does.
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

const MIGRATION_IDX = 159;
const NOW = 1_800_000_000_000;

describe('migration 0159 — the agent a tree roots in (seed-then-migrate)', () => {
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

  /** Insert a row of `table` from its column values; its id. */
  async function insert(
    table: string,
    row: Readonly<Record<string, unknown>>
  ): Promise<string> {
    const names = Object.keys(row);
    const { rows } = await pool.query<{ id: string }>(
      `INSERT INTO ${table} (${names.join(', ')})
       VALUES (${names.map((_, index) => `$${index + 1}`).join(', ')}) RETURNING id`,
      Object.values(row)
    );
    return defined(rows[0]).id;
  }

  it('leaves every row from before it, and one the previous release writes after it, without an agent, and refuses one outside a tree', async () => {
    const realm_id = await insert('realms', { name: 'r' });
    const user_id = await insert('users', { realm_id });
    const oauth_client_id = await insert('oauth_clients', {
      realm_id,
      client_id: 'app',
      client_secret_hash: 'hash',
      name: 'App',
      redirect_uris: '["https://app.example.com/cb"]',
    });
    const code = (more: Readonly<Record<string, unknown>> = {}) =>
      insert('authorization_codes', {
        user_id,
        oauth_client_id,
        code: `code-${++seq}`,
        redirect_uri: 'https://app.example.com/cb',
        code_challenge: 'c'.repeat(43),
        expires_at: NOW,
        ...more,
      });
    const token = (more: Readonly<Record<string, unknown>> = {}) =>
      insert('refresh_tokens', {
        user_id,
        oauth_client_id,
        token_hash: String(++seq).padStart(64, '0'),
        family_created_at: NOW,
        consent_basis: 'user',
        expires_at: NOW,
        ...more,
      });
    await code();
    await token();

    await applyQauthMigrations(defined(container).connectionString, through);

    await code();
    await token();
    for (const table of ['authorization_codes', 'refresh_tokens']) {
      const { rows } = await pool.query(`SELECT agent_id FROM ${table}`);
      expect(rows, table).toEqual(Array(2).fill({ agent_id: null }));
    }

    // No row of `agents` has this id.
    const agent_id = randomUUID();
    await code({ agent_client: true, agent_id });
    await token({
      tree_id: randomUUID(),
      granted_aud: '["https://api.example.com"]',
      agent_id,
    });
    const refused = (insertion: Promise<string>, constraint: string) =>
      expect(insertion, constraint).rejects.toMatchObject({
        code: '23514',
        constraint,
      });
    await refused(code({ agent_id }), 'authorization_codes_agent_id_of_agent');
    await refused(token({ agent_id }), 'refresh_tokens_agent_id_of_tree');
  });
});
