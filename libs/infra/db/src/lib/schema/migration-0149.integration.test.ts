/**
 * Seed-then-migrate test for migration 0149: what an agent asked to do, on
 * authorization codes and refresh tokens (#1695).
 *
 * A row from before it says nothing, and so does one the previous release
 * writes after it. From then on only an agent's code and the family of a tree
 * hold anything, and never an empty list.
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

const MIGRATION_IDX = 149;
const NOW = 1_800_000_000_000;
const DETAILS = '[{"type": "https://schemas.qauth.dev/agent-task/v1-rc.0"}]';

describe('migration 0149 — what an agent asked to do (seed-then-migrate)', () => {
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

  /** Insert a row of `table` from its column values. */
  function insert(
    table: 'authorization_codes' | 'refresh_tokens',
    row: Readonly<Record<string, unknown>>
  ): Promise<string> {
    const names = Object.keys(row);
    return idOf(
      `INSERT INTO ${table} (${names.join(', ')})
       VALUES (${names.map((_, index) => `$${index + 1}`).join(', ')}) RETURNING id`,
      Object.values(row)
    );
  }

  it('leaves every row from before it, and one the previous release writes after it, without a word, and refuses what no grant can hold', async () => {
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
    const owner = { user_id: userId, oauth_client_id: clientId };
    const code = (more: Readonly<Record<string, unknown>> = {}) =>
      insert('authorization_codes', {
        ...owner,
        code: `code-${++seq}`,
        redirect_uri: 'https://app.example.com/cb',
        code_challenge: 'c'.repeat(43),
        expires_at: NOW,
        ...more,
      });
    const token = (more: Readonly<Record<string, unknown>> = {}) =>
      insert('refresh_tokens', {
        ...owner,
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
    const codes = await pool.query(
      'SELECT authorization_details, session_ref FROM authorization_codes'
    );
    expect(codes.rows).toEqual(
      Array(2).fill({ authorization_details: null, session_ref: null })
    );
    const tokens = await pool.query(
      'SELECT authorization_details FROM refresh_tokens'
    );
    expect(tokens.rows).toEqual(Array(2).fill({ authorization_details: null }));

    const agent = { agent_client: true };
    const tree = {
      tree_id: randomUUID(),
      granted_aud: '["https://api.example.com"]',
    };
    await code({
      ...agent,
      authorization_details: DETAILS,
      session_ref: 's 1',
    });
    await code({ ...agent, session_ref: 's' });
    await token({ ...tree, authorization_details: DETAILS });

    const refused = (insertion: Promise<string>, constraint: string) =>
      expect(insertion, constraint).rejects.toMatchObject({
        code: '23514',
        constraint,
      });
    const ofAgent = 'authorization_codes_agent_task_of_agent';
    await refused(code({ authorization_details: DETAILS }), ofAgent);
    await refused(code({ session_ref: 's' }), ofAgent);
    for (const authorization_details of ['[]', '{}', 'null']) {
      await refused(
        code({ ...agent, authorization_details }),
        'authorization_codes_authorization_details_is_list'
      );
      await refused(
        token({ ...tree, authorization_details }),
        'refresh_tokens_authorization_details_of_tree'
      );
    }
    for (const session_ref of ['', 's'.repeat(129), 'two\nlines', 'é'])
      await refused(
        code({ ...agent, session_ref }),
        'authorization_codes_session_ref_format'
      );
    await refused(
      token({ authorization_details: DETAILS }),
      'refresh_tokens_authorization_details_of_tree'
    );
  });
});
