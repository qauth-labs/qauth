/**
 * Migration 0154 (#1711) adds the trigger that ends an Authority Tree with the
 * last live refresh token of its root, and narrows the index it asks. Expand only:
 * the previous release names neither the function nor the trigger, and each of its
 * queries by tree wants a live token. What it ends and leaves is proved by
 * `repositories/agent-tree-grant-end.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { LONG_STATEMENT_TIMEOUT_MS } from '../repositories/long-statement';
import { AGENT_TREE_END_REASONS } from './agent-tree-ends';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0154_agent_tree_grant_end';
const MIGRATION_IDX = 154;

const journal: { entries: { idx: number; tag: string }[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

/** The migration's statements, split where drizzle-kit splits them, without comments. */
const statements = readFileSync(
  path.join(DRIZZLE_DIR, `${MIGRATION_TAG}.sql`),
  'utf8'
)
  .split('--> statement-breakpoint')
  .map((chunk) =>
    chunk
      .split('\n')
      .filter((line) => !line.trim().startsWith('--'))
      .join('\n')
      .replace(/\s+/g, ' ')
      .trim()
  )
  .filter((statement) => statement !== '');

describe('migration 0154 (the end of a root’s grant ends its tree)', () => {
  const [create = '', revoke, dropIndex, createIndex, trigger] = statements;

  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('asks at the commit, and only of a token of a tree that was just revoked', () => {
    expect(statements).toHaveLength(5);
    expect(trigger).toBe(
      'CREATE CONSTRAINT TRIGGER "refresh_tokens_end_tree_at_commit" AFTER UPDATE OF "revoked" ON "refresh_tokens" DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW."tree_id" IS NOT NULL AND NOT OLD."revoked" AND NEW."revoked") EXECUTE FUNCTION "refresh_tokens_end_tree_at_commit"();'
    );
  });

  it('runs as the owner, with a pinned search path and every table and function by its schema', () => {
    expect(create).toContain(
      'SECURITY DEFINER SET search_path = pg_catalog, pg_temp'
    );
    const named = [
      ...create.matchAll(/(?:FROM|UPDATE|PERFORM) (\w+\.)?"(\w+)"/g),
    ].map(([, schema, name]) => `${schema ?? ''}${name}`);
    expect(new Set(named)).toEqual(
      new Set([
        'public.refresh_tokens',
        'public.agent_token_ledger',
        'public.agent_tree_end',
      ])
    );
    expect(revoke).toBe(
      'REVOKE ALL ON FUNCTION "refresh_tokens_end_tree_at_commit"() FROM PUBLIC;'
    );
  });

  it('revokes the token that names no tree before the walk locks the root row, takes no advisory lock, and waits as long as bulk work', () => {
    expect(create.indexOf('UPDATE public."refresh_tokens"')).toBeLessThan(
      create.indexOf('PERFORM public."agent_tree_end"')
    );
    expect(create).not.toMatch(/advisory/i);
    expect(create).toContain(
      `v_lock_timeout < interval '${LONG_STATEMENT_TIMEOUT_MS / 3_600_000} hour' THEN PERFORM set_config('lock_timeout', '${LONG_STATEMENT_TIMEOUT_MS}', true);`
    );
  });

  it('indexes the live tokens of a tree alone, as each rotation asks for one', () => {
    expect(dropIndex).toBe('DROP INDEX "idx_refresh_tokens_tree_id";');
    expect(createIndex).toBe(
      'CREATE INDEX "idx_refresh_tokens_tree_id" ON "refresh_tokens" USING btree ("tree_id") WHERE "refresh_tokens"."tree_id" IS NOT NULL AND NOT "refresh_tokens"."revoked";'
    );
  });

  it('names a reason of the list where the update gave none', () => {
    const [, fallback] =
      /coalesce\(NEW\."revoked_reason", '(\w+)'\)/.exec(create) ?? [];
    expect(AGENT_TREE_END_REASONS).toContain(fallback);
  });
});
