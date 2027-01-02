/**
 * Migration 0157 (#1678) adds the table of what agents did, as others report it, and
 * to `oauth_clients` the resources a client may report about. Expand only: the
 * previous release goes on writing clients without naming the column. How the
 * database holds them is proved by `repositories/agent-actions.integration.test.ts`
 * and `repositories/repositories.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { getTableConfig } from 'drizzle-orm/pg-core';
import { describe, expect, it } from 'vitest';

import { agentActions } from './agent-actions';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0157_agent_actions';
const MIGRATION_IDX = 157;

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

describe('migration 0157 (what agents did, and who may report it)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('changes no existing table but oauth_clients, which gains a nullable column and its CHECK, last', () => {
    const onActions = statements.slice(0, -2);
    expect(onActions[0]).toBe(
      `CREATE TYPE "public"."agent_action_source" AS ENUM('resource', 'broker', 'agent');`
    );
    expect(onActions[1]).toMatch(/^CREATE TABLE "agent_actions" \(/);
    for (const statement of onActions.slice(2)) {
      expect(statement).toMatch(
        /^(ALTER TABLE "agent_actions" ADD CONSTRAINT|CREATE INDEX "\w+" ON "agent_actions") /
      );
    }
    expect(statements.slice(-2)).toEqual([
      'ALTER TABLE "oauth_clients" ADD COLUMN "event_audiences" jsonb;',
      expect.stringMatching(
        /^ALTER TABLE "oauth_clients" ADD CONSTRAINT "oauth_clients_event_audiences_is_list" CHECK \("oauth_clients"\."event_audiences" IS NULL OR /
      ),
    ]);
  });

  it('tells a resource’s event from its repeat, though neither has a signer', () => {
    expect(statements[1]).toContain(
      'CONSTRAINT "agent_actions_event_unique" UNIQUE NULLS NOT DISTINCT("realm_id","transmitter_client_id","signer_jkt","set_jti")'
    );
  });

  it('ties a row to its realm alone, so it outlives the account, the client and the agent', () => {
    const { foreignKeys } = getTableConfig(agentActions);
    expect(
      foreignKeys.map((key) => [
        key.reference().columns.map((column) => column.name),
        key.onDelete,
      ])
    ).toEqual([[['realm_id'], 'cascade']]);
  });
});
