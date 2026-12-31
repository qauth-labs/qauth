/**
 * Migration 0143 brings poll delivery to the SSF transmitter (#1659): the
 * delivery method check takes poll, a poll stream has no endpoint, its signed
 * SETs have a table, and `SECURITY DEFINER` functions keep a SET and change a
 * delivery whose SET waits. What they do is held by the repository's container
 * suite.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0143_ssf_poll_delivery';
const MIGRATION_IDX = 143;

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

describe('migration 0143 (SSF poll delivery)', () => {
  it('is in the journal at its number', () => {
    expect(journal.entries[MIGRATION_IDX]).toMatchObject({
      idx: MIGRATION_IDX,
      tag: MIGRATION_TAG,
    });
  });

  it('takes poll beside push, and an endpoint from push streams alone', () => {
    expect(statements).toContain(
      `ALTER TABLE "ssf_streams" ADD CONSTRAINT "ssf_streams_delivery_method_known" CHECK ("ssf_streams"."delivery_method" in ('urn:ietf:rfc:8935', 'urn:ietf:rfc:8936'));`
    );
    expect(statements).toContain(
      'ALTER TABLE "ssf_streams" ALTER COLUMN "endpoint_url" DROP NOT NULL;'
    );
    expect(statements).toContain(
      `ALTER TABLE "ssf_streams" ADD CONSTRAINT "ssf_streams_endpoint_url_of_push" CHECK (("ssf_streams"."delivery_method" = 'urn:ietf:rfc:8935') = ("ssf_streams"."endpoint_url" is not null));`
    );
  });

  it('keeps one SET for each stream and jti, which goes with its stream', () => {
    expect(statements[0]).toContain('PRIMARY KEY("stream_id","jti")');
    expect(
      statements.find((statement) => statement.includes('FOREIGN KEY'))
    ).toMatch(/REFERENCES "public"."ssf_streams"\("id"\) ON DELETE cascade/);
  });

  it('runs each function as the owner, with a pinned search path and every table by its schema, and takes it from PUBLIC', () => {
    const functions = statements.filter((statement) =>
      /^CREATE (OR REPLACE )?FUNCTION/.test(statement)
    );
    expect(functions).toHaveLength(4);
    for (const statement of functions) {
      expect(statement).toMatch(
        / (VOLATILE|STABLE) SECURITY DEFINER SET search_path = pg_catalog, pg_temp /
      );
      const tables = [
        ...statement.matchAll(
          /(?:FROM|JOIN|UPDATE|USING|INTO) (\w+\.)?"(\w+)"/g
        ),
      ];
      for (const [, schema, table] of tables) {
        if (/^(ssf_|event)/.test(table ?? ''))
          expect(schema, table).toBe('public.');
      }
    }
    expect(
      statements.filter((statement) => statement.startsWith('REVOKE'))
    ).toEqual([
      'REVOKE ALL ON FUNCTION "ssf_poll_sets_store"(uuid, uuid, text, jsonb, bigint, bigint) FROM PUBLIC;',
      'REVOKE ALL ON FUNCTION "ssf_poll_sets_fail"(uuid, uuid[], text[], bigint) FROM PUBLIC;',
      'REVOKE ALL ON FUNCTION "ssf_poll_sets_requeue"(uuid, bigint) FROM PUBLIC;',
    ]);
  });
});
