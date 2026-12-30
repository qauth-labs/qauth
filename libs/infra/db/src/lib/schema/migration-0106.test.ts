/**
 * Migration 0106 records who asked for a required action and adds the jobs
 * that require one of every member of a group (#700): two nullable columns
 * and a CHECK on `user_required_actions`, and one new table,
 * `required_action_jobs`, with its foreign keys, its indexes and the CHECKs
 * that close its action, requester, state and counts. The previous release
 * writes neither new column and never touches the new table, so it keeps
 * working during a rolling upgrade. It locks `realms`, `groups` and then
 * `user_required_actions`, in the order a realm's deletion cascades, before
 * anything else. The table's rules are held by
 * `user-required-actions.integration.test.ts` against a real Postgres.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { TABLE_GRANTS } from '../database-users/grants-map';
import { REQUIRED_ACTION_JOB_STATES } from './required-action-jobs';
import {
  REQUIRED_ACTION_REQUESTER_TYPES,
  USER_REQUIRED_ACTIONS,
} from './user-required-actions';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0106_required_action_jobs';
const MIGRATION_IDX = 106;

interface JournalEntry {
  idx: number;
  tag: string;
  when: number;
}

const journal: { entries: JournalEntry[] } = JSON.parse(
  readFileSync(path.join(DRIZZLE_DIR, 'meta/_journal.json'), 'utf8')
);

/** A migration's statements, split where drizzle-kit splits them, without comments. */
function statementsOf(tag: string): string[] {
  return readFileSync(path.join(DRIZZLE_DIR, `${tag}.sql`), 'utf8')
    .split('--> statement-breakpoint')
    .map((chunk) =>
      chunk
        .split('\n')
        .filter((line) => !line.trim().startsWith('--'))
        .join('\n')
        .trim()
    )
    .filter((statement) => statement !== '')
    .map((statement) => statement.replace(/\s+/g, ' '));
}

const list = (values: readonly string[]) =>
  values.map((value) => `'${value}'`).join(', ');

describe('migration 0106 (who asked for a required action, and bulk jobs)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const create = statements.find((statement) =>
    statement.startsWith('CREATE TABLE "required_action_jobs"')
  );

  it('is in the journal, after 0105', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0105_id_jag_subject_links'
    );
  });

  it('chains its snapshot from the one before, and comes after it in time', () => {
    const snapshotOf = (idx: number): { id: string; prevId: string } =>
      JSON.parse(
        readFileSync(
          path.join(
            DRIZZLE_DIR,
            `meta/${String(idx).padStart(4, '0')}_snapshot.json`
          ),
          'utf8'
        )
      );
    expect(snapshotOf(MIGRATION_IDX).prevId).toBe(
      snapshotOf(MIGRATION_IDX - 1).id
    );
    const when = (idx: number) => journal.entries[idx]?.when ?? 0;
    expect(when(MIGRATION_IDX)).toBeGreaterThan(when(MIGRATION_IDX - 1));
  });

  it('locks realms, groups and then user_required_actions before anything else', () => {
    expect(statements.slice(0, 3)).toEqual([
      'LOCK TABLE "realms" IN SHARE ROW EXCLUSIVE MODE;',
      'LOCK TABLE "groups" IN SHARE ROW EXCLUSIVE MODE;',
      'LOCK TABLE "user_required_actions" IN ACCESS EXCLUSIVE MODE;',
    ]);
    expect(
      statements.filter((statement) => statement.startsWith('LOCK '))
    ).toHaveLength(3);
  });

  it('only adds: its own table, two nullable columns and their CHECK', () => {
    for (const statement of statements.slice(3)) {
      expect(statement, statement).toMatch(
        /^(CREATE TABLE "required_action_jobs"|ALTER TABLE "required_action_jobs" ADD CONSTRAINT|CREATE (UNIQUE )?INDEX "idx_required_action_jobs_\w+" ON "required_action_jobs"|ALTER TABLE "user_required_actions" ADD (COLUMN|CONSTRAINT))/
      );
    }
    const columns = statements.filter((statement) =>
      statement.startsWith('ALTER TABLE "user_required_actions" ADD COLUMN')
    );
    expect(columns).toEqual([
      'ALTER TABLE "user_required_actions" ADD COLUMN "requested_by_type" varchar(8);',
      'ALTER TABLE "user_required_actions" ADD COLUMN "requested_by_id" varchar(255);',
    ]);
  });

  it('keeps who asked as a pair, or neither, of a known kind', () => {
    expect(statements).toContain(
      `ALTER TABLE "user_required_actions" ADD CONSTRAINT "user_required_actions_requester_pair" CHECK (("user_required_actions"."requested_by_type" is null and "user_required_actions"."requested_by_id" is null) or ("user_required_actions"."requested_by_type" is not null and "user_required_actions"."requested_by_type" in (${list(REQUIRED_ACTION_REQUESTER_TYPES)}) and "user_required_actions"."requested_by_id" is not null));`
    );
  });

  it('closes a job’s action, requester and state to the lists the code exports', () => {
    expect(create).toContain(
      `CONSTRAINT "required_action_jobs_action_known" CHECK ("required_action_jobs"."action" in (${list(USER_REQUIRED_ACTIONS)}))`
    );
    expect(create).toContain(
      `CONSTRAINT "required_action_jobs_requester_known" CHECK ("required_action_jobs"."requested_by_type" in (${list(REQUIRED_ACTION_REQUESTER_TYPES)}))`
    );
    expect(create).toContain(
      `CONSTRAINT "required_action_jobs_state_known" CHECK ("required_action_jobs"."state" in (${list(REQUIRED_ACTION_JOB_STATES)}))`
    );
    expect(create).toContain(
      '"state" varchar(16) DEFAULT \'running\' NOT NULL'
    );
  });

  it('makes every member a job read count once', () => {
    expect(create).toContain(
      '"required_action_jobs"."added" + "required_action_jobs"."already_pending" + "required_action_jobs"."skipped" = "required_action_jobs"."processed"'
    );
  });

  it('holds the group to its realm, cascades from both, and runs one job per group and action', () => {
    expect(statements).toContain(
      'ALTER TABLE "required_action_jobs" ADD CONSTRAINT "required_action_jobs_group_realm_fk" FOREIGN KEY ("group_id","realm_id") REFERENCES "public"."groups"("id","realm_id") ON DELETE cascade ON UPDATE no action;'
    );
    expect(statements).toContain(
      'ALTER TABLE "required_action_jobs" ADD CONSTRAINT "required_action_jobs_realm_id_realms_id_fk" FOREIGN KEY ("realm_id") REFERENCES "public"."realms"("id") ON DELETE cascade ON UPDATE no action;'
    );
    expect(statements).toContain(
      `CREATE UNIQUE INDEX "idx_required_action_jobs_running_unique" ON "required_action_jobs" USING btree ("group_id","action") WHERE "required_action_jobs"."state" = 'running';`
    );
  });

  it('gives the jobs to the admin role alone, which now also clears an action', () => {
    expect(TABLE_GRANTS['required_action_jobs']).toEqual({
      admin: ['SELECT', 'INSERT', 'UPDATE'],
    });
    expect(TABLE_GRANTS['user_required_actions']?.admin).toEqual([
      'SELECT',
      'INSERT',
      'DELETE',
    ]);
  });
});
