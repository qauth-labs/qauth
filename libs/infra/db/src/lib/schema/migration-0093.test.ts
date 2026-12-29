/**
 * Migration 0093 adds the four functions the approval page (#617) decides
 * approvals through as the web role, which holds no grant on the approvals or
 * the admin audit log: an approval as an approver reads it, without the
 * request it binds or its nonce; an approver's approval; a decline; and the
 * audit row of a decision, which must match what the approval holds. It only
 * creates them: nothing runs now, nothing is rewritten, and a release before
 * this one never names them.
 * Their behaviour against a real Postgres, on the web role's own user, is held
 * by `database-users/database-users.integration.test.ts` and the auth server's
 * `database-users.integration.test.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { FUNCTION_GRANTS, TABLE_GRANTS } from '../database-users/grants-map';

const DRIZZLE_DIR = path.resolve(__dirname, '..', '..', '..', 'drizzle');
const MIGRATION_TAG = '0093_admin_approver_functions';
const MIGRATION_IDX = 93;

const SIGNATURES = {
  admin_approval_for_approver: '"admin_approval_for_approver"(uuid, uuid)',
  admin_approval_add_approval:
    '"admin_approval_add_approval"(uuid, uuid, integer, uuid, uuid, text, text, bigint, uuid, bigint)',
  admin_approval_deny: '"admin_approval_deny"(uuid, uuid, integer, bigint)',
  admin_audit_append_approval_decision:
    '"admin_audit_append_approval_decision"(uuid, uuid, bigint, bytea, bytea, text, uuid, text, text, jsonb, jsonb, text, bigint)',
} as const;

/** The columns an approver reads of an approval, in the order each function returns them. */
const APPROVER_COLUMNS = [
  'id',
  'realm_id',
  'requester_kind',
  'requester_realm_id',
  'requester_id',
  'operation_id',
  'display',
  'op_hash',
  'reason',
  'classification',
  'approvals_required',
  'approvals',
  'status',
  'created_at',
  'expires_at',
  'used_at',
];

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
    .filter((statement) => statement !== '');
}

describe('migration 0093 (the approval page functions)', () => {
  const statements = statementsOf(MIGRATION_TAG);
  const functionNamed = (name: string) =>
    statements.find((statement) =>
      statement.startsWith(`CREATE FUNCTION "${name}"`)
    ) ?? '';

  it('is in the journal, after 0092', () => {
    const entry = journal.entries.find(
      (candidate) => candidate.tag === MIGRATION_TAG
    );
    expect(entry?.idx).toBe(MIGRATION_IDX);
    expect(journal.entries[MIGRATION_IDX - 1]?.tag).toBe(
      '0092_oauth_clients_introspection_rate_limit'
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
    // The migrator runs a migration only when it is newer than the last one applied.
    const when = (idx: number) => journal.entries[idx]?.when ?? 0;
    expect(when(MIGRATION_IDX)).toBeGreaterThan(when(MIGRATION_IDX - 1));
  });

  it('only creates four functions and takes EXECUTE on them from PUBLIC', () => {
    expect(statements).toHaveLength(8);
    expect(
      statements.filter((statement) => statement.startsWith('REVOKE'))
    ).toEqual(
      Object.values(SIGNATURES).map(
        (signature) => `REVOKE ALL ON FUNCTION ${signature} FROM PUBLIC;`
      )
    );
    expect(
      statements.filter(
        (statement) =>
          !statement.startsWith('REVOKE') &&
          !statement.startsWith('CREATE FUNCTION')
      )
    ).toEqual([]);
  });

  it('runs each function as a definer with a pinned search path, the web role alone executing it', () => {
    for (const [name, signature] of Object.entries(SIGNATURES)) {
      const body = functionNamed(name);
      expect(body, name).toContain('SECURITY DEFINER');
      expect(body, name).toContain('SET search_path = pg_catalog, pg_temp');
      // Every table it names is schema-qualified: the search path holds none of ours.
      const unqualified = [
        // A name followed by `(` is a function (`FROM jsonb_array_elements(…)`,
        // `extract(epoch FROM clock_timestamp())`), not a table.
        ...body.matchAll(
          /\b(?:FROM|INTO|UPDATE|JOIN)\s+(?!public\.)("?[a-z_]+"?)\b(?!\s*\()/g
        ),
      ].map((match) => match[1]);
      expect(unqualified, name).toEqual([]);
      expect(FUNCTION_GRANTS[signature], name).toEqual(['web']);
    }
    // The chain head the audit row follows is migration 0082's.
    expect(FUNCTION_GRANTS['"admin_audit_act_chain_head"(uuid)']).toContain(
      'web'
    );
    for (const table of [
      'admin_approvals',
      'admin_audit_log',
      'admin_audit_log_checkpoints',
    ]) {
      expect(TABLE_GRANTS[table], table).not.toHaveProperty('web');
    }
  });

  it('reads an approval without the request it binds or its nonce', () => {
    const read = functionNamed('admin_approval_for_approver');
    expect(read).toContain('STABLE');
    const select = read.slice(read.indexOf('SELECT'));
    for (const column of ['method', 'params', 'query', 'nonce']) {
      expect(read, column).not.toContain(`"${column}"`);
    }
    expect(
      [...select.matchAll(/a\."([a-z_]+)"/g)].map((match) => match[1])
    ).toEqual([...APPROVER_COLUMNS, 'realm_id', 'id']);
  });

  it('adds an approval and declines one only under the row lock, on the conditions the repository writes with', () => {
    for (const name of ['admin_approval_add_approval', 'admin_approval_deny']) {
      const body = functionNamed(name);
      expect(body, name).toContain('VOLATILE');
      // The lock comes first, so the conditional UPDATE's check runs on the held row.
      expect(body.indexOf('FOR NO KEY UPDATE'), name).toBeGreaterThan(-1);
      expect(body.indexOf('FOR NO KEY UPDATE'), name).toBeLessThan(
        body.indexOf('UPDATE public."admin_approvals" a')
      );
      expect(body, name).toContain(`a."status" = 'pending'`);
      expect(body, name).toContain(
        'jsonb_array_length(a."approvals") = p_expected_count'
      );
      expect(body, name).toContain(
        'a."expires_at" > greatest(p_now, floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint)'
      );
      for (const column of ['method', 'params', 'query']) {
        expect(body, `${name}: ${column}`).not.toContain(`"${column}"`);
      }
    }
    const add = functionNamed('admin_approval_add_approval');
    // Never twice by one approver, and the entry built member by member.
    expect(add).toMatch(
      /AND NOT \(a\."approvals" @> jsonb_build_array\(jsonb_build_object\(/
    );
    for (const member of [
      'approverRealmId',
      'approverId',
      'credentialId',
      'factor',
      'approvedAt',
      'approverCreatedBy',
    ]) {
      expect(add, member).toContain(`'${member}'`);
    }
    expect(add).not.toContain('"nonce"');
    // What the rows decide, checked here too (#617 review): the approver is an
    // account of its realm; the requester gives at most their own first
    // approval; another approver only while the others' approvals are fewer
    // than needed, and only by the two-admin rule's dates (#521): a live grant
    // made before the request, and nothing new or changed in the 7 days before
    // it; the approval's time is the web node's, within a minute of the
    // database's either way, since a node's clock may run ahead; its maker
    // is the maker of one of the approver's grants.
    expect(add).toMatch(
      /FROM public\."users" u\s+WHERE u\."id" = p_approver_id\s+AND u\."realm_id" = p_approver_realm_id/
    );
    expect(add).toMatch(
      /a\."requester_kind" = 'human'\s+AND p_approver_realm_id = a\."requester_realm_id"\s+AND p_approver_id = a\."requester_id"/
    );
    expect(add).toContain(
      `< a."approvals_required" - CASE WHEN a."requester_kind" = 'human' THEN 1 ELSE 0 END`
    );
    const window = String(7 * 24 * 60 * 60 * 1000);
    expect(add).toContain(`u."created_at" <= a."created_at" - ${window}`);
    expect(add).toContain(`g."created_at" > a."created_at" - ${window}`);
    expect(add).toContain(
      `g."last_security_change_at" > a."created_at" - ${window}`
    );
    expect(add).toContain(`AND g."created_at" < a."created_at"`);
    expect(add).toMatch(
      /p_approved_at BETWEEN \(extract\(epoch FROM clock_timestamp\(\)\) \* 1000\)::bigint - 60000\s+AND \(extract\(epoch FROM clock_timestamp\(\)\) \* 1000\)::bigint \+ 60000\n/
    );
    expect(add).toContain('p_approver_created_by IS NULL OR EXISTS');
    expect(add).toContain('g."created_by" = p_approver_created_by');
    const deny = functionNamed('admin_approval_deny');
    expect(deny).toContain(`SET "status" = 'denied'`);
    // A closed approval's nonce is retired (#901).
    expect(deny).toContain('"nonce" = sha256(');
  });

  it('appends only the row of a decision that matches the approval, with its effects and digest', () => {
    const append = functionNamed('admin_audit_append_approval_decision');
    expect(append).toContain('VOLATILE');
    expect(append).toContain('INSERT INTO public."admin_audit_log"');
    expect(append).toContain(`'human_admin'::public."admin_actor_kind"`);
    expect(append).toContain(`'security'::public."admin_operation_class"`);
    // The approval's own effects and op_hash, never the caller's.
    expect(append).toContain(`a."classification" -> 'effects'`);
    expect(append).toContain('a."op_hash"');
    expect(append).toContain('FROM public."admin_approvals" a');
    expect(append).toContain('a."id" = p_approval_id');
    // The database's clock of the last minute.
    expect(append).toMatch(
      /p_created_at BETWEEN \(extract\(epoch FROM clock_timestamp\(\)\) \* 1000\)::bigint - 60000\s+AND \(extract\(epoch FROM clock_timestamp\(\)\) \* 1000\)::bigint/
    );
    // The three decisions, and no other operation.
    expect(
      [...append.matchAll(/p_operation_id = '([a-z.]+)'/g)].map(
        (match) => match[1]
      )
    ).toEqual(['approvals.approve', 'approvals.approve', 'approvals.deny']);
    expect(append).toContain(`a."status" = 'denied'`);
    expect(append).toContain(`p_approvals -> 0 ->> 'approverId' = p_actor_id`);
    // The actor is an account of its realm, a refusal is of a pending
    // approval, and a given approval matches the stored entry in every member
    // the row records, its maker included.
    expect(append).toMatch(/FROM public\."users" u\s+WHERE u\."id" = CASE/);
    expect(append).toContain(`AND u."realm_id" = p_actor_realm_id`);
    expect(append).toMatch(
      /p_outcome = 'denied'\s+AND a\."status" = 'pending'/
    );
    expect(append).toContain(
      '(SELECT count(*) FROM jsonb_object_keys(p_approvals -> 0)) = 4'
    );
    expect(append).toContain(
      `'approverCreatedBy', p_approvals -> 0 -> 'approverCreatedBy'`
    );
  });
});
