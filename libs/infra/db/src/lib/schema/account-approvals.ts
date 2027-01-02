import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  index,
  jsonb,
  pgTable,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms, users } from './core';
import { bytea } from './sql-helpers';

/**
 * Where an account approval stands, as stored (#1665). One past `expires_at`
 * that was never used is expired, whatever its stored status says: every write
 * is conditional on the time, and the sweep stores `expired` on it within a
 * minute or so.
 *
 * - `pending` — waiting for the person's passkey.
 * - `approved` — the person approved it; the operation may use it once.
 * - `declined` — the person declined it on the approval page.
 * - `withdrawn` — the person took it back through the account API.
 * - `used` — the operation ran on it (`used_at`).
 * - `expired` — it stopped counting unused.
 */
export const ACCOUNT_APPROVAL_STATUSES = [
  'pending',
  'approved',
  'declined',
  'withdrawn',
  'used',
  'expired',
] as const;

/** The statuses of an approval that is still open: it may still be approved or used. */
export const ACCOUNT_APPROVAL_OPEN_STATUSES = ['pending', 'approved'] as const;

/** The statuses of a closed approval: nothing approves, uses or changes it any more. */
export const ACCOUNT_APPROVAL_CLOSED_STATUSES = [
  'declined',
  'withdrawn',
  'used',
  'expired',
] as const;

export type AccountApprovalStatus = (typeof ACCOUNT_APPROVAL_STATUSES)[number];

/** A line of an account approval's display data. */
export interface AccountApprovalDisplayField {
  readonly label: string;
  readonly value: string;
  /** For a change, the value it replaces. */
  readonly before?: string;
}

/**
 * What the person is shown of the operation, as its renderer wrote it when the
 * approval was filed: typed display data, every string already under the
 * display rules of ADR-019 Decision 6, and never a secret of the request.
 */
export interface AccountApprovalDisplay {
  readonly title: string;
  readonly fields: readonly AccountApprovalDisplayField[];
}

const sqlList = (values: readonly string[]) =>
  sql.raw(values.map((value) => `'${value}'`).join(', '));

/**
 * A PERSON'S APPROVALS OF THEIR OWN ACCOUNT OPERATIONS (ADR-014 Decisions 15
 * and 17, ADR-019 Decision 7, issue #1665).
 *
 * An account operation that asks for a passkey approval runs only with a fresh
 * one of that exact operation. The person files it, answers it on QAuth's own
 * page with a passkey, and repeats the call, which uses it once in its own
 * transaction. `op_hash` is the SHA-256 of the canonical request (operation,
 * method, path parameters, query, body, realm, person and the version of the
 * row it changes, RFC 8785) with the server's `nonce`, so an approval moves to
 * no other request.
 *
 * The row holds no part of the request: a body may be a secret, such as a key,
 * and even a path says what the person was about to do. It keeps the hash and
 * what the person was shown. Once it is closed or expired, its nonce is
 * overwritten with random bytes, so `op_hash` can no longer be tested against
 * a guessed body.
 *
 * It is a table of its own beside `admin_approvals`: another person files
 * these, other roles read them, and they are kept for less time. The `admin`
 * role holds nothing on it. A closed row is deleted 30 days after it expired
 * by the `account-approval-sweep` job.
 */
export const accountApprovals = pgTable(
  'account_approvals',
  {
    /** Random (UUID v4), so an id cannot be guessed from another. */
    id: uuid('id')
      .primaryKey()
      .default(sql`gen_random_uuid()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The person: who filed it, who alone answers it, and whose account the operation changes. */
    userId: uuid('user_id').notNull(),
    /** The account operation's id, such as `account.agents.update`. */
    operationId: varchar('operation_id', { length: 128 }).notNull(),
    /** What the person is shown, rendered when the approval was filed. */
    display: jsonb('display').$type<AccountApprovalDisplay>().notNull(),
    /** SHA-256 of the RFC 8785 form of the canonical request with the nonce. */
    opHash: bytea('op_hash').notNull(),
    /** 32 random bytes of the server; 32 others once the approval is closed or expired. */
    nonce: bytea('nonce').notNull(),
    status: varchar('status', { length: 16 })
      .$type<AccountApprovalStatus>()
      .notNull()
      .default('pending'),
    /** The WebAuthn credential id of the passkey that approved it; `null` until one did. */
    credentialId: varchar('credential_id', { length: 1366 }),
    /** When it was approved; `null` until then. */
    approvedAt: bigint('approved_at', { mode: 'number' }),
    /** Epoch milliseconds, by the server's clock, as every time of an approval. */
    createdAt: bigint('created_at', { mode: 'number' }).notNull(),
    /** When the approval stops counting, used or not. */
    expiresAt: bigint('expires_at', { mode: 'number' }).notNull(),
    /** When the operation used it; `null` until then. */
    usedAt: bigint('used_at', { mode: 'number' }),
  },
  (t) => [
    // A user of the same realm, and gone with the account.
    foreignKey({
      columns: [t.userId, t.realmId],
      foreignColumns: [users.id, users.realmId],
      name: 'account_approvals_user_realm_fk',
    }).onDelete('cascade'),
    // The cascades: an account's deletion, and a realm's.
    index('idx_account_approvals_user').on(t.userId, t.realmId),
    index('idx_account_approvals_realm').on(t.realmId),
    // The sweep's two scans: the open approvals and the closed ones, by expiry.
    index('idx_account_approvals_open_expiry')
      .on(t.expiresAt)
      .where(sql`${t.status} in (${sqlList(ACCOUNT_APPROVAL_OPEN_STATUSES)})`),
    index('idx_account_approvals_closed_expiry')
      .on(t.expiresAt)
      .where(
        sql`${t.status} in (${sqlList(ACCOUNT_APPROVAL_CLOSED_STATUSES)})`
      ),
    check(
      'account_approvals_status',
      sql`${t.status} in (${sqlList(ACCOUNT_APPROVAL_STATUSES)})`
    ),
    check(
      'account_approvals_operation_id_not_empty',
      sql`${t.operationId} <> ''`
    ),
    check(
      'account_approvals_display_object',
      sql`jsonb_typeof(${t.display}) = 'object'`
    ),
    check(
      'account_approvals_op_hash_sha256',
      sql`octet_length(${t.opHash}) = 32`
    ),
    check('account_approvals_nonce_length', sql`octet_length(${t.nonce}) = 32`),
    // Nothing is approved or used without the passkey that did it, and its time.
    check(
      'account_approvals_passkey_when_approved',
      sql`(${t.credentialId} is null) = (${t.approvedAt} is null) and (${t.status} not in ('approved', 'used') or ${t.credentialId} is not null) and (${t.status} not in ('pending', 'declined') or ${t.credentialId} is null) and ${t.credentialId} is distinct from ''`
    ),
    check(
      'account_approvals_expires_after_created',
      sql`${t.expiresAt} > ${t.createdAt}`
    ),
    check(
      'account_approvals_used_exactly_when_used',
      sql`(${t.status} = 'used') = (${t.usedAt} is not null)`
    ),
  ]
);
