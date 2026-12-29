import { and, asc, desc, eq, gt, sql } from 'drizzle-orm';

import type {
  AdminActChainCallEntry,
  AdminApprovalDecisionEntry,
  AdminAuditChainBreakReason,
  AdminAuditChainReport,
  AdminAuditEntry,
  AdminAuditLogOptions,
  AdminAuditLogRepository,
  AdminAuditRecord,
  Database,
  DbClient,
  DbTransaction,
} from '../../types';
import { canonicalizeJson } from '../admin-audit/canonical-json';
import { maskSecrets } from '../admin-audit/mask-secrets';
import {
  ADMIN_AUDIT_GENESIS_HASH,
  type AdminAuditRowContent,
  computeAdminAuditRowHash,
} from '../admin-audit/row-hash';
import type {
  AdminAuditActChain,
  AdminAuditActClaim,
  AdminAuditApproval,
} from '../admin-audit/types';
import { adminAuditLog, adminAuditLogCheckpoints } from '../schema/admin-audit';
import { returnedRow } from './returned-row';

/**
 * A UUID in the hyphenated form. Postgres also accepts braces and missing
 * hyphens, but prints only this form, lower case; the hash covers the id as
 * Postgres prints it, so anything else is refused here.
 */
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const DEFAULT_VERIFY_BATCH_SIZE = 500;

/**
 * The `varchar` limits of the text columns. Postgres cuts an over-long value
 * silently when the excess is spaces, which would store something other than
 * what was hashed, so a longer value is refused here instead.
 */
const MAX_LENGTH = { actorId: 255, operationId: 128, traceId: 128 } as const;

function canonicalUuid(value: string, field: string): string {
  if (!UUID_PATTERN.test(value)) {
    throw new TypeError(`admin audit log: ${field} is not a UUID`);
  }
  return value.toLowerCase();
}

/**
 * The realm's chain lock, transaction-scoped. `admin_audit_log_prune` takes
 * the same key, from the same expression, so neither interleaves with the
 * other.
 */
async function lockRealmChain(
  tx: DbTransaction,
  realmId: string
): Promise<void> {
  await tx.execute(
    sql`select pg_advisory_xact_lock(hashtextextended('qauth:admin-audit:' || (${realmId})::uuid::text, 0))`
  );
}

/** The `seq` and `row_hash` the next row follows: the newest row, else the newest checkpoint. */
async function readChainHead(
  tx: DbClient,
  realmId: string
): Promise<{ seq: number; rowHash: Buffer }> {
  const [row] = await tx
    .select({ seq: adminAuditLog.seq, rowHash: adminAuditLog.rowHash })
    .from(adminAuditLog)
    .where(eq(adminAuditLog.realmId, realmId))
    .orderBy(desc(adminAuditLog.seq))
    .limit(1);
  if (row) return row;
  const checkpoint = await readNewestCheckpoint(tx, realmId);
  return checkpoint ?? { seq: 0, rowHash: ADMIN_AUDIT_GENESIS_HASH };
}

async function readNewestCheckpoint(
  tx: DbClient,
  realmId: string
): Promise<{ seq: number; rowHash: Buffer } | undefined> {
  const [checkpoint] = await tx
    .select({
      seq: adminAuditLogCheckpoints.seq,
      rowHash: adminAuditLogCheckpoints.rowHash,
    })
    .from(adminAuditLogCheckpoints)
    .where(eq(adminAuditLogCheckpoints.realmId, realmId))
    .orderBy(desc(adminAuditLogCheckpoints.seq))
    .limit(1);
  return checkpoint;
}

function checkLength(
  field: keyof typeof MAX_LENGTH,
  value: string | null | undefined
): void {
  // A JavaScript length counts UTF-16 units, at least the characters Postgres counts.
  if (value != null && value.length > MAX_LENGTH[field]) {
    throw new TypeError(
      `appendAdminAudit: ${field} is longer than ${MAX_LENGTH[field]}`
    );
  }
}

/**
 * The stored form of an act claim: its identity claims and the actor before
 * it, every link of the chain and nothing else. A member the type does not
 * name, which a caller could carry in from a decoded token, is not stored.
 */
function storedActClaim(claim: AdminAuditActClaim): AdminAuditActClaim {
  if (typeof claim.sub !== 'string' || claim.sub === '') {
    throw new TypeError(
      'appendAdminAudit: every actor of the act chain needs a sub'
    );
  }
  return {
    sub: claim.sub,
    ...(claim.iss !== undefined ? { iss: claim.iss } : {}),
    ...(claim.client_id !== undefined ? { client_id: claim.client_id } : {}),
    ...(claim.act !== undefined ? { act: storedActClaim(claim.act) } : {}),
  };
}

function storedActChain(
  chain: AdminAuditActChain | null | undefined
): AdminAuditActChain | null {
  if (!chain) return null;
  if (typeof chain.sub !== 'string' || chain.sub === '' || !chain.act) {
    throw new TypeError(
      'appendAdminAudit: an act chain needs the user acted for and an actor'
    );
  }
  return { sub: chain.sub, act: storedActClaim(chain.act) };
}

/** The stored form of an approval: the four members the type names, nothing else. */
function storedApproval(approval: AdminAuditApproval): AdminAuditApproval {
  return {
    approverId: approval.approverId,
    credentialId: approval.credentialId,
    approverCreatedBy: approval.approverCreatedBy,
    approvedAt: approval.approvedAt,
  };
}

/**
 * The content of the row an entry becomes, without its place in the chain and
 * its time: ids in canonical form, the diff masked, the act chain and the
 * approvals with the members their types name.
 *
 * @throws TypeError on an entry that cannot be stored.
 */
function buildAdminAuditRowContent(
  entry: AdminAuditEntry
): Omit<AdminAuditRowContent, 'seq' | 'createdAt'> {
  const hostSide =
    entry.actorKind === 'break_glass_operator' ||
    entry.actorKind === 'host_operator';
  if (hostSide !== (entry.actorRealmId === null)) {
    throw new TypeError(
      'appendAdminAudit: actorRealmId is required for an account actor and null for a host-side actor'
    );
  }
  if (entry.requestDigest && entry.requestDigest.length !== 32) {
    throw new TypeError(
      'appendAdminAudit: requestDigest is not a SHA-256 digest'
    );
  }
  checkLength('actorId', entry.actorId);
  checkLength('operationId', entry.operationId);
  checkLength('traceId', entry.traceId);
  const content = {
    realmId: canonicalUuid(entry.realmId, 'realmId'),
    actorKind: entry.actorKind,
    actorId: entry.actorId,
    actorRealmId:
      entry.actorRealmId === null
        ? null
        : canonicalUuid(entry.actorRealmId, 'actorRealmId'),
    actChain: storedActChain(entry.actChain),
    operationId: entry.operationId,
    operationClass: entry.operationClass,
    effects: [...(entry.effects ?? [])],
    outcome: entry.outcome,
    maskedDiff: entry.diff
      ? maskSecrets(entry.diff.change, entry.diff.annotations)
      : null,
    approvals: (entry.approvals ?? []).map(storedApproval),
    requestDigest: entry.requestDigest ?? null,
    traceId: entry.traceId ?? null,
  };
  // Every JSON column must canonicalize, or the row cannot be hashed.
  canonicalizeJson([
    content.actChain,
    content.effects,
    content.maskedDiff,
    content.approvals,
  ]);
  return content;
}

const hex = (hash: Buffer): string => hash.toString('hex');

/** A row of `admin_audit_log` as `admin_audit_append_act_chain_call` returns it. */
type StoredAdminAuditRow = {
  realm_id: string;
  seq: string | number;
  prev_hash: Buffer;
  row_hash: Buffer;
  actor_kind: AdminAuditRecord['actorKind'];
  actor_id: string;
  actor_realm_id: string | null;
  act_chain: AdminAuditActChain | null;
  operation_id: string;
  operation_class: AdminAuditRecord['operationClass'];
  effects: string[];
  outcome: AdminAuditRecord['outcome'];
  masked_diff: AdminAuditRecord['maskedDiff'];
  approvals: AdminAuditApproval[];
  request_digest: Buffer | null;
  trace_id: string | null;
  created_at: string | number;
};

function recordOfStoredRow(row: StoredAdminAuditRow): AdminAuditRecord {
  return {
    realmId: row.realm_id,
    seq: Number(row.seq),
    prevHash: row.prev_hash,
    rowHash: row.row_hash,
    actorKind: row.actor_kind,
    actorId: row.actor_id,
    actorRealmId: row.actor_realm_id,
    actChain: row.act_chain,
    operationId: row.operation_id,
    operationClass: row.operation_class,
    effects: row.effects,
    outcome: row.outcome,
    maskedDiff: row.masked_diff,
    approvals: row.approvals,
    requestDigest: row.request_digest,
    traceId: row.trace_id,
    createdAt: Number(row.created_at),
  };
}

/** Throw unless `record`, as Postgres stored it, hashes to its own `row_hash`. */
function assertStoredRowHashes(record: AdminAuditRecord, caller: string): void {
  const { prevHash: storedPrev, rowHash: storedHash, ...stored } = record;
  if (!computeAdminAuditRowHash(storedPrev, stored).equals(storedHash)) {
    throw new Error(
      `${caller}: the stored row does not hash to its row_hash; nothing was appended`
    );
  }
}

/** Why a row does not continue the chain at `expectedSeq` after `expectedPrev`, if it does not. */
function checkRow(
  row: AdminAuditRecord,
  expectedSeq: number,
  expectedPrev: Buffer
): AdminAuditChainBreakReason | undefined {
  if (row.seq !== expectedSeq) return 'sequence_mismatch';
  if (!row.prevHash.equals(expectedPrev)) return 'prev_hash_mismatch';
  const { prevHash, rowHash, ...content } = row;
  let computed: Buffer;
  try {
    computed = computeAdminAuditRowHash(prevHash, content);
  } catch {
    return 'unhashable_row';
  }
  return computed.equals(rowHash) ? undefined : 'row_hash_mismatch';
}

/**
 * Factory for the admin audit log repository (ADR-019 Decision 7, ADR-020 §3,
 * issue #448).
 *
 * @param defaultDb - The root database: verification opens its own
 *   REPEATABLE READ transaction on it.
 * @param options - The outbox hook, the clock and the verification batch size.
 * @returns Repository implementing {@link AdminAuditLogRepository}
 */
export function createAdminAuditLogRepository(
  defaultDb: Database,
  options: AdminAuditLogOptions = {}
): AdminAuditLogRepository {
  const now = options.now ?? Date.now;
  const batchSize = options.verifyBatchSize ?? DEFAULT_VERIFY_BATCH_SIZE;
  if (!Number.isSafeInteger(batchSize) || batchSize < 1) {
    throw new TypeError(
      'createAdminAuditLogRepository: verifyBatchSize must be a positive integer'
    );
  }

  return {
    async appendAdminAudit(
      tx: DbTransaction,
      entry: AdminAuditEntry
    ): Promise<AdminAuditRecord> {
      // Built and checked before the lock is taken, so a bad entry never waits for it.
      const draft = buildAdminAuditRowContent(entry);

      await lockRealmChain(tx, draft.realmId);
      const head = await readChainHead(tx, draft.realmId);
      const content: AdminAuditRowContent = {
        ...draft,
        seq: head.seq + 1,
        createdAt: now(),
      };
      const rowHash = computeAdminAuditRowHash(head.rowHash, content);

      const record = returnedRow(
        await tx
          .insert(adminAuditLog)
          .values({ ...content, prevHash: head.rowHash, rowHash })
          .returning(),
        'appendAdminAudit'
      );

      // The row as Postgres stored it must hash to its row_hash, or the chain
      // would break at this row for good. Throwing here rolls it back with
      // the caller's change.
      assertStoredRowHashes(record, 'appendAdminAudit');

      await options.afterAppend?.(tx, record);
      return record;
    },

    async appendActChainCall(
      tx: DbTransaction,
      entry: AdminActChainCallEntry
    ): Promise<AdminAuditRecord> {
      if (
        typeof entry.operationId !== 'string' ||
        !entry.operationId.startsWith('account.')
      ) {
        throw new TypeError(
          'appendActChainCall: the call is not an account API operation'
        );
      }
      if (typeof entry.tokenJti !== 'string' || entry.tokenJti === '') {
        throw new TypeError(
          'appendActChainCall: the call names no act-chain token'
        );
      }
      const draft = buildAdminAuditRowContent({
        realmId: entry.realmId,
        actorKind: 'human_admin',
        actorId: entry.actorId,
        actorRealmId: entry.actorRealmId,
        actChain: entry.actChain,
        operationId: entry.operationId,
        operationClass: entry.operationClass,
        effects: [],
        outcome: entry.outcome,
        diff: null,
        approvals: [],
        requestDigest: null,
        traceId: entry.traceId ?? null,
      });

      // The database takes the realm's chain lock, reads the head and tells
      // the time, which the row must carry: the caller's role reads nothing
      // of the log itself, and picks no time of its own.
      const {
        rows: [head],
      } = await tx.execute<{
        o_seq: string | number;
        o_row_hash: Buffer;
        o_now: string | number;
      }>(
        sql`select o_seq, o_row_hash, o_now from admin_audit_act_chain_head(${draft.realmId}::uuid)`
      );
      if (head === undefined)
        throw new Error('appendActChainCall: the chain head was not read');
      const content: AdminAuditRowContent = {
        ...draft,
        seq: Number(head.o_seq) + 1,
        createdAt: Number(head.o_now),
      };
      const rowHash = computeAdminAuditRowHash(head.o_row_hash, content);

      const { rows } = await tx.execute<StoredAdminAuditRow>(
        sql`select * from admin_audit_append_act_chain_call(
          ${content.realmId}::uuid,
          ${entry.tokenJti},
          ${content.seq},
          ${head.o_row_hash},
          ${rowHash},
          ${content.operationId},
          ${content.operationClass},
          ${content.outcome},
          ${JSON.stringify(content.actChain)}::jsonb,
          ${content.traceId},
          ${content.createdAt}
        )`
      );
      const [stored] = rows;
      if (stored === undefined) {
        throw new Error(
          "appendActChainCall: the database wrote no row: the call does not match its act-chain token's record"
        );
      }
      const record = recordOfStoredRow(stored);
      assertStoredRowHashes(record, 'appendActChainCall');

      await options.afterAppend?.(tx, record);
      return record;
    },

    async appendApprovalDecision(
      tx: DbTransaction,
      entry: AdminApprovalDecisionEntry
    ): Promise<AdminAuditRecord> {
      if (
        entry.operationId !== 'approvals.approve' &&
        entry.operationId !== 'approvals.deny'
      ) {
        throw new TypeError(
          'appendApprovalDecision: the row is not a decision on an approval'
        );
      }
      const approvalId = canonicalUuid(entry.approvalId, 'approvalId');
      const draft = buildAdminAuditRowContent({
        realmId: entry.realmId,
        actorKind: 'human_admin',
        actorId: entry.actorId,
        actorRealmId: entry.actorRealmId,
        actChain: null,
        operationId: entry.operationId,
        operationClass: 'security',
        effects: [...entry.effects],
        outcome: entry.outcome,
        diff: entry.diff ?? null,
        approvals: entry.approvals ?? [],
        requestDigest: entry.requestDigest,
        traceId: entry.traceId ?? null,
      });

      // The database takes the realm's chain lock, reads the head and tells
      // the time, as for an act-chain call: the caller's role reads nothing of
      // the log itself, and picks no time of its own.
      const {
        rows: [head],
      } = await tx.execute<{
        o_seq: string | number;
        o_row_hash: Buffer;
        o_now: string | number;
      }>(
        sql`select o_seq, o_row_hash, o_now from admin_audit_act_chain_head(${draft.realmId}::uuid)`
      );
      if (head === undefined) {
        throw new Error('appendApprovalDecision: the chain head was not read');
      }
      const content: AdminAuditRowContent = {
        ...draft,
        seq: Number(head.o_seq) + 1,
        createdAt: Number(head.o_now),
      };
      const rowHash = computeAdminAuditRowHash(head.o_row_hash, content);

      const { rows } = await tx.execute<StoredAdminAuditRow>(
        sql`select * from admin_audit_append_approval_decision(
          ${content.realmId}::uuid,
          ${approvalId}::uuid,
          ${content.seq},
          ${head.o_row_hash},
          ${rowHash},
          ${content.actorId},
          ${content.actorRealmId}::uuid,
          ${content.operationId},
          ${content.outcome},
          ${content.maskedDiff === null ? null : JSON.stringify(content.maskedDiff)}::jsonb,
          ${JSON.stringify(content.approvals)}::jsonb,
          ${content.traceId},
          ${content.createdAt}
        )`
      );
      const [stored] = rows;
      if (stored === undefined) {
        throw new Error(
          'appendApprovalDecision: the database wrote no row: the decision does not match the approval'
        );
      }
      const record = recordOfStoredRow(stored);
      assertStoredRowHashes(record, 'appendApprovalDecision');

      await options.afterAppend?.(tx, record);
      return record;
    },

    async verifyAdminAuditChain(
      realmId: string
    ): Promise<AdminAuditChainReport> {
      const realm = canonicalUuid(realmId, 'realmId');
      return defaultDb.transaction(
        async (tx) => {
          const anchor = await readNewestCheckpoint(tx, realm);
          const checkpoint = anchor
            ? { seq: anchor.seq, rowHash: hex(anchor.rowHash) }
            : null;

          let expectedSeq = anchor ? anchor.seq + 1 : 1;
          let expectedPrev = anchor ? anchor.rowHash : ADMIN_AUDIT_GENESIS_HASH;
          let rowsChecked = 0;
          let head: { seq: number; rowHash: string } | null = null;
          // Keyset paging from the oldest retained row, whatever the anchor
          // says, so a row left behind a checkpoint is reported too.
          let after = 0;

          for (;;) {
            const rows = await tx
              .select()
              .from(adminAuditLog)
              .where(
                and(
                  eq(adminAuditLog.realmId, realm),
                  gt(adminAuditLog.seq, after)
                )
              )
              .orderBy(asc(adminAuditLog.seq))
              .limit(batchSize);

            for (const row of rows) {
              const reason = checkRow(row, expectedSeq, expectedPrev);
              if (reason) {
                return {
                  ok: false,
                  realmId: realm,
                  rowsChecked,
                  checkpoint,
                  break: {
                    seq: row.seq,
                    reason,
                    ...(reason === 'sequence_mismatch' ? { expectedSeq } : {}),
                  },
                };
              }

              rowsChecked += 1;
              expectedSeq = row.seq + 1;
              expectedPrev = row.rowHash;
              head = { seq: row.seq, rowHash: hex(row.rowHash) };
            }

            const last = rows.at(-1);
            if (last === undefined || rows.length < batchSize) break;
            after = last.seq;
          }

          return { ok: true, realmId: realm, rowsChecked, checkpoint, head };
        },
        { isolationLevel: 'repeatable read', accessMode: 'read only' }
      );
    },
  };
}
