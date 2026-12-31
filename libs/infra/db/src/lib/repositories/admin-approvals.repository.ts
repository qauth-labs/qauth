import {
  and,
  desc,
  eq,
  gt,
  inArray,
  type InferSelectModel,
  lt,
  lte,
  not,
  notInArray,
  or,
  type SQL,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import type { KeysetPage } from '../../types/repository';
import {
  ADMIN_APPROVAL_CLOSED_STATUSES,
  ADMIN_APPROVAL_OPEN_STATUSES,
  type AdminApprovalClassification,
  type AdminApprovalDisplay,
  type AdminApprovalEntry,
  type AdminApprovalRequesterKind,
  adminApprovals,
  type AdminApprovalStatus,
} from '../schema/admin-approvals';
import { isAdminRecordId } from './admin-roles.repository';
import { returnedRow } from './returned-row';

/** A stored approval request (issue #512). */
export type AdminApproval = InferSelectModel<typeof adminApprovals>;

/**
 * An approval as an approver reads it on the approval page (#617): without
 * the request it binds (`method`, `params` and `query`, which may hold a
 * sealed secret) or its nonce, which the page never needs.
 */
export type AdminApprovalForApprover = Omit<
  AdminApproval,
  'method' | 'params' | 'query' | 'nonce'
>;

/** A new approval request, as the approval engine files it. */
export interface NewAdminApproval {
  readonly realmId: string;
  readonly requesterKind: AdminApprovalRequesterKind;
  readonly requesterRealmId: string;
  readonly requesterId: string;
  readonly operationId: string;
  /** The operation's method, upper case. */
  readonly method: string;
  /** The operation's path parameters, `realmId` included. */
  readonly params: Record<string, unknown>;
  readonly query: Record<string, unknown>;
  /** What an approver is shown, rendered from the request as it was filed. */
  readonly display: AdminApprovalDisplay;
  /** SHA-256 of the canonical request with `nonce`; the body is bound only through it. */
  readonly opHash: Buffer;
  readonly nonce: Buffer;
  readonly reason: string | null;
  readonly classification: AdminApprovalClassification;
  readonly approvalsRequired: number;
  /** Epoch milliseconds. */
  readonly createdAt: number;
  /** Epoch milliseconds, after `createdAt`. */
  readonly expiresAt: number;
}

/** The state a write expects to find, as the approval's version names it. */
export interface AdminApprovalExpectedState {
  readonly status: AdminApprovalStatus;
  /** How many approvals it holds. */
  readonly approvalCount: number;
}

/**
 * Who reads a list of approvals ({@link AdminApprovalsRepository.pageReadable}),
 * as the admin API's authority stage found the caller.
 */
export interface AdminApprovalReader {
  /** The realm the reader's account lives in. */
  readonly realmId: string;
  readonly accountId: string;
  readonly kind: AdminApprovalRequesterKind;
  /** The reader's grants on the approvals' realm hold `approvals.approve`. */
  readonly holdsApprove: boolean;
}

/** What a list of approvals keeps ({@link AdminApprovalsRepository.pageReadable}). */
export interface AdminApprovalListFilter {
  /** Only the requests the reader filed. */
  readonly requestedByReader?: boolean;
  /**
   * Only the requests the reader may still give an approval of another
   * account than the requester's: pending and unexpired at `now`, not filed by
   * the reader, not approved by it yet, with an approval from another account
   * still missing, read by a human reader that holds `approvals.approve`.
   * The two-admin rule's own checks are the caller's to judge on what this
   * returns.
   */
  readonly awaitingReader?: boolean;
  /**
   * Only the requests with this status as the API shows it at `now`: an open
   * approval (`pending` or `approved`) past its expiry shows `expired`.
   */
  readonly status?: AdminApprovalStatus;
  /** The time the expiry is read at, in epoch milliseconds. */
  readonly now: number;
}

/**
 * Approval requests for security operations (ADR-019 Decision 7, issue
 * #512). Every write takes the approval's row lock, then makes one
 * conditional `UPDATE … RETURNING` that names the state it moves from: it
 * returns the row it changed, or `undefined` when the approval is not in that
 * state any more, has expired, or is not the one named. So two writers that
 * race cannot both move one approval, and a write that rolls back moves
 * nothing. A write given no transaction runs in one of its own.
 *
 * The expiry is checked once the row is held, at the later of the caller's
 * `now` and the database's clock: a write that waited on the row, for a
 * writer that then rolled back, moves nothing that expired while it waited.
 *
 * Who may make each write is the approval engine's to decide
 * (`apps/auth-server/src/app/admin/approvals`); the repository only keeps
 * the moves consistent.
 *
 * The row holds no body of the operation, nor a hash of the request without
 * the nonce (#901). A move that closes an approval (consumed, cancelled,
 * denied), and the expiry sweep ({@link AdminApprovalsRepository.expireLapsed}),
 * overwrite its nonce with random bytes in the same `UPDATE`: once no approval
 * can be given or used, the stored `op_hash`, and the audit log's copy of it,
 * can no longer be tested against a guessed body. A closed approval is
 * deleted once its retention has passed
 * ({@link AdminApprovalsRepository.deleteClosed}, #903).
 */
export interface AdminApprovalsRepository {
  /** File an approval request, `pending`, with no approval yet. */
  create(approval: NewAdminApproval, tx?: DbClient): Promise<AdminApproval>;

  /** The approval with this id in the realm; `undefined` for another realm's, or an id that is not a UUID. */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<AdminApproval | undefined>;

  /**
   * One page of the realm's approvals that `reader` may read, newest first
   * by `created_at` and then id, kept by `filter` (#1321).
   *
   * Who may read one mirrors the approval engine's standing
   * (`apps/auth-server/src/app/admin/approvals/standing.ts`): its requester,
   * an account that gave it one of its approvals, and a human account that
   * holds `approvals.approve` on the realm while an approval from an account
   * other than the requester is still missing. The engine judges each row
   * it is given again by its own rule, so a row this returns that the rule
   * refuses is never shown; this only narrows the scan to the rows the rule
   * can show.
   */
  pageReadable(
    realmId: string,
    reader: AdminApprovalReader,
    filter: AdminApprovalListFilter,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<AdminApproval[]>;

  /**
   * Add one approval to a `pending`, unexpired approval that holds exactly
   * `expectedCount` approvals and none from the same approver. It becomes
   * `approved` when the approval was the last one it needed.
   */
  addApproval(
    realmId: string,
    id: string,
    change: {
      readonly expectedCount: number;
      readonly entry: AdminApprovalEntry;
      readonly now: number;
    },
    tx?: DbClient
  ): Promise<AdminApproval | undefined>;

  /** Deny a `pending`, unexpired approval that holds exactly `expectedCount` approvals. */
  deny(
    realmId: string,
    id: string,
    change: { readonly expectedCount: number; readonly now: number },
    tx?: DbClient
  ): Promise<AdminApproval | undefined>;

  /**
   * The approval with this id in the realm as an approver reads it on the
   * approval page (#617), through migration 0093's function, so the web role
   * reads it with no grant on the table: an {@link AdminApprovalForApprover}.
   * `undefined` where {@link findById} gives it.
   */
  findForApprover(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<AdminApprovalForApprover | undefined>;

  /**
   * {@link addApproval}, through migration 0093's function, which takes the
   * row lock and makes the same conditional `UPDATE`: the approval page's
   * write (#617), as the web role, which holds no grant on the table.
   */
  addApprovalAsApprover(
    realmId: string,
    id: string,
    change: {
      readonly expectedCount: number;
      readonly entry: AdminApprovalEntry;
      readonly now: number;
    },
    tx?: DbClient
  ): Promise<AdminApprovalForApprover | undefined>;

  /**
   * {@link deny}, through migration 0093's function, which takes the row lock
   * and makes the same conditional `UPDATE`, retiring the nonce: the approval
   * page's write (#617), as the web role, which holds no grant on the table.
   */
  denyAsApprover(
    realmId: string,
    id: string,
    change: { readonly expectedCount: number; readonly now: number },
    tx?: DbClient
  ): Promise<AdminApprovalForApprover | undefined>;

  /**
   * Cancel an unexpired approval of this requester that is still in the
   * `expected` state, `pending` or `approved`.
   */
  cancel(
    realmId: string,
    id: string,
    change: {
      readonly requesterRealmId: string;
      readonly requesterId: string;
      readonly expected: AdminApprovalExpectedState;
      readonly now: number;
    },
    tx?: DbClient
  ): Promise<AdminApproval | undefined>;

  /**
   * Use an `approved`, unexpired approval for the request whose `op_hash`,
   * computed with the approval's nonce, is `opHash`: it becomes `consumed`,
   * with `used_at`. Run it in the transaction of the operation, so the
   * operation's rollback takes the consumption back with it.
   */
  consume(
    realmId: string,
    id: string,
    change: { readonly opHash: Buffer; readonly now: number },
    tx: DbClient
  ): Promise<AdminApproval | undefined>;

  /**
   * Take the row lock of every open approval of the realm (`pending` or
   * `approved`) in `tx`, waiting for each transaction that holds one. The
   * realm's deletion takes them before the realm's row (#1836): it deletes
   * them with the realm, and an operation that consumed its approval may still
   * need that row, so taken after it the two would wait for each other. Once
   * this returns, every operation that held one has ended, and none of them is
   * used before `tx` ends. One filed after this returned is not among them.
   *
   * It waits for one approval at a time and holds none of the others
   * meanwhile: an operation that holds its own may need another's row too, as
   * the deletion of an admin does, which deletes the approvals they asked for.
   */
  lockOpen(realmId: string, tx: DbClient): Promise<void>;

  /**
   * Mark `expired`, with a fresh random nonce, at most `limit` open approvals
   * (`pending` or `approved`) of any realm that expired by `now`. An approval
   * another transaction holds is skipped, and found again by the next call.
   *
   * @returns how many it marked
   */
  expireLapsed(now: number, limit: number): Promise<number>;

  /**
   * Delete at most `limit` closed approvals (consumed, cancelled, denied or
   * `expired`) of any realm whose `expires_at` is before `expiredBefore`, in
   * epoch milliseconds, the earliest first (#903). An approval still stored
   * `pending` or `approved` is never deleted, however old: the expiry sweep
   * ({@link expireLapsed}) closes it first. One another transaction holds is
   * skipped, and found again by the next call.
   *
   * @returns how many it deleted
   */
  deleteClosed(expiredBefore: number, limit: number): Promise<number>;
}

/** The row of one approval of the realm. */
function approvalRow(realmId: string, id: string) {
  return and(eq(adminApprovals.realmId, realmId), eq(adminApprovals.id, id));
}

/**
 * The time a write checks the expiry at, in epoch milliseconds: the later of
 * the caller's `now` and the database's clock as the check runs. The caller
 * samples `now` before the write may wait on the row. `clock_timestamp()`,
 * since `now()` is when the transaction began, which an operation's
 * transaction may be long before its write.
 */
const checkedAt = (now: number) =>
  sql`greatest(${now}::bigint, floor(extract(epoch from clock_timestamp()) * 1000)::bigint)`;

/**
 * The row of one approval of the realm, and only while it is unexpired at
 * {@link checkedAt}. Run it only on a row the transaction holds
 * ({@link lockApproval}).
 */
function openApproval(realmId: string, id: string, now: number) {
  return and(
    approvalRow(realmId, id),
    sql`${adminApprovals.expiresAt} > ${checkedAt(now)}`
  );
}

/**
 * Take the row lock of one approval of the realm in `tx`, waiting for a
 * writer that holds it. PostgreSQL evaluates an `UPDATE`'s condition before
 * it waits on a row, and evaluates it again only when the holder commits: one
 * that rolls back leaves the waiter to write on the condition it read before
 * the wait, an expiry check included. Taken first, the lock puts the wait
 * before the conditional `UPDATE`, whose check then runs on the held row.
 *
 * @returns whether the approval exists
 */
async function lockApproval(
  tx: DbClient,
  realmId: string,
  id: string
): Promise<boolean> {
  const [row] = await tx
    .select({ id: adminApprovals.id })
    .from(adminApprovals)
    .where(approvalRow(realmId, id))
    .for('no key update');
  return row !== undefined;
}

/** The approval was filed by `reader`'s account, as the standing's `isRequester` reads it. */
function filedBy(reader: AdminApprovalReader): SQL {
  return sql`(${adminApprovals.requesterKind} = ${reader.kind} and ${adminApprovals.requesterRealmId} = ${reader.realmId}::uuid and ${adminApprovals.requesterId} = ${reader.accountId}::uuid)`;
}

/** `reader`'s account gave the approval one of its approvals. */
function approvedBy(reader: AdminApprovalReader): SQL {
  const entry = JSON.stringify([
    { approverRealmId: reader.realmId, approverId: reader.accountId },
  ]);
  return sql`(${adminApprovals.approvals} @> ${entry}::jsonb)`;
}

/**
 * An approval from an account other than the requester is still missing:
 * all of them for a service account's request, all but the requester's own
 * step-up for a human's.
 */
const othersStillNeeded = sql`((${adminApprovals.approvalsRequired} - case when ${adminApprovals.requesterKind} = 'human' then 1 else 0 end) > (jsonb_array_length(${adminApprovals.approvals}) - case when ${adminApprovals.requesterKind} = 'human' and ${adminApprovals.approvals} @> jsonb_build_array(jsonb_build_object('approverRealmId', ${adminApprovals.requesterRealmId}::text, 'approverId', ${adminApprovals.requesterId}::text)) then 1 else 0 end))`;

/**
 * The approvals shown with `status` at `now`: an open one (`pending` or
 * `approved`) shows `expired` from its expiry on, whatever is stored.
 */
function shownWith(status: AdminApprovalStatus, now: number): SQL | undefined {
  switch (status) {
    case 'pending':
    case 'approved':
      return and(
        eq(adminApprovals.status, status),
        gt(adminApprovals.expiresAt, now)
      );
    case 'expired':
      return or(
        eq(adminApprovals.status, 'expired'),
        and(
          inArray(adminApprovals.status, [...ADMIN_APPROVAL_OPEN_STATUSES]),
          lte(adminApprovals.expiresAt, now)
        )
      );
    default:
      return eq(adminApprovals.status, status);
  }
}

/** The approval holds exactly `count` approvals. */
const holds = (count: number) =>
  sql`jsonb_array_length(${adminApprovals.approvals}) = ${count}`;

/**
 * 32 random bytes, a fresh value on each row an `UPDATE` sets it on: the
 * nonce of an approval that is closed or expired (#901). The SHA-256 of two
 * random (v4) UUIDs, 244 random bits; the nonce only has to stop being the
 * one `op_hash` was computed with, and no guess of it can be checked against
 * anything.
 */
const retiredNonce = sql`sha256(convert_to(gen_random_uuid()::text || gen_random_uuid()::text, 'UTF8'))`;

/** A row of migration 0093's functions, as Postgres returns it. */
type ApproverRow = {
  id: string;
  realm_id: string;
  requester_kind: AdminApprovalForApprover['requesterKind'];
  requester_realm_id: string;
  requester_id: string;
  operation_id: string;
  display: AdminApprovalForApprover['display'];
  op_hash: Buffer;
  reason: string | null;
  classification: AdminApprovalForApprover['classification'];
  approvals_required: number | string;
  approvals: AdminApprovalForApprover['approvals'];
  status: AdminApprovalForApprover['status'];
  created_at: number | string;
  expires_at: number | string;
  used_at: number | string | null;
};

/** The approval one of migration 0093's functions returned, or `undefined` for no row. */
function approvalOfApproverRows(
  rows: readonly ApproverRow[]
): AdminApprovalForApprover | undefined {
  const [row] = rows;
  if (row === undefined) return undefined;
  return {
    id: row.id,
    realmId: row.realm_id,
    requesterKind: row.requester_kind,
    requesterRealmId: row.requester_realm_id,
    requesterId: row.requester_id,
    operationId: row.operation_id,
    display: row.display,
    opHash: row.op_hash,
    reason: row.reason,
    classification: row.classification,
    approvalsRequired: Number(row.approvals_required),
    approvals: row.approvals,
    status: row.status,
    createdAt: Number(row.created_at),
    expiresAt: Number(row.expires_at),
    usedAt: row.used_at === null ? null : Number(row.used_at),
  };
}

/**
 * Factory for the approval request repository (issue #512).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createAdminApprovalsRepository(
  defaultDb: DbClient
): AdminApprovalsRepository {
  /**
   * Run `write` once its transaction holds the approval's row
   * ({@link lockApproval}): in `tx`, or in a transaction of its own, so the
   * lock lasts until the write has run.
   */
  function onHeldRow<T>(
    realmId: string,
    id: string,
    tx: DbClient | undefined,
    write: (invoker: DbClient) => Promise<T | undefined>
  ): Promise<T | undefined> {
    const run = async (invoker: DbClient) =>
      (await lockApproval(invoker, realmId, id)) ? write(invoker) : undefined;
    return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
  }

  return {
    async create(approval, tx) {
      const records = await (tx ?? defaultDb)
        .insert(adminApprovals)
        // The fields a new approval has, named one by one: its id, status,
        // approvals and time of use are the table's, never the caller's.
        .values({
          realmId: approval.realmId,
          requesterKind: approval.requesterKind,
          requesterRealmId: approval.requesterRealmId,
          requesterId: approval.requesterId,
          operationId: approval.operationId,
          method: approval.method,
          params: approval.params,
          query: approval.query,
          display: approval.display,
          opHash: approval.opHash,
          nonce: approval.nonce,
          reason: approval.reason,
          approvalsRequired: approval.approvalsRequired,
          createdAt: approval.createdAt,
          expiresAt: approval.expiresAt,
          classification: {
            class: approval.classification.class,
            effects: [...approval.classification.effects],
            permissions: [...approval.classification.permissions],
          },
        })
        .returning();
      return returnedRow(records, 'adminApprovals.create');
    },

    async findById(realmId, id, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(id)) return undefined;
      const [record] = await (tx ?? defaultDb)
        .select()
        .from(adminApprovals)
        .where(
          and(eq(adminApprovals.realmId, realmId), eq(adminApprovals.id, id))
        )
        .limit(1);
      return record;
    },

    async pageReadable(realmId, reader, filter, page, tx) {
      if (
        !isAdminRecordId(realmId) ||
        !isAdminRecordId(reader.realmId) ||
        !isAdminRecordId(reader.accountId) ||
        (page.after !== undefined && !isAdminRecordId(page.after.id))
      ) {
        return [];
      }
      const approver = reader.kind === 'human' && reader.holdsApprove;
      if (filter.awaitingReader === true && !approver) return [];
      const { after } = page;
      return (tx ?? defaultDb)
        .select()
        .from(adminApprovals)
        .where(
          and(
            eq(adminApprovals.realmId, realmId),
            or(
              filedBy(reader),
              approvedBy(reader),
              approver ? othersStillNeeded : undefined
            ),
            filter.requestedByReader === true ? filedBy(reader) : undefined,
            filter.awaitingReader === true
              ? and(
                  not(filedBy(reader)),
                  not(approvedBy(reader)),
                  othersStillNeeded,
                  eq(adminApprovals.status, 'pending'),
                  gt(adminApprovals.expiresAt, filter.now)
                )
              : undefined,
            filter.status === undefined
              ? undefined
              : shownWith(filter.status, filter.now),
            after === undefined
              ? undefined
              : or(
                  lt(adminApprovals.createdAt, after.at),
                  and(
                    eq(adminApprovals.createdAt, after.at),
                    lt(adminApprovals.id, after.id)
                  )
                )
          )
        )
        .orderBy(desc(adminApprovals.createdAt), desc(adminApprovals.id))
        .limit(page.limit);
    },

    async addApproval(realmId, id, { expectedCount, entry, now }, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(id)) return undefined;
      const stored: AdminApprovalEntry = {
        approverRealmId: entry.approverRealmId,
        approverId: entry.approverId,
        credentialId: entry.credentialId,
        factor: entry.factor,
        approvedAt: entry.approvedAt,
        approverCreatedBy: entry.approverCreatedBy ?? null,
      };
      const sameApprover = JSON.stringify([
        {
          approverRealmId: entry.approverRealmId,
          approverId: entry.approverId,
        },
      ]);
      return onHeldRow(realmId, id, tx, async (invoker) => {
        const [record] = await invoker
          .update(adminApprovals)
          .set({
            approvals: sql`${adminApprovals.approvals} || ${JSON.stringify([stored])}::jsonb`,
            status: sql`case when jsonb_array_length(${adminApprovals.approvals}) + 1 >= ${adminApprovals.approvalsRequired} then 'approved' else 'pending' end`,
          })
          .where(
            and(
              openApproval(realmId, id, now),
              eq(adminApprovals.status, 'pending'),
              holds(expectedCount),
              sql`not (${adminApprovals.approvals} @> ${sameApprover}::jsonb)`
            )
          )
          .returning();
        return record;
      });
    },

    async deny(realmId, id, { expectedCount, now }, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(id)) return undefined;
      return onHeldRow(realmId, id, tx, async (invoker) => {
        const [record] = await invoker
          .update(adminApprovals)
          .set({ status: 'denied', nonce: retiredNonce })
          .where(
            and(
              openApproval(realmId, id, now),
              eq(adminApprovals.status, 'pending'),
              holds(expectedCount)
            )
          )
          .returning();
        return record;
      });
    },

    async findForApprover(realmId, id, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(id)) return undefined;
      const { rows } = await (tx ?? defaultDb).execute<ApproverRow>(
        sql`select * from admin_approval_for_approver(${realmId}::uuid, ${id}::uuid)`
      );
      return approvalOfApproverRows(rows);
    },

    async addApprovalAsApprover(
      realmId,
      id,
      { expectedCount, entry, now },
      tx
    ) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(id)) return undefined;
      const { rows } = await (tx ?? defaultDb).execute<ApproverRow>(
        sql`select * from admin_approval_add_approval(
          ${realmId}::uuid,
          ${id}::uuid,
          ${expectedCount}::integer,
          ${entry.approverRealmId}::uuid,
          ${entry.approverId}::uuid,
          ${entry.credentialId},
          ${entry.factor},
          ${entry.approvedAt}::bigint,
          ${entry.approverCreatedBy ?? null}::uuid,
          ${now}::bigint
        )`
      );
      return approvalOfApproverRows(rows);
    },

    async denyAsApprover(realmId, id, { expectedCount, now }, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(id)) return undefined;
      const { rows } = await (tx ?? defaultDb).execute<ApproverRow>(
        sql`select * from admin_approval_deny(
          ${realmId}::uuid,
          ${id}::uuid,
          ${expectedCount}::integer,
          ${now}::bigint
        )`
      );
      return approvalOfApproverRows(rows);
    },

    async cancel(
      realmId,
      id,
      { requesterRealmId, requesterId, expected, now },
      tx
    ) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(id)) return undefined;
      if (expected.status !== 'pending' && expected.status !== 'approved')
        return undefined;
      return onHeldRow(realmId, id, tx, async (invoker) => {
        const [record] = await invoker
          .update(adminApprovals)
          .set({ status: 'cancelled', nonce: retiredNonce })
          .where(
            and(
              openApproval(realmId, id, now),
              inArray(adminApprovals.status, ['pending', 'approved']),
              eq(adminApprovals.status, expected.status),
              holds(expected.approvalCount),
              eq(adminApprovals.requesterRealmId, requesterRealmId),
              eq(adminApprovals.requesterId, requesterId)
            )
          )
          .returning();
        return record;
      });
    },

    async consume(realmId, id, { opHash, now }, tx) {
      if (!isAdminRecordId(realmId) || !isAdminRecordId(id)) return undefined;
      return onHeldRow(realmId, id, tx, async (invoker) => {
        const [record] = await invoker
          .update(adminApprovals)
          .set({ status: 'consumed', usedAt: now, nonce: retiredNonce })
          .where(
            and(
              openApproval(realmId, id, now),
              eq(adminApprovals.status, 'approved'),
              eq(adminApprovals.opHash, opHash)
            )
          )
          .returning();
        return record;
      });
    },

    async lockOpen(realmId, tx) {
      if (!isAdminRecordId(realmId)) return;
      const open = and(
        eq(adminApprovals.realmId, realmId),
        inArray(adminApprovals.status, [...ADMIN_APPROVAL_OPEN_STATUSES])
      );
      // Rolling back to the savepoint lets go of the rows locked since.
      await tx.execute(sql`savepoint open_approvals`);
      for (;;) {
        // FOR UPDATE, what deleting a row takes, so the deletion upgrades no
        // lock.
        const locked = await tx
          .select({ id: adminApprovals.id })
          .from(adminApprovals)
          .where(open)
          .for('update', { skipLocked: true });
        const [left] = await tx
          .select({ id: adminApprovals.id })
          .from(adminApprovals)
          .where(
            and(
              open,
              notInArray(
                adminApprovals.id,
                locked.map(({ id }) => id)
              )
            )
          )
          .limit(1);
        if (left === undefined) break;
        await tx.execute(sql`rollback to savepoint open_approvals`);
        await tx
          .select({ id: adminApprovals.id })
          .from(adminApprovals)
          .where(approvalRow(realmId, left.id))
          .for('update');
        await tx.execute(sql`rollback to savepoint open_approvals`);
      }
      await tx.execute(sql`release savepoint open_approvals`);
    },

    async expireLapsed(now, limit) {
      // The rows are claimed with SKIP LOCKED: one an operation's transaction
      // holds may yet be consumed, if it is unexpired by the time that
      // transaction checks it, and is left for the next call. A claimed row
      // is held until the update, so no writer moves it in between; and every
      // writer's own condition refuses an expired approval anyway.
      const lapsed = defaultDb
        .select({ id: adminApprovals.id })
        .from(adminApprovals)
        .where(
          and(
            inArray(adminApprovals.status, [...ADMIN_APPROVAL_OPEN_STATUSES]),
            lte(adminApprovals.expiresAt, checkedAt(now))
          )
        )
        .orderBy(adminApprovals.expiresAt)
        .limit(limit)
        .for('update', { skipLocked: true });
      const marked = await defaultDb
        .update(adminApprovals)
        .set({ status: 'expired', nonce: retiredNonce })
        .where(
          and(
            inArray(adminApprovals.id, lapsed),
            inArray(adminApprovals.status, [...ADMIN_APPROVAL_OPEN_STATUSES])
          )
        )
        .returning({ id: adminApprovals.id });
      return marked.length;
    },

    async deleteClosed(expiredBefore, limit) {
      // Claimed with SKIP LOCKED, so the purge never waits on a row the
      // deletion of its realm or its requester holds, and cannot deadlock
      // with it. The claim is a CTE, which Postgres runs once: as a subquery
      // of the DELETE it could run again and take more than `limit`.
      const doomed = defaultDb.$with('doomed').as(
        defaultDb
          .select({ id: adminApprovals.id })
          .from(adminApprovals)
          .where(
            and(
              inArray(adminApprovals.status, [
                ...ADMIN_APPROVAL_CLOSED_STATUSES,
              ]),
              lt(adminApprovals.expiresAt, expiredBefore)
            )
          )
          .orderBy(adminApprovals.expiresAt)
          .limit(limit)
          .for('update', { skipLocked: true })
      );
      const deleted = await defaultDb
        .with(doomed)
        .delete(adminApprovals)
        .where(
          inArray(
            adminApprovals.id,
            defaultDb.select({ id: doomed.id }).from(doomed)
          )
        )
        .returning({ id: adminApprovals.id });
      return deleted.length;
    },
  };
}
