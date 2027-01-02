import {
  and,
  eq,
  exists,
  inArray,
  type InferSelectModel,
  isNull,
  lt,
  lte,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import {
  ACCOUNT_APPROVAL_CLOSED_STATUSES,
  ACCOUNT_APPROVAL_OPEN_STATUSES,
  type AccountApprovalDisplay,
  accountApprovals,
} from '../schema/account-approvals';
import { userCredentials } from '../schema/identity';
import { returnedRow } from './returned-row';

/** A stored approval of an account operation (#1665). */
export type AccountApproval = InferSelectModel<typeof accountApprovals>;

/** An approval as the approval page reads it: without its nonce, which the page never needs. */
export type AccountApprovalForPage = Pick<
  AccountApproval,
  | 'id'
  | 'realmId'
  | 'userId'
  | 'operationId'
  | 'display'
  | 'opHash'
  | 'status'
  | 'createdAt'
  | 'expiresAt'
>;

/** A new approval, as the account API files it. */
export interface NewAccountApproval {
  readonly realmId: string;
  readonly userId: string;
  readonly operationId: string;
  readonly display: AccountApprovalDisplay;
  /** SHA-256 of the canonical request with `nonce`; the request is bound only through it. */
  readonly opHash: Buffer;
  readonly nonce: Buffer;
  /** Epoch milliseconds. */
  readonly createdAt: number;
  /** Epoch milliseconds, after `createdAt`. */
  readonly expiresAt: number;
}

/** One approval of one person: every read and write of one names all three. */
export interface AccountApprovalKey {
  readonly realmId: string;
  /** Another person's approval is found as little as one that does not exist. */
  readonly userId: string;
  readonly id: string;
}

/**
 * A person's approvals of their own account operations (ADR-019 Decision 7,
 * #1665). Every write takes the approval's row lock, then makes one conditional
 * `UPDATE … RETURNING` that names the state it moves from: it returns the row
 * it changed, or `undefined` when the approval is not in that state any more,
 * has expired, or is not the one named. So two writers that race cannot both
 * move one approval, and a write that rolls back moves nothing.
 *
 * The expiry is checked once the row is held, at the later of the caller's
 * `now` and the database's clock. A move that closes an approval overwrites its
 * nonce in the same `UPDATE`, so its `op_hash` can no longer be tested against a
 * guessed request.
 */
export interface AccountApprovalsRepository {
  /** File an approval, `pending`. */
  create(approval: NewAccountApproval, tx?: DbClient): Promise<AccountApproval>;

  /** The person's approval with this id; `undefined` for any other, or an id that is not a UUID. */
  findOwned(
    key: AccountApprovalKey,
    tx?: DbClient
  ): Promise<AccountApproval | undefined>;

  /** Withdraw an open, unexpired approval of the person: `withdrawn`. */
  withdraw(
    key: AccountApprovalKey,
    now: number,
    tx?: DbClient
  ): Promise<AccountApproval | undefined>;

  /**
   * Use an `approved`, unexpired approval for the request whose `op_hash`,
   * computed with the approval's nonce, is `opHash`: it becomes `used`. Run it in
   * the transaction of the operation, so the operation's rollback takes the use
   * back with it.
   *
   * It counts only while the passkey that approved it is registered to the person
   * and not disabled, as an admin's approval does (`anApproverWithdrew`): removing a
   * stolen passkey takes back what it approved. The caller holds the person's
   * account lock, which a removal takes too.
   */
  use(
    key: AccountApprovalKey,
    change: { readonly opHash: Buffer; readonly now: number },
    tx: DbClient
  ): Promise<AccountApproval | undefined>;

  /**
   * {@link findOwned} for the approval page, through migration 0159's function:
   * the web role holds no grant on the table.
   */
  findForPage(
    key: AccountApprovalKey,
    tx?: DbClient
  ): Promise<AccountApprovalForPage | undefined>;

  /**
   * Approve a `pending`, unexpired approval with the person's passkey
   * `credentialId` (its WebAuthn credential id), through migration 0159's
   * function. `undefined` too when the passkey is no longer one the person can
   * approve with: removed, disabled, or still in its waiting time.
   */
  approve(
    key: AccountApprovalKey,
    change: { readonly credentialId: string; readonly now: number },
    tx?: DbClient
  ): Promise<AccountApprovalForPage | undefined>;

  /** Decline a `pending`, unexpired approval for good, through migration 0159's function. */
  decline(
    key: AccountApprovalKey,
    now: number,
    tx?: DbClient
  ): Promise<AccountApprovalForPage | undefined>;

  /**
   * Mark `expired`, with a fresh random nonce, at most `limit` open approvals of
   * any realm that expired by `now`. One another transaction holds is skipped,
   * and found again by the next call.
   *
   * @returns how many it marked
   */
  expireLapsed(now: number, limit: number): Promise<number>;

  /**
   * Delete at most `limit` closed approvals of any realm whose `expires_at` is
   * before `expiredBefore`, the earliest first. An open one is never deleted:
   * {@link expireLapsed} closes it first.
   *
   * @returns how many it deleted
   */
  deleteClosed(expiredBefore: number, limit: number): Promise<number>;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id Postgres would refuse with an error (22P02) before it reaches it. */
const isKey = ({ realmId, userId, id }: AccountApprovalKey): boolean =>
  [realmId, userId, id].every(
    (value) => typeof value === 'string' && UUID_PATTERN.test(value)
  );

/** The row of one approval of the person. */
const ownRow = ({ realmId, userId, id }: AccountApprovalKey) =>
  and(
    eq(accountApprovals.realmId, realmId),
    eq(accountApprovals.userId, userId),
    eq(accountApprovals.id, id)
  );

/**
 * The time a write checks the expiry at: the later of the caller's `now`, which
 * it sampled before the write may have waited on the row, and the database's
 * clock as the check runs.
 */
const checkedAt = (now: number) =>
  sql`greatest(${now}::bigint, floor(extract(epoch from clock_timestamp()) * 1000)::bigint)`;

/** 32 random bytes, a fresh value on each row an `UPDATE` sets it on: the nonce of a closed approval. */
const retiredNonce = sql`sha256(convert_to(gen_random_uuid()::text || gen_random_uuid()::text, 'UTF8'))`;

/** A row of migration 0159's functions, as Postgres returns it. */
type PageRow = {
  id: string;
  realm_id: string;
  user_id: string;
  operation_id: string;
  display: AccountApprovalDisplay;
  op_hash: Buffer;
  status: AccountApproval['status'];
  created_at: number | string;
  expires_at: number | string;
};

/** The approval one of migration 0159's functions returned, or `undefined` for no row. */
function approvalOfPageRows(
  rows: readonly PageRow[]
): AccountApprovalForPage | undefined {
  const [row] = rows;
  if (row === undefined) return undefined;
  return {
    id: row.id,
    realmId: row.realm_id,
    userId: row.user_id,
    operationId: row.operation_id,
    display: row.display,
    opHash: row.op_hash,
    status: row.status,
    createdAt: Number(row.created_at),
    expiresAt: Number(row.expires_at),
  };
}

/**
 * Factory for the account approvals repository (#1665).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createAccountApprovalsRepository(
  defaultDb: DbClient
): AccountApprovalsRepository {
  /**
   * Run `write` once its transaction holds the approval's row. PostgreSQL
   * evaluates an `UPDATE`'s condition before it waits on a row, and again only
   * when the holder commits: with the lock taken first, the expiry is checked
   * after the wait whatever the holder did.
   */
  function onHeldRow(
    key: AccountApprovalKey,
    tx: DbClient | undefined,
    write: (invoker: DbClient) => Promise<AccountApproval | undefined>
  ): Promise<AccountApproval | undefined> {
    const run = async (invoker: DbClient) => {
      const [held] = await invoker
        .select({ id: accountApprovals.id })
        .from(accountApprovals)
        .where(ownRow(key))
        .for('no key update');
      return held === undefined ? undefined : write(invoker);
    };
    return tx ? run(tx) : defaultDb.transaction((innerTx) => run(innerTx));
  }

  return {
    async create(approval, tx) {
      const rows = await (tx ?? defaultDb)
        .insert(accountApprovals)
        // Named one by one: its id, its status and what follows are the table's.
        .values({
          realmId: approval.realmId,
          userId: approval.userId,
          operationId: approval.operationId,
          display: approval.display,
          opHash: approval.opHash,
          nonce: approval.nonce,
          createdAt: approval.createdAt,
          expiresAt: approval.expiresAt,
        })
        .returning();
      return returnedRow(rows, 'accountApprovals.create');
    },

    async findOwned(key, tx) {
      if (!isKey(key)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(accountApprovals)
        .where(ownRow(key))
        .limit(1);
      return row;
    },

    async withdraw(key, now, tx) {
      if (!isKey(key)) return undefined;
      return onHeldRow(key, tx, async (invoker) => {
        const [row] = await invoker
          .update(accountApprovals)
          .set({ status: 'withdrawn', nonce: retiredNonce })
          .where(
            and(
              ownRow(key),
              inArray(accountApprovals.status, [
                ...ACCOUNT_APPROVAL_OPEN_STATUSES,
              ]),
              sql`${accountApprovals.expiresAt} > ${checkedAt(now)}`
            )
          )
          .returning();
        return row;
      });
    },

    async use(key, { opHash, now }, tx) {
      if (!isKey(key)) return undefined;
      return onHeldRow(key, tx, async (invoker) => {
        const [row] = await invoker
          .update(accountApprovals)
          .set({ status: 'used', usedAt: now, nonce: retiredNonce })
          .where(
            and(
              ownRow(key),
              eq(accountApprovals.status, 'approved'),
              eq(accountApprovals.opHash, opHash),
              sql`${accountApprovals.expiresAt} > ${checkedAt(now)}`,
              exists(
                invoker
                  .select({ id: userCredentials.id })
                  .from(userCredentials)
                  .where(
                    and(
                      eq(userCredentials.realmId, key.realmId),
                      eq(userCredentials.userId, key.userId),
                      eq(userCredentials.providerType, 'webauthn'),
                      eq(
                        userCredentials.externalSub,
                        accountApprovals.credentialId
                      ),
                      isNull(userCredentials.disabledAt)
                    )
                  )
              )
            )
          )
          .returning();
        return row;
      });
    },

    async findForPage(key, tx) {
      if (!isKey(key)) return undefined;
      const { rows } = await (tx ?? defaultDb).execute<PageRow>(
        sql`select * from account_approval_for_person(${key.realmId}::uuid, ${key.userId}::uuid, ${key.id}::uuid)`
      );
      return approvalOfPageRows(rows);
    },

    async approve(key, { credentialId, now }, tx) {
      if (!isKey(key)) return undefined;
      const { rows } = await (tx ?? defaultDb).execute<PageRow>(
        sql`select * from account_approval_approve(${key.realmId}::uuid, ${key.userId}::uuid, ${key.id}::uuid, ${credentialId}, ${now}::bigint)`
      );
      return approvalOfPageRows(rows);
    },

    async decline(key, now, tx) {
      if (!isKey(key)) return undefined;
      const { rows } = await (tx ?? defaultDb).execute<PageRow>(
        sql`select * from account_approval_decline(${key.realmId}::uuid, ${key.userId}::uuid, ${key.id}::uuid, ${now}::bigint)`
      );
      return approvalOfPageRows(rows);
    },

    async expireLapsed(now, limit) {
      // Claimed with SKIP LOCKED: one an operation's transaction holds may yet
      // be used, if it is unexpired by the time that transaction checks it.
      const lapsed = defaultDb
        .select({ id: accountApprovals.id })
        .from(accountApprovals)
        .where(
          and(
            inArray(accountApprovals.status, [
              ...ACCOUNT_APPROVAL_OPEN_STATUSES,
            ]),
            lte(accountApprovals.expiresAt, checkedAt(now))
          )
        )
        .orderBy(accountApprovals.expiresAt)
        .limit(limit)
        .for('update', { skipLocked: true });
      const marked = await defaultDb
        .update(accountApprovals)
        .set({ status: 'expired', nonce: retiredNonce })
        .where(
          and(
            inArray(accountApprovals.id, lapsed),
            inArray(accountApprovals.status, [
              ...ACCOUNT_APPROVAL_OPEN_STATUSES,
            ])
          )
        )
        .returning({ id: accountApprovals.id });
      return marked.length;
    },

    async deleteClosed(expiredBefore, limit) {
      // The claim is a CTE, which Postgres runs once: as a subquery of the
      // DELETE it could run again and take more than `limit`.
      const doomed = defaultDb.$with('doomed').as(
        defaultDb
          .select({ id: accountApprovals.id })
          .from(accountApprovals)
          .where(
            and(
              inArray(accountApprovals.status, [
                ...ACCOUNT_APPROVAL_CLOSED_STATUSES,
              ]),
              lt(accountApprovals.expiresAt, expiredBefore)
            )
          )
          .orderBy(accountApprovals.expiresAt)
          .limit(limit)
          .for('update', { skipLocked: true })
      );
      const deleted = await defaultDb
        .with(doomed)
        .delete(accountApprovals)
        .where(
          inArray(
            accountApprovals.id,
            defaultDb.select({ id: doomed.id }).from(doomed)
          )
        )
        .returning({ id: accountApprovals.id });
      return deleted.length;
    },
  };
}
