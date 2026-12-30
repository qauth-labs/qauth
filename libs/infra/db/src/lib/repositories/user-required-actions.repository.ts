import { NotFoundError } from '@qauth-labs/shared-errors';
import {
  and,
  asc,
  eq,
  gt,
  gte,
  isNull,
  lte,
  not,
  type SQL,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import { adminGrants } from '../schema/admin-grants';
import { users } from '../schema/core';
import {
  requiredActionJobs,
  type RequiredActionJobState,
} from '../schema/required-action-jobs';
import { groupMembers } from '../schema/roles';
import { serviceAccounts } from '../schema/service-accounts';
import {
  type RequiredActionRequesterType,
  type UserRequiredAction,
  userRequiredActions,
  type UserRequiredActionSource,
} from '../schema/user-required-actions';

/**
 * The actions users must take at their next sign-in (`user_required_actions`,
 * issue #635). The admin API and the account console's "this wasn't me" add
 * them; the sign-in engine reads a user's pending actions and removes each
 * once it is done. An admin's request for every member of a group is a job
 * (`required_action_jobs`, #700), whose batches this repository runs too.
 */

/** The admin who asked for a required action (#700), as an event names its actor. */
export interface RequiredActionRequester {
  /** `user` for a person's admin account, `client` for a service account. */
  readonly type: RequiredActionRequesterType;
  /** The account's id, or the service account's `client_id`. */
  readonly id: string;
}

/** What {@link UserRequiredActionsRepository.add} writes. */
export interface AddUserRequiredActionInput {
  /** The realm of the user. The user must belong to it. */
  readonly realmId: string;
  readonly userId: string;
  readonly action: UserRequiredAction;
  /** Who asked for the action. */
  readonly source: UserRequiredActionSource;
  /** The admin who asked for it, when one did (#700). */
  readonly requestedBy?: RequiredActionRequester;
}

/** One action a user still owes. */
export interface PendingUserRequiredAction {
  /** The row's id: a list pages by it (#700). */
  readonly id: string;
  readonly action: UserRequiredAction;
  /** Who asked for it first, or `user_report` once the person reported it too. */
  readonly source: UserRequiredActionSource;
  /**
   * The admin who asked for it first (#700); `null` when no admin did, or
   * when a release before #700 wrote the row.
   */
  readonly requestedBy: RequiredActionRequester | null;
  /** When it was first asked for, in epoch ms. */
  readonly createdAt: number;
}

/** What {@link UserRequiredActionsRepository.startJob} writes. */
export interface StartRequiredActionJobInput {
  readonly realmId: string;
  /** The group whose members must take the action. It must belong to the realm. */
  readonly groupId: string;
  readonly action: UserRequiredAction;
  readonly requestedBy: RequiredActionRequester;
  /** The group's members as the job starts. */
  readonly total: number;
}

/** A bulk job (#700): an admin's request that every member of a group take an action. */
export interface RequiredActionJob {
  readonly id: string;
  readonly realmId: string;
  readonly groupId: string;
  readonly action: UserRequiredAction;
  readonly requestedBy: RequiredActionRequester;
  readonly state: RequiredActionJobState;
  /** The members as the job started; the members read, once it completed. */
  readonly total: number;
  /** The members read so far. */
  readonly processed: number;
  /** The members it wrote the action for. */
  readonly added: number;
  /** The members who owed it already. */
  readonly alreadyPending: number;
  /** The members no admin asks an action of: a service account's account, or an admin's. */
  readonly skipped: number;
  /** When it was asked for, in epoch ms. */
  readonly createdAt: number;
  /** When a batch last moved it, or a request took it over, in epoch ms. */
  readonly updatedAt: number;
  /** When it completed or failed, in epoch ms; `null` while it runs. */
  readonly finishedAt: number | null;
}

/** The required-actions repository (#635). */
export interface UserRequiredActionsRepository {
  /**
   * Require `action` of the user. A user who already owes it keeps the row,
   * with its first `requestedBy` and `createdAt`. Its `source` stays too,
   * but for the person's own report (`user_report`) of what an admin asked
   * for: the row then reads `user_report`, which no admin clears.
   *
   * @returns `true` when a row was written, `false` when the user already
   *   owed the action.
   * @throws NotFoundError when the realm has no such user, so no caller can
   *   attach an action to another realm's user.
   */
  add(input: AddUserRequiredActionInput, tx?: DbClient): Promise<boolean>;
  /** The actions the user of the realm still owes, oldest first. */
  listForUser(
    realmId: string,
    userId: string,
    tx?: DbClient
  ): Promise<PendingUserRequiredAction[]>;
  /**
   * Delete the user's row for `action`, once they have done it. With
   * `source`, only a row that has it when it is deleted.
   *
   * @returns whether a row was deleted.
   */
  remove(
    realmId: string,
    userId: string,
    action: UserRequiredAction,
    tx?: DbClient,
    source?: UserRequiredActionSource
  ): Promise<boolean>;
  /**
   * Write a running job for the group of the realm (#700), with its members'
   * count. At most one job runs per group and action: the caller reads
   * {@link findRunningJob} first, under the group's lock.
   */
  startJob(
    input: StartRequiredActionJobInput,
    tx?: DbClient
  ): Promise<RequiredActionJob>;
  /** The job of the realm's group, or `undefined`: another realm's or another group's is none. */
  findJob(
    realmId: string,
    groupId: string,
    jobId: string,
    tx?: DbClient
  ): Promise<RequiredActionJob | undefined>;
  /** The job that runs for the group and action, or `undefined`. */
  findRunningJob(
    realmId: string,
    groupId: string,
    action: UserRequiredAction,
    tx?: DbClient
  ): Promise<RequiredActionJob | undefined>;
  /**
   * Take over a running job that no batch moved for `idleMs`, by the
   * database's clock: its `updated_at` moves to now, so it reads as moving
   * again, and the caller runs its batches from its cursor.
   *
   * @returns the job, or `undefined` when it no longer runs or still moves.
   */
  takeOverJob(
    realmId: string,
    jobId: string,
    idleMs: number,
    tx?: DbClient
  ): Promise<RequiredActionJob | undefined>;
  /**
   * Run one batch of a running job in one transaction of its own: lock the
   * job, read up to `batchSize` of its group's members after its cursor, by
   * user id, write the action for each who owes it not yet and is no service
   * account's or admin's, and move the counts and the cursor. Behind the
   * cursor it reads the members who joined since the job started, whose ids
   * may come before it (#1341); a batch that reads fewer than `batchSize` in
   * all completes the job.
   *
   * @returns the job as the batch left it, or `undefined` when it no longer
   *   runs: completed, failed, or deleted with its group.
   */
  runJobBatch(
    realmId: string,
    jobId: string,
    batchSize: number
  ): Promise<RequiredActionJob | undefined>;
  /** Mark a running job failed, where its cursor stands. */
  failJob(realmId: string, jobId: string): Promise<void>;
}

const NOW_MS = sql<number>`(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::bigint`;

/** The columns of a job, as {@link RequiredActionJob} names them. */
const JOB_COLUMNS = {
  id: requiredActionJobs.id,
  realmId: requiredActionJobs.realmId,
  groupId: requiredActionJobs.groupId,
  action: requiredActionJobs.action,
  requestedByType: requiredActionJobs.requestedByType,
  requestedById: requiredActionJobs.requestedById,
  state: requiredActionJobs.state,
  total: requiredActionJobs.total,
  processed: requiredActionJobs.processed,
  added: requiredActionJobs.added,
  alreadyPending: requiredActionJobs.alreadyPending,
  skipped: requiredActionJobs.skipped,
  createdAt: requiredActionJobs.createdAt,
  updatedAt: requiredActionJobs.updatedAt,
  finishedAt: requiredActionJobs.finishedAt,
} as const;

/** A job's row, as {@link JOB_COLUMNS} reads it. */
type JobRow = Omit<typeof requiredActionJobs.$inferSelect, 'cursor'>;

function jobOf(row: JobRow): RequiredActionJob {
  const { requestedByType, requestedById, ...rest } = row;
  return { ...rest, requestedBy: { type: requestedByType, id: requestedById } };
}

/**
 * Whether the member is no one an admin asks an action of: a service
 * account's account, marked or bound (#522), or one that holds an admin grant
 * not revoked, whose credentials change under the two-admin rule (#521).
 */
const EXCLUDED_MEMBER: SQL<boolean> = sql<boolean>`(${users.isServiceAccount} or exists (select 1 from ${serviceAccounts} where ${serviceAccounts.userId} = ${users.id}) or exists (select 1 from ${adminGrants} where ${adminGrants.userId} = ${users.id} and ${adminGrants.revokedAt} is null))`;

/**
 * How long before a job started a member may have been added and still count
 * as one who joined since: `added_at` is the start of the transaction that
 * added them, and an import commits its accounts a batch at a time.
 */
const JOINED_MARGIN_MS = 60_000;

/**
 * Factory for the required-actions repository (#635).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createUserRequiredActionsRepository(
  defaultDb: DbClient
): UserRequiredActionsRepository {
  return {
    async add({ realmId, userId, action, source, requestedBy }, tx) {
      const invoker = tx ?? defaultDb;
      // The row's foreign key on (user_id, realm_id) refuses another realm's
      // user too, but as an error that aborts the caller's transaction; this
      // read answers it as an unknown user instead.
      const [user] = await invoker
        .select({ id: users.id })
        .from(users)
        .where(and(eq(users.realmId, realmId), eq(users.id, userId)))
        .limit(1);
      if (user === undefined) throw new NotFoundError('User', userId);
      const written = await invoker
        .insert(userRequiredActions)
        .values({
          realmId,
          userId,
          action,
          source,
          requestedByType: requestedBy?.type ?? null,
          requestedById: requestedBy?.id ?? null,
        })
        .onConflictDoNothing({
          target: [userRequiredActions.userId, userRequiredActions.action],
        })
        .returning({ id: userRequiredActions.id });
      if (written.length > 0) return true;
      if (source === 'user_report') {
        // Written again, not updated: no role holds UPDATE on the table. An
        // insert of the same action waits for the deletion to commit, so none
        // comes in between.
        return invoker.transaction(async (own) => {
          const [asked] = await own
            .delete(userRequiredActions)
            .where(
              and(
                eq(userRequiredActions.realmId, realmId),
                eq(userRequiredActions.userId, userId),
                eq(userRequiredActions.action, action),
                eq(userRequiredActions.source, 'admin')
              )
            )
            .returning();
          if (asked !== undefined) {
            await own.insert(userRequiredActions).values({ ...asked, source });
            return false;
          }
          // Reported already, or cleared since the insert above met it.
          const again = await own
            .insert(userRequiredActions)
            .values({ realmId, userId, action, source })
            .onConflictDoNothing({
              target: [userRequiredActions.userId, userRequiredActions.action],
            })
            .returning({ id: userRequiredActions.id });
          return again.length > 0;
        });
      }
      return false;
    },

    async listForUser(realmId, userId, tx) {
      const rows = await (tx ?? defaultDb)
        .select({
          id: userRequiredActions.id,
          action: userRequiredActions.action,
          source: userRequiredActions.source,
          requestedByType: userRequiredActions.requestedByType,
          requestedById: userRequiredActions.requestedById,
          createdAt: userRequiredActions.createdAt,
        })
        .from(userRequiredActions)
        .where(
          and(
            eq(userRequiredActions.realmId, realmId),
            eq(userRequiredActions.userId, userId)
          )
        )
        .orderBy(
          asc(userRequiredActions.createdAt),
          asc(userRequiredActions.id)
        );
      return rows.map(({ requestedByType, requestedById, ...row }) => ({
        ...row,
        requestedBy:
          requestedByType === null || requestedById === null
            ? null
            : { type: requestedByType, id: requestedById },
      }));
    },

    async remove(realmId, userId, action, tx, source) {
      const deleted = await (tx ?? defaultDb)
        .delete(userRequiredActions)
        .where(
          and(
            eq(userRequiredActions.realmId, realmId),
            eq(userRequiredActions.userId, userId),
            eq(userRequiredActions.action, action),
            source === undefined
              ? undefined
              : eq(userRequiredActions.source, source)
          )
        )
        .returning({ id: userRequiredActions.id });
      return deleted.length > 0;
    },

    async startJob({ realmId, groupId, action, requestedBy, total }, tx) {
      const [row] = await (tx ?? defaultDb)
        .insert(requiredActionJobs)
        .values({
          realmId,
          groupId,
          action,
          requestedByType: requestedBy.type,
          requestedById: requestedBy.id,
          total,
          // The millisecond clock of every later write of the job. The columns'
          // default is rounded to the second, up to half a second ahead: an
          // idle check would find a job just started not yet started.
          createdAt: NOW_MS,
          updatedAt: NOW_MS,
        })
        .returning(JOB_COLUMNS);
      if (row === undefined) throw new Error('The job was not written');
      return jobOf(row);
    },

    async findJob(realmId, groupId, jobId, tx) {
      const [row] = await (tx ?? defaultDb)
        .select(JOB_COLUMNS)
        .from(requiredActionJobs)
        .where(
          and(
            eq(requiredActionJobs.realmId, realmId),
            eq(requiredActionJobs.groupId, groupId),
            eq(requiredActionJobs.id, jobId)
          )
        )
        .limit(1);
      return row === undefined ? undefined : jobOf(row);
    },

    async findRunningJob(realmId, groupId, action, tx) {
      const [row] = await (tx ?? defaultDb)
        .select(JOB_COLUMNS)
        .from(requiredActionJobs)
        .where(
          and(
            eq(requiredActionJobs.realmId, realmId),
            eq(requiredActionJobs.groupId, groupId),
            eq(requiredActionJobs.action, action),
            eq(requiredActionJobs.state, 'running')
          )
        )
        .limit(1);
      return row === undefined ? undefined : jobOf(row);
    },

    async takeOverJob(realmId, jobId, idleMs, tx) {
      const [row] = await (tx ?? defaultDb)
        .update(requiredActionJobs)
        .set({ updatedAt: NOW_MS })
        .where(
          and(
            eq(requiredActionJobs.realmId, realmId),
            eq(requiredActionJobs.id, jobId),
            eq(requiredActionJobs.state, 'running'),
            lte(
              requiredActionJobs.updatedAt,
              sql`${NOW_MS} - ${Math.max(0, Math.trunc(idleMs))}`
            )
          )
        )
        .returning(JOB_COLUMNS);
      return row === undefined ? undefined : jobOf(row);
    },

    async runJobBatch(realmId, jobId, batchSize) {
      if (!Number.isInteger(batchSize) || batchSize < 1) {
        throw new RangeError('A batch reads at least one member');
      }
      return defaultDb.transaction(async (tx) => {
        // Locked: two runners of one job (a request that took it over while
        // its first runner still ran) read its cursor one after the other.
        const [job] = await tx
          .select({ ...JOB_COLUMNS, cursor: requiredActionJobs.cursor })
          .from(requiredActionJobs)
          .where(
            and(
              eq(requiredActionJobs.realmId, realmId),
              eq(requiredActionJobs.id, jobId),
              eq(requiredActionJobs.state, 'running')
            )
          )
          .for('update');
        if (job === undefined) return undefined;
        const isAccount = and(
          eq(users.id, groupMembers.userId),
          eq(users.realmId, groupMembers.realmId)
        );
        // By user id, the group's primary key order. One who leaves before
        // their batch is not read.
        const ahead = await tx
          .select({ userId: groupMembers.userId, excluded: EXCLUDED_MEMBER })
          .from(groupMembers)
          .innerJoin(users, isAccount)
          .where(
            and(
              eq(groupMembers.realmId, realmId),
              eq(groupMembers.groupId, job.groupId),
              job.cursor === null
                ? undefined
                : gt(groupMembers.userId, job.cursor)
            )
          )
          .orderBy(asc(groupMembers.userId))
          .limit(batchSize);
        // Who joined since the job started may be behind the cursor: an id is
        // no time, since an imported account may keep one of any version
        // (#1341). Whoever owes the action already was read, or need not be.
        const behind =
          job.cursor === null || ahead.length === batchSize
            ? []
            : await tx
                .select({
                  userId: groupMembers.userId,
                  excluded: sql<boolean>`false`,
                })
                .from(groupMembers)
                .innerJoin(users, isAccount)
                .leftJoin(
                  userRequiredActions,
                  and(
                    eq(userRequiredActions.userId, groupMembers.userId),
                    eq(userRequiredActions.action, job.action)
                  )
                )
                .where(
                  and(
                    eq(groupMembers.realmId, realmId),
                    eq(groupMembers.groupId, job.groupId),
                    lte(groupMembers.userId, job.cursor),
                    gte(groupMembers.addedAt, job.createdAt - JOINED_MARGIN_MS),
                    isNull(userRequiredActions.id),
                    not(EXCLUDED_MEMBER)
                  )
                )
                .orderBy(asc(groupMembers.userId))
                .limit(batchSize - ahead.length);
        const members = [...ahead, ...behind];
        const eligible = members.filter((member) => !member.excluded);
        const written =
          eligible.length === 0
            ? []
            : await tx
                .insert(userRequiredActions)
                .values(
                  eligible.map(({ userId }) => ({
                    realmId,
                    userId,
                    action: job.action,
                    source: 'admin' as const,
                    requestedByType: job.requestedByType,
                    requestedById: job.requestedById,
                  }))
                )
                .onConflictDoNothing({
                  target: [
                    userRequiredActions.userId,
                    userRequiredActions.action,
                  ],
                })
                .returning({ userId: userRequiredActions.userId });
        const done = members.length < batchSize;
        const processed = job.processed + members.length;
        const [row] = await tx
          .update(requiredActionJobs)
          .set({
            processed,
            added: job.added + written.length,
            alreadyPending:
              job.alreadyPending + eligible.length - written.length,
            skipped: job.skipped + members.length - eligible.length,
            cursor: ahead.at(-1)?.userId ?? job.cursor,
            updatedAt: NOW_MS,
            ...(done
              ? {
                  state: 'completed' as const,
                  total: processed,
                  finishedAt: NOW_MS,
                }
              : {}),
          })
          .where(
            and(
              eq(requiredActionJobs.realmId, realmId),
              eq(requiredActionJobs.id, jobId)
            )
          )
          .returning(JOB_COLUMNS);
        return row === undefined ? undefined : jobOf(row);
      });
    },

    async failJob(realmId, jobId) {
      await defaultDb
        .update(requiredActionJobs)
        .set({ state: 'failed', updatedAt: NOW_MS, finishedAt: NOW_MS })
        .where(
          and(
            eq(requiredActionJobs.realmId, realmId),
            eq(requiredActionJobs.id, jobId),
            eq(requiredActionJobs.state, 'running')
          )
        );
    },
  };
}
