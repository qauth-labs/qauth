import { relations, sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  index,
  integer,
  pgTable,
  uniqueIndex,
  uuid,
  varchar,
} from 'drizzle-orm/pg-core';

import { realms } from './core';
import { groups } from './roles';
import { EPOCH_MS_NOW } from './sql-helpers';
import {
  REQUIRED_ACTION_REQUESTER_TYPES,
  type RequiredActionRequesterType,
  USER_REQUIRED_ACTIONS,
  type UserRequiredAction,
} from './user-required-actions';

/**
 * Where a bulk required-action job stands (`required_action_jobs.state`,
 * #700):
 *
 * - `running` — members are still being read, one batch at a time;
 * - `completed` — every member was read once, and the counts are final;
 * - `failed` — a batch failed and the job stopped where its cursor stands.
 *   Running the same request again starts a new job, which adds only what
 *   is missing.
 */
export const REQUIRED_ACTION_JOB_STATES = [
  'running',
  'completed',
  'failed',
] as const;

export type RequiredActionJobState =
  (typeof REQUIRED_ACTION_JOB_STATES)[number];

const inList = (values: readonly string[]) =>
  sql.raw(values.map((value) => `'${value}'`).join(', '));

/**
 * An admin's request that every member of a group take a required action at
 * the next sign-in (ADR-020 §3, issue #700), run as a job: the admin API
 * writes the row and answers at once, and the members are read in batches
 * after the call, by user id, each batch in its own transaction that adds the
 * missing `user_required_actions` rows and moves the counts and the cursor.
 * The job is idempotent: a member who already owes the action is counted,
 * never written twice (the unique index on `user_required_actions`), so the
 * same request run again adds only what is missing.
 *
 * At most one job runs per group and action
 * (`idx_required_action_jobs_running_unique`): a request made while one runs
 * answers that job. A job whose batches stopped, because its process ended,
 * is taken over by the next such request, from its cursor.
 *
 * The group must belong to `realm_id` (`required_action_jobs_group_realm_fk`);
 * deleting the group or the realm deletes its jobs. A job counts every
 * member it reads: `added` written, `already_pending` owed already, and
 * `skipped` a member no admin asks an action of (a service account's
 * account, or one that holds an admin grant).
 */
export const requiredActionJobs = pgTable(
  'required_action_jobs',
  {
    id: uuid('id')
      .primaryKey()
      .default(sql`uuidv7()`),
    realmId: uuid('realm_id')
      .notNull()
      .references(() => realms.id, { onDelete: 'cascade' }),
    /** The group whose members the job reads. Must belong to `realm_id`. */
    groupId: uuid('group_id').notNull(),
    /** The action every member must take. */
    action: varchar('action', { length: 32 })
      .$type<UserRequiredAction>()
      .notNull(),
    /** The kind of the admin who asked: `user` or `client`. */
    requestedByType: varchar('requested_by_type', { length: 8 })
      .$type<RequiredActionRequesterType>()
      .notNull(),
    /** The admin who asked: its account's id, or its service account's `client_id`. */
    requestedById: varchar('requested_by_id', { length: 255 }).notNull(),
    state: varchar('state', { length: 16 })
      .$type<RequiredActionJobState>()
      .notNull()
      .default('running'),
    /** The group's members when the job started; the members read once it completed. */
    total: integer('total').notNull(),
    /** The members read so far. */
    processed: integer('processed').notNull().default(0),
    /** The members the job wrote the action for. */
    added: integer('added').notNull().default(0),
    /** The members who owed the action already. */
    alreadyPending: integer('already_pending').notNull().default(0),
    /** The members no admin asks an action of: a service account's, an admin's. */
    skipped: integer('skipped').notNull().default(0),
    /** The last member read, by user id: the next batch starts after it. */
    cursor: uuid('cursor'),
    /** When the job was asked for, in epoch ms. */
    createdAt: bigint('created_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    /** When a batch last moved the job, or a request took it over, in epoch ms. */
    updatedAt: bigint('updated_at', { mode: 'number' })
      .notNull()
      .default(EPOCH_MS_NOW),
    /** When the job completed or failed, in epoch ms. */
    finishedAt: bigint('finished_at', { mode: 'number' }),
  },
  (t) => [
    foreignKey({
      columns: [t.groupId, t.realmId],
      foreignColumns: [groups.id, groups.realmId],
      name: 'required_action_jobs_group_realm_fk',
    }).onDelete('cascade'),
    // One running job per group and action.
    uniqueIndex('idx_required_action_jobs_running_unique')
      .on(t.groupId, t.action)
      .where(sql`${t.state} = 'running'`),
    // Serves the group foreign key's cascade.
    index('idx_required_action_jobs_group').on(t.groupId, t.realmId),
    // Serves the realm foreign key's cascade.
    index('idx_required_action_jobs_realm_id').on(t.realmId),
    check(
      'required_action_jobs_action_known',
      sql`${t.action} in (${inList(USER_REQUIRED_ACTIONS)})`
    ),
    check(
      'required_action_jobs_requester_known',
      sql`${t.requestedByType} in (${inList(REQUIRED_ACTION_REQUESTER_TYPES)})`
    ),
    check(
      'required_action_jobs_state_known',
      sql`${t.state} in (${inList(REQUIRED_ACTION_JOB_STATES)})`
    ),
    check(
      'required_action_jobs_counts',
      sql`${t.total} >= 0 and ${t.processed} >= 0 and ${t.added} >= 0 and ${t.alreadyPending} >= 0 and ${t.skipped} >= 0 and ${t.added} + ${t.alreadyPending} + ${t.skipped} = ${t.processed}`
    ),
  ]
);

export const requiredActionJobsRelations = relations(
  requiredActionJobs,
  ({ one }) => ({
    realm: one(realms, {
      fields: [requiredActionJobs.realmId],
      references: [realms.id],
    }),
    group: one(groups, {
      fields: [requiredActionJobs.groupId],
      references: [groups.id],
    }),
  })
);
