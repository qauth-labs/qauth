import { DAY_MS } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { defineJob, type JobDefinition } from './job-runner';

/** The job's name: its lock, its log lines and its metric label. */
export const APPROVAL_PURGE_JOB_NAME = 'approval-purge';

/** One hour. */
export const APPROVAL_PURGE_INTERVAL_MS = 60 * 60_000;

/** The most approvals one statement of a run deletes before the run looks again. */
export const APPROVAL_PURGE_BATCH = 500;

/**
 * How long a closed approval is kept after it expired, in days: a constant,
 * as the approval's own lifetime is. It is the fewest days a realm may keep
 * its admin events (`ADMIN_EVENT_RETENTION_MIN_DAYS`), since the row is a
 * record of administration too: the admin audit log keeps what was filed,
 * decided and run, but only the row holds `display`, what the approver was
 * shown, and with it what a request that never ran asked for in its body.
 *
 * It must stay longer than an act-chain token lives (ten minutes, #523): such
 * a token is accepted only while the approval it ran on is stored `consumed`.
 */
export const APPROVAL_RETENTION_DAYS = 90;

/** The repository the purge writes. */
export type ApprovalPurgeRepositories = Pick<
  FastifyInstance['repositories'],
  'adminApprovals'
>;

/** The role whose nodes run the purge: `admin`, beside the approval expiry job. */
export const APPROVAL_PURGE_ROLE = 'admin';

/**
 * Delete the closed approvals for security operations (consumed, cancelled,
 * denied or expired) that expired more than {@link APPROVAL_RETENTION_DAYS}
 * days ago (#903). An approval lives five minutes, so its expiry is at most
 * that long after the move that closed it.
 *
 * An approval that expired unused is closed by the `approval-expiry` job,
 * which overwrites its nonce. One that job has not reached yet is kept,
 * however old, and goes with the first run after it was closed.
 *
 * It works in batches and stops between batches when the run's signal aborts.
 * Repeating it deletes nothing new, so a run cut short is finished by the
 * next one.
 */
export function createApprovalPurgeJob(
  repositories: ApprovalPurgeRepositories
): JobDefinition {
  return defineJob({
    name: APPROVAL_PURGE_JOB_NAME,
    role: APPROVAL_PURGE_ROLE,
    intervalMs: APPROVAL_PURGE_INTERVAL_MS,
    async run({ signal, now, log }) {
      const expiredBefore = now() - APPROVAL_RETENTION_DAYS * DAY_MS;
      let deleted = 0;
      for (;;) {
        signal.throwIfAborted();
        const batch = await repositories.adminApprovals.deleteClosed(
          expiredBefore,
          APPROVAL_PURGE_BATCH
        );
        deleted += batch;
        if (batch < APPROVAL_PURGE_BATCH) break;
      }
      log.info({ deleted }, 'old approvals purged');
    },
  });
}
