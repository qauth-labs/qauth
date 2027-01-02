import { DAY_MS } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { defineJob, type JobDefinition } from './job-runner';

/** The job's name: its lock, its log lines and its metric label. */
export const ACCOUNT_APPROVAL_SWEEP_JOB_NAME = 'account-approval-sweep';

/**
 * How often the sweep runs: every minute. An approval is refused the moment it
 * expires, whatever the sweep does; what waits for it is the nonce.
 */
export const ACCOUNT_APPROVAL_SWEEP_INTERVAL_MS = 60_000;

/** The most approvals one statement of a run changes before the run looks again. */
export const ACCOUNT_APPROVAL_SWEEP_BATCH = 500;

/**
 * How long a closed approval is kept after it expired, in days: a constant, as
 * its lifetime is. The row alone says what the person was shown, so it stays long
 * enough to answer "what did I approve?", and no longer: it is their own data, and
 * the events of the account keep that an operation was approved and ran.
 */
export const ACCOUNT_APPROVAL_RETENTION_DAYS = 30;

/** The role whose nodes run the sweep: `api`, which files, reads and uses these approvals. */
export const ACCOUNT_APPROVAL_SWEEP_ROLE = 'api';

/**
 * Close the account approvals that expired unused, and delete the closed ones
 * past their retention (#1665). A stored nonce lets a guessed request be tested
 * against the approval's hash, and a request may hold a key; so each move that
 * closes an approval overwrites it, and this does the same for one whose time ran
 * out.
 *
 * It works in batches and stops between two when the run's signal aborts.
 * Repeating it changes nothing twice, so the next run finishes one that was cut
 * short.
 */
export function createAccountApprovalSweepJob(
  repositories: Pick<FastifyInstance['repositories'], 'accountApprovals'>
): JobDefinition {
  return defineJob({
    name: ACCOUNT_APPROVAL_SWEEP_JOB_NAME,
    role: ACCOUNT_APPROVAL_SWEEP_ROLE,
    intervalMs: ACCOUNT_APPROVAL_SWEEP_INTERVAL_MS,
    async run({ signal, now, log }) {
      /** Run `statement` until it changes less than a batch. */
      const drain = async (statement: () => Promise<number>) => {
        let changed = 0;
        for (;;) {
          signal.throwIfAborted();
          const batch = await statement();
          changed += batch;
          if (batch < ACCOUNT_APPROVAL_SWEEP_BATCH) return changed;
        }
      };
      const expired = await drain(() =>
        repositories.accountApprovals.expireLapsed(
          now(),
          ACCOUNT_APPROVAL_SWEEP_BATCH
        )
      );
      const expiredBefore = now() - ACCOUNT_APPROVAL_RETENTION_DAYS * DAY_MS;
      const deleted = await drain(() =>
        repositories.accountApprovals.deleteClosed(
          expiredBefore,
          ACCOUNT_APPROVAL_SWEEP_BATCH
        )
      );
      log.info({ expired, deleted }, 'account approvals swept');
    },
  });
}
