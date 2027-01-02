import { DAY_MS } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { defineJob, type JobDefinition } from './job-runner';

/** The job's name: its lock, its log lines and its metric label. */
export const AGENT_LEDGER_PURGE_JOB_NAME = 'agent-ledger-purge';

/** One hour. */
export const AGENT_LEDGER_PURGE_INTERVAL_MS = 60 * 60_000;

/** The role whose nodes run the job: `api`, whose token endpoint writes the ledger. */
export const AGENT_LEDGER_PURGE_ROLE = 'api';

/** `AGENT_LEDGER_RETENTION_DAYS`'s default. */
export const DEFAULT_AGENT_LEDGER_RETENTION_DAYS = 90;

/** The trees one batch of the purge of ended trees deletes at most. */
export const AGENT_LEDGER_PURGE_TREES = 100;

/** The rows one batch of every other purge deletes at most. */
export const AGENT_LEDGER_PURGE_ROWS = 1000;

/** The repositories the job deletes from. */
export type AgentLedgerPurgeRepositories = Pick<
  FastifyInstance['repositories'],
  'agentTokenLedger' | 'agentActions' | 'credentialVends'
>;

/**
 * Delete the agent token ledger past its retention (ADR-014 §2, #1672): first
 * the trees that ended, each whole, then the old rows of the trees that go on.
 * What such a tree still needs stays, however old: its root row, and every row
 * an unexpired one descends from. A refresh family can live longer than the
 * retention, so without the second purge its old rows would never go. Last go the
 * records of what ended in a tree (`agent_tree_ends`, #1702) and those of the
 * credential service (`credential_vends`, #1716), each by its own age.
 *
 * Before all of it go the actions reported long ago (`agent_actions`, #1678), by
 * when they were received. What was reported of a tree that ended goes with the tree,
 * in one statement: nearly all of it is old by then, and is gone in batches before.
 *
 * It runs whatever `AUTHORITY_TREE_ENABLED` says, so the rows written while the
 * switch was on still go.
 *
 * It works in batches and stops between batches when the run's signal aborts.
 * Repeating it deletes nothing new, so a run cut short is finished by the next
 * one.
 *
 * @param retentionDays - `AGENT_LEDGER_RETENTION_DAYS`
 */
export function createAgentLedgerPurgeJob(
  repositories: AgentLedgerPurgeRepositories,
  retentionDays: number
): JobDefinition {
  if (!Number.isInteger(retentionDays) || retentionDays < 1) {
    throw new RangeError(
      `AGENT_LEDGER_RETENTION_DAYS must be a positive integer, got ${retentionDays}`
    );
  }

  return defineJob({
    name: AGENT_LEDGER_PURGE_JOB_NAME,
    role: AGENT_LEDGER_PURGE_ROLE,
    intervalMs: AGENT_LEDGER_PURGE_INTERVAL_MS,
    async run({ signal, now, log }) {
      /** Batch after batch, until one finds nothing; how many rows went. */
      const drain = async (
        purge: (at: {
          readonly expiredBefore: number;
          readonly now: number;
        }) => Promise<number>
      ): Promise<number> => {
        let deleted = 0;
        for (;;) {
          signal.throwIfAborted();
          const at = now();
          const batch = await purge({
            expiredBefore: at - retentionDays * DAY_MS,
            now: at,
          });
          if (batch === 0) return deleted;
          deleted += batch;
        }
      };
      const oldActions = await drain(({ expiredBefore }) =>
        repositories.agentActions.deleteOld({
          receivedBefore: expiredBefore,
          limit: AGENT_LEDGER_PURGE_ROWS,
        })
      );
      const endedTrees = await drain((at) =>
        repositories.agentTokenLedger.deleteEndedTrees({
          ...at,
          limit: AGENT_LEDGER_PURGE_TREES,
        })
      );
      const oldRows = await drain((at) =>
        repositories.agentTokenLedger.deleteOldRows({
          ...at,
          limit: AGENT_LEDGER_PURGE_ROWS,
        })
      );
      const oldEnds = await drain(({ expiredBefore }) =>
        repositories.agentTokenLedger.deleteOldEnds({
          expiredBefore,
          limit: AGENT_LEDGER_PURGE_ROWS,
        })
      );
      const oldVends = await drain(({ expiredBefore }) =>
        repositories.credentialVends.deleteOld({
          expiredBefore,
          limit: AGENT_LEDGER_PURGE_ROWS,
        })
      );
      log.info(
        { deleted: { oldActions, endedTrees, oldRows, oldEnds, oldVends } },
        'agent ledger purged'
      );
    },
  });
}
