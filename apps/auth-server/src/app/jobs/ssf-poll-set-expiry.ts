import { SSF_NOT_ACKNOWLEDGED } from '@qauth-labs/fastify-plugin-ssf';
import type { FastifyInstance } from 'fastify';

import { defineJob, type JobDefinition } from './job-runner';

/** The job's name: its lock, its log lines and its metric label. */
export const SSF_POLL_SET_EXPIRY_JOB_NAME = 'ssf-poll-set-expiry';

/**
 * How often the expiry runs: hourly. A SET past its time is handed out by no
 * poll, so what waits for the job is its deletion and the word of it.
 */
export const SSF_POLL_SET_EXPIRY_INTERVAL_MS = 60 * 60_000;

/** The SETs one statement gives up at most. */
export const SSF_POLL_SET_EXPIRY_BATCH = 1000;

/** The repository the job deletes from. */
export type SsfPollSetExpiryRepositories = Pick<
  FastifyInstance['repositories'],
  'ssfPollSets'
>;

/** The role whose nodes run the job: `api`, which hands the SETs out. */
export const SSF_POLL_SET_EXPIRY_ROLE = 'api';

/**
 * Give up the SETs of poll streams that their receiver did not acknowledge
 * within seven days (#1659). Each SET is deleted and its delivery marked
 * failed, which the stream's status shows, and one log line for each stream
 * says how many it lost.
 */
export function createSsfPollSetExpiryJob(
  repositories: SsfPollSetExpiryRepositories
): JobDefinition {
  return defineJob({
    name: SSF_POLL_SET_EXPIRY_JOB_NAME,
    role: SSF_POLL_SET_EXPIRY_ROLE,
    intervalMs: SSF_POLL_SET_EXPIRY_INTERVAL_MS,
    async run({ signal, now, log }) {
      const lost = new Map<string, { realmId: string; count: number }>();
      try {
        for (;;) {
          signal.throwIfAborted();
          const expired = await repositories.ssfPollSets.expire(
            SSF_NOT_ACKNOWLEDGED,
            SSF_POLL_SET_EXPIRY_BATCH,
            now()
          );
          if (expired.length === 0) break;
          for (const { streamId, realmId, count } of expired) {
            const known = lost.get(streamId)?.count ?? 0;
            lost.set(streamId, { realmId, count: known + count });
          }
        }
      } finally {
        for (const [streamId, { realmId, count }] of lost) {
          log.warn(
            { streamId, realmId, deleted: count },
            'SETs of an SSF poll stream were not acknowledged within seven days, and are deleted'
          );
        }
      }
    },
  });
}
