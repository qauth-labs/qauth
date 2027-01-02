import type { FastifyInstance } from 'fastify';

import { announceEnds } from '../helpers/agent-end-announcement';
import { defineJob, type JobDefinition } from './job-runner';

/** The job's name: its lock, its log lines and its metric label. */
export const AGENT_END_ANNOUNCEMENT_JOB_NAME = 'agent-end-announcement';

/** One second, so that an end is told of within two, but where a run is skipped or very many wait. */
export const AGENT_END_ANNOUNCEMENT_INTERVAL_MS = 1000;

/**
 * How long a run begins with a next end, in ms, so that it is through before its time
 * limit, which is the interval. One end is never cut: that of a node with thousands of
 * live tokens may take longer, and the next run waits for it.
 */
export const AGENT_END_ANNOUNCEMENT_RUN_MS = 700;

/** The role whose nodes run the job: `api`, which reads the ledger and writes events. */
export const AGENT_END_ANNOUNCEMENT_ROLE = 'api';

/** The repositories the job reads and writes. */
export const AGENT_END_ANNOUNCEMENT_REPOSITORIES = [
  'agentTokenLedger',
  'events',
] as const satisfies readonly (keyof FastifyInstance['repositories'])[];

/**
 * Tell of every end in an Authority Tree that nobody was told of yet (ADR-014 §6,
 * #1736). A trigger of the database ends trees, and so do other roles, and the request
 * that ended one itself may stop before it tells of it.
 *
 * Each end is told of once: its events and its mark commit together, so a run that is
 * cut short leaves the rest to the next one. It runs whatever `AUTHORITY_TREE_ENABLED`
 * says, since a tree ends as well after the switch is turned off.
 */
export function createAgentEndAnnouncementJob(
  fastify: Pick<FastifyInstance, 'db' | 'repositories'>
): JobDefinition {
  return defineJob({
    name: AGENT_END_ANNOUNCEMENT_JOB_NAME,
    role: AGENT_END_ANNOUNCEMENT_ROLE,
    intervalMs: AGENT_END_ANNOUNCEMENT_INTERVAL_MS,
    quiet: true,
    async run({ signal, now, log }) {
      const until = now() + AGENT_END_ANNOUNCEMENT_RUN_MS;
      const announced = await announceEnds(
        fastify,
        {},
        () => !signal.aborted && now() < until
      );
      if (announced > 0)
        log.info({ announced }, 'ends in Authority Trees announced');
    },
  });
}
