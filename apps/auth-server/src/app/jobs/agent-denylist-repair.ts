import type { FastifyInstance } from 'fastify';

import { denylistRevoked } from '../helpers/agent-tree-end';
import { defineJob, type JobDefinition } from './job-runner';

/** The job's name: its lock, its log lines and its metric label. */
export const AGENT_DENYLIST_REPAIR_JOB_NAME = 'agent-denylist-repair';

/** Ten seconds: how long an ended token may still work where only the denylist is asked. */
export const AGENT_DENYLIST_REPAIR_INTERVAL_MS = 10_000;

/** The role whose nodes run the job: `api`, which reads the ledger. */
export const AGENT_DENYLIST_REPAIR_ROLE = 'api';

/**
 * Write the denylist again from the agent token ledger (ADR-014 §6, #1702): every
 * token that is revoked there and has not expired. A request that ended a tree
 * writes it after its commit, and may fail or stop in between; a Redis that lost
 * its data heals the same way.
 *
 * It keeps no state and writes what it wrote before: an access token lives for
 * minutes, so what it reads stays small. It runs whatever `AUTHORITY_TREE_ENABLED`
 * says, since a token of a tree works on after the switch is turned off.
 */
export function createAgentDenylistRepairJob(
  fastify: Pick<FastifyInstance, 'redis' | 'repositories'>
): JobDefinition {
  return defineJob({
    name: AGENT_DENYLIST_REPAIR_JOB_NAME,
    role: AGENT_DENYLIST_REPAIR_ROLE,
    intervalMs: AGENT_DENYLIST_REPAIR_INTERVAL_MS,
    async run({ signal, now, log }) {
      const written = await denylistRevoked(fastify, { now: now(), signal });
      log.debug({ written }, 'revoked agent tokens put on the denylist');
    },
  });
}
