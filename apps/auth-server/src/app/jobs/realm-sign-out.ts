import type { FastifyInstance } from 'fastify';

import {
  REALM_SIGN_OUT_IDLE_MS,
  type RealmSignOutServer,
  runRealmSignOut,
} from '../helpers/realm-sign-out';
import { defineJob, type JobDefinition } from './job-runner';

/** The job's name: its lock, its log lines and its metric label. */
export const REALM_SIGN_OUT_JOB_NAME = 'realm-sign-out';

/**
 * How often the job looks for a sign-out that stopped: every minute, so one
 * whose process stopped goes on within two.
 */
export const REALM_SIGN_OUT_INTERVAL_MS = 60_000;

/** The most sign-outs one run takes over. */
export const REALM_SIGN_OUT_TAKE_OVER = 10;

/** The role whose nodes run the job: `admin`, whose listener starts every sign-out. */
export const REALM_SIGN_OUT_ROLE = 'admin';

/** The repositories the job reads and writes, all of them the admin listener's too. */
export const REALM_SIGN_OUT_REPOSITORIES = [
  'refreshTokens',
  'realmSessionRevocations',
  'sessions',
  'events',
] as const satisfies readonly (keyof FastifyInstance['repositories'])[];

/**
 * Go on with the realm-wide sign-outs whose process stopped (#1510). The admin
 * call that starts one runs it on its own node after it answered; a node that
 * shuts down or is killed leaves the record `running` with its cursor. This
 * takes over each one no batch has moved for a minute, and runs it to its end
 * or to the run's time limit, after which the next run goes on.
 *
 * One that fails is logged and left `running`; the others go on, and the run
 * then fails, so the runner records it.
 */
export function createRealmSignOutJob(
  server: RealmSignOutServer,
  settings: { readonly lastSeenIntervalSeconds: number }
): JobDefinition {
  return defineJob({
    name: REALM_SIGN_OUT_JOB_NAME,
    role: REALM_SIGN_OUT_ROLE,
    intervalMs: REALM_SIGN_OUT_INTERVAL_MS,
    async run({ signal, log }) {
      const taken =
        await server.repositories.realmSessionRevocations.takeOverIdle(
          REALM_SIGN_OUT_IDLE_MS,
          REALM_SIGN_OUT_TAKE_OVER
        );
      let failed = 0;
      for (const { realmId, id } of taken) {
        signal.throwIfAborted();
        try {
          const completed = await runRealmSignOut(
            server,
            { realmId, id },
            { ...settings, stopping: () => signal.aborted }
          );
          log.info(
            { realmId, revocationId: id, completed },
            'realm-wide sign-out taken over'
          );
        } catch (error) {
          failed += 1;
          log.error(
            { realmId, revocationId: id, err: error },
            'realm-wide sign-out failed'
          );
        }
      }
      if (failed > 0) {
        throw new Error(
          `${String(failed)} realm-wide sign-out(s) failed; the next run goes on`
        );
      }
    },
  });
}
