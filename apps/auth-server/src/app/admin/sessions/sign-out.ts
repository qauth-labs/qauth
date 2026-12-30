import { SESSION_CLOCK_SKEW_ALLOWANCE_MS } from '@qauth-labs/fastify-plugin-sessions';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { createBackgroundTasks } from '../../helpers/background-tasks';
import {
  realmSessionSettings,
  type RealmSignOutSettings,
  seenSinceOf,
} from '../../helpers/realm-session-settings';
import {
  familiesReasonOf,
  type RealmSignOut,
  runRealmSignOut,
} from '../../helpers/realm-sign-out';
import { type AdminTransaction, afterAdminCommit } from '../pipeline';

/**
 * How an admin call starts a realm-wide sign-out (#1510), for
 * `realms.sessions.revokeAll` and `keys.retire`: what it does in its own
 * transaction, and the run it leaves to this process after it answered. See
 * `helpers/realm-sign-out.ts` for the whole of it.
 */

/** What {@link startRealmSignOut} signs out. */
export interface RealmSignOutRequest {
  readonly realmId: string;
  readonly reason: RealmSignOut['reason'];
  /** The key whose retirement starts it, for the reason `key_retired`. */
  readonly retiredKid?: string;
  /** End only what was used at or after this time, in epoch ms; `null` for everything. */
  readonly activeSince: number | null;
  readonly requestedBy: RealmSignOut['requestedBy'];
}

/**
 * Start a sign-out in the admin call's transaction. The caller runs
 * {@link createSignOutRunner}'s for it, which ends the sessions once that
 * transaction committed.
 */
export async function startRealmSignOut(
  server: {
    readonly repositories: Pick<
      FastifyInstance['repositories'],
      'authorizationCodes' | 'refreshTokens' | 'realmSessionRevocations'
    >;
  },
  request: RealmSignOutRequest,
  settings: RealmSignOutSettings,
  tx: AdminTransaction,
  now: number = Date.now()
): Promise<RealmSignOut> {
  const { realmId, reason, activeSince } = request;
  // The codes first: a redemption in flight holds its code and then waits for
  // the realm's token lock, so the other order would deadlock with it.
  await server.repositories.authorizationCodes.invalidateForRealm(
    realmId,
    activeSince,
    tx
  );
  const { families } =
    await server.repositories.refreshTokens.revokeFamiliesOfRealmActiveSince(
      realmId,
      activeSince,
      familiesReasonOf(reason),
      tx
    );
  return server.repositories.realmSessionRevocations.start(
    {
      realmId,
      reason,
      ...(request.retiredKid === undefined
        ? {}
        : { retiredKid: request.retiredKid }),
      activeSince,
      seenSince: seenSinceOf(activeSince, settings),
      // This node's clock plus the skew allowance, so a session another node
      // created before, on a clock up to that far ahead, is ended too.
      createdThrough: now + SESSION_CLOCK_SKEW_ALLOWANCE_MS,
      requestedBy: request.requestedBy,
      families,
    },
    tx
  );
}

/** Runs a sign-out the admin call started, once the call's transaction committed. */
export type SignOutRunner = (
  request: FastifyRequest,
  signOut: Pick<RealmSignOut, 'realmId' | 'id'>
) => void;

/**
 * The runner of the realm-wide sign-outs the routes of `fastify` start
 * (#1510): it ends the sessions on this process after the answer, batch by
 * batch. A server that shuts down stops between two batches, so no shutdown
 * waits for a large realm, and the job `realm-sign-out` goes on elsewhere.
 */
export function createSignOutRunner(fastify: FastifyInstance): SignOutRunner {
  const tasks = createBackgroundTasks(fastify);
  let closing = false;
  fastify.addHook('preClose', async () => {
    closing = true;
  });
  return (request, { realmId, id }) => {
    const server = request.server;
    afterAdminCommit(request, () => {
      tasks.run(
        async () =>
          runRealmSignOut(
            server,
            { realmId, id },
            { ...(await realmSessionSettings()), stopping: () => closing }
          ),
        'a realm-wide sign-out stopped on a failed batch; the realm-sign-out job goes on with it'
      );
    });
  };
}
