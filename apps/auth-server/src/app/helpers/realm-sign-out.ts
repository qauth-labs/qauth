import { setTimeout as sleep } from 'node:timers/promises';

import {
  SESSION_CLOCK_SKEW_ALLOWANCE_MS,
  tombstoneEndedSessions,
} from '@qauth-labs/fastify-plugin-sessions';
import type { FastifyInstance } from 'fastify';

import {
  type RealmSignOutSettings,
  seenSinceOf,
} from './realm-session-settings';
import { deleteSessionSideRecord } from './session-side-record';
import type { EventTransaction } from './user-events';

/**
 * SIGNING A WHOLE REALM OUT (ADR-019 Decision 7, ADR-020 Appendix, issue
 * #1510): what `realms.sessions.revokeAll` starts, and what an emergency
 * retirement of a key (`keys.retire`) starts for the sessions the key served.
 *
 * It has two parts, so that a realm of any size is signed out by a call that
 * answers at once, and no transaction holds a million rows:
 *
 * - `startRealmSignOut` (`admin/sessions/sign-out.ts`) runs in the admin
 *   call's transaction. It spends
 *   the realm's unredeemed authorization codes and revokes its refresh-token
 *   families, every one or those used since a time, and writes the record of
 *   the sign-out (`realm_session_revocations`). Once it commits, no refresh
 *   token the sign-out covers works.
 * - {@link runRealmSignOut} ends the sessions after the commit, one batch per
 *   transaction, which also moves the record's count and cursor: an admin
 *   reads how far it is. Every session ends as each revocation ends one: its
 *   codes are spent and each client with a back-channel logout URI is queued
 *   a logout token in the same transaction, and the session cache is told
 *   after it. A session not reached yet may open a refresh family or have a
 *   device approved meanwhile, so the last step revokes the families opened
 *   since the start by a sign-in from before it.
 *
 * A sign-out never fails half way: a batch that fails is tried again, and a
 * run whose process stopped is taken over by the job
 * `realm-sign-out` (`jobs/realm-sign-out.ts`) on any node of the `admin` role,
 * from its cursor.
 *
 * Access tokens issued before stay valid until they expire, minutes later, as
 * after every sign-out. A key's retirement is what refuses those too, by the
 * key's denylist.
 */

type Repositories = FastifyInstance['repositories'];
type Revocations = Repositories['realmSessionRevocations'];

/** One realm-wide sign-out, as its record holds it. */
export type RealmSignOut = Awaited<ReturnType<Revocations['start']>>;

/** Why the refresh tokens of a sign-out an admin asked for were revoked. */
export const REALM_SIGNED_OUT_REVOKE_REASON = 'realm_signed_out';

/** The sessions one transaction ends. */
export const REALM_SIGN_OUT_BATCH_SIZE = 100;

/**
 * How long no batch may have moved a sign-out before the job takes it over:
 * its process stopped. A batch takes well under a second.
 */
export const REALM_SIGN_OUT_IDLE_MS = 60_000;

/** How often one run tries a batch that fails before it leaves the rest to the job. */
const BATCH_ATTEMPTS = 5;

/** The wait before a failed batch is tried again; doubled at each attempt. */
const RETRY_DELAY_MS = 200;

/** The refresh tokens' reason, by the sign-out's. */
export function familiesReasonOf(reason: RealmSignOut['reason']): string {
  return reason === 'admin' ? REALM_SIGNED_OUT_REVOKE_REASON : reason;
}

/**
 * Whether a sign-out of the realm ended the sign-in a device was approved in
 * (#659). The sign-out spends the approval's row as it spends a code, and the
 * token endpoint asks this too before it issues, for a session the sign-out
 * has not reached yet.
 *
 * @param approval - when the person signed in, and when they approved, in epoch ms
 */
export function signedOutSinceApproval(
  server: {
    readonly repositories: Pick<Repositories, 'realmSessionRevocations'>;
  },
  realmId: string,
  approval: { readonly signedInAt: number; readonly usedAt: number },
  tx?: EventTransaction
): Promise<boolean> {
  return server.repositories.realmSessionRevocations.coversSignIn(
    realmId,
    approval,
    SESSION_CLOCK_SKEW_ALLOWANCE_MS,
    tx
  );
}

/** What a run uses of the server. */
export interface RealmSignOutServer {
  readonly repositories: Pick<
    Repositories,
    'refreshTokens' | 'realmSessionRevocations' | 'sessions' | 'events'
  >;
  readonly db: Pick<FastifyInstance['db'], 'transaction'>;
  readonly redis: FastifyInstance['redis'];
  readonly log: Pick<FastifyInstance['log'], 'warn' | 'info'>;
}

/** How {@link runRealmSignOut} runs. */
export interface RunRealmSignOutOptions extends RealmSignOutSettings {
  /** Whether to stop before the next batch: the server shuts down, or the job's time is up. */
  readonly stopping: () => boolean;
  readonly batchSize?: number;
  readonly retryDelayMs?: number;
}

/** Where one step left the sign-out. */
type Step = 'more' | 'swept' | 'gone';

/**
 * Run a sign-out until no session it covers is left, and complete it.
 *
 * It passes over the sessions in id order. The ids are not in the order of
 * the sessions' creation across nodes, and a session may come into the
 * sign-out's bounds behind the cursor, so it ends only on a pass that starts
 * at the first id and finds less than one batch.
 *
 * Safe to run twice at once: every step locks the record, and a session is
 * ended once.
 *
 * @returns whether the sign-out is complete; `false` when it was told to stop
 * @throws the failure of a batch that failed {@link BATCH_ATTEMPTS} times; the
 *   record stays `running`, and the job goes on with it
 */
export async function runRealmSignOut(
  server: RealmSignOutServer,
  { realmId, id }: Pick<RealmSignOut, 'realmId' | 'id'>,
  options: RunRealmSignOutOptions
): Promise<boolean> {
  let swept = false;
  for (;;) {
    if (options.stopping()) return false;
    const step = await withRetries(
      () =>
        swept
          ? completeSignOut(server, realmId, id)
          : endBatch(server, realmId, id, options),
      options
    );
    if (step === 'gone') return true;
    swept = step === 'swept';
    // Let the process serve its requests between two batches.
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
}

/** `work`, tried again after a failure, such as a deadlock with a sign-in. */
async function withRetries<T>(
  work: () => Promise<T>,
  options: RunRealmSignOutOptions
): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await work();
    } catch (error) {
      if (attempt >= BATCH_ATTEMPTS || options.stopping()) throw error;
      await sleep(
        (options.retryDelayMs ?? RETRY_DELAY_MS) * 2 ** (attempt - 1)
      );
    }
  }
}

/** End the next batch of sessions, and move the record with it. */
async function endBatch(
  server: RealmSignOutServer,
  realmId: string,
  id: string,
  options: RunRealmSignOutOptions
): Promise<Step> {
  const limit = options.batchSize ?? REALM_SIGN_OUT_BATCH_SIZE;
  const ended: string[] = [];
  const step = await server.db.transaction<Step>(
    async (tx) => {
      const run = await server.repositories.realmSessionRevocations.lockRunning(
        realmId,
        id,
        tx
      );
      if (run === undefined) return 'gone';
      const seenSince = seenSinceOf(run.activeSince, options);
      const batch = await server.repositories.sessions.revokeRealmBatch(
        realmId,
        run.reason,
        {
          ...(run.cursor === null ? {} : { after: run.cursor }),
          createdThrough: run.createdThrough,
          ...(seenSince === null ? {} : { activeSince: seenSince }),
          limit,
        },
        tx
      );
      for (const { session } of batch.ended) {
        ended.push(session.id);
        // A retirement is announced by its own event, once per key, which
        // every receiver drops the key's tokens and sessions on.
        if (run.reason === 'admin') await recordEnd(server, run, session, tx);
      }
      const last = batch.selected < limit;
      await server.repositories.realmSessionRevocations.advance(
        realmId,
        id,
        { ended: batch.ended.length, cursor: last ? null : batch.last },
        tx
      );
      return last && run.cursor === null ? 'swept' : 'more';
    },
    { isolationLevel: 'read committed' }
  );
  await forgetSessions(server, realmId, ended);
  return step;
}

/** The `user.session_revoked` of one session the sign-out ended. */
async function recordEnd(
  server: RealmSignOutServer,
  run: RealmSignOut,
  session: { readonly id: string; readonly userId: string },
  tx: EventTransaction
): Promise<void> {
  await server.repositories.events.emit(tx, {
    type: 'urn:qauth:event:user.session_revoked:v1-rc.0',
    realm: run.realmId,
    actor: { type: run.requestedBy.type, id: run.requestedBy.id },
    subject: { type: 'user', id: session.userId },
    data: { sid: session.id, reason: 'realm_signed_out' },
  });
}

/**
 * Tell the session cache that the sessions ended, once that committed. A
 * failure is logged: a node then serves one from its cache at most until the
 * entry lapses, as after any revocation the cache missed.
 */
async function forgetSessions(
  server: RealmSignOutServer,
  realmId: string,
  sids: readonly string[]
): Promise<void> {
  if (sids.length === 0) return;
  const failed = await tombstoneEndedSessions(
    server.redis,
    sids.map((sid) => ({ realmId, sid }))
  );
  const records = await Promise.allSettled(
    sids.map((sid) => deleteSessionSideRecord(server, realmId, sid))
  );
  const kept = records.filter((record) => record.status === 'rejected').length;
  if (failed > 0 || kept > 0) {
    server.log.warn(
      { realmId, tombstones: failed, sideRecords: kept },
      'the session cache was not told of every session a realm-wide sign-out ended'
    );
  }
}

/** Revoke what the sessions opened while they were being ended, and complete the record. */
async function completeSignOut(
  server: RealmSignOutServer,
  realmId: string,
  id: string
): Promise<Step> {
  await server.db.transaction(
    async (tx) => {
      const run = await server.repositories.realmSessionRevocations.lockRunning(
        realmId,
        id,
        tx
      );
      if (run === undefined) return;
      const { families } =
        await server.repositories.refreshTokens.revokeFamiliesOpenedDuringSignOut(
          realmId,
          {
            // From when the call began to spend codes, `createdThrough` less
            // the allowance it was given, and the allowance once more for a
            // node whose clock is behind. The record's own `createdAt` is
            // later: the call wrote it last, after it waited for the realm's
            // token lock, and a family opened during that wait starts before.
            startedSince:
              run.createdThrough - 2 * SESSION_CLOCK_SKEW_ALLOWANCE_MS,
            signedInThrough: run.createdThrough,
          },
          familiesReasonOf(run.reason),
          tx
        );
      await server.repositories.realmSessionRevocations.complete(
        realmId,
        id,
        { families },
        tx
      );
      server.log.info(
        {
          realmId,
          revocationId: id,
          ended: run.ended,
          families: run.families + families,
        },
        'realm-wide sign-out completed'
      );
    },
    { isolationLevel: 'read committed' }
  );
  return 'gone';
}
