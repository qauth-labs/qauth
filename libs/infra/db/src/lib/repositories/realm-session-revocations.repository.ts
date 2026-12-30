import {
  and,
  asc,
  count,
  eq,
  gte,
  inArray,
  isNull,
  lte,
  or,
  sql,
} from 'drizzle-orm';

import type { DbClient, DbTransaction } from '../../types';
import {
  type RealmSessionRevocationReason,
  realmSessionRevocations,
  type RealmSessionRevocationState,
} from '../schema/realm-session-revocations';
import { sessions } from '../schema/sessions';
import type { RequiredActionRequester } from './user-required-actions.repository';

/**
 * The realm-wide sign-outs of the admin API (`realm_session_revocations`,
 * issue #1510): where each one stands. The repository keeps the record alone;
 * the admin API ends the sessions, through the sessions repository, in the
 * transaction that moves it.
 */

/** What {@link RealmSessionRevocationsRepository.start} writes. */
export interface StartRealmSessionRevocationInput {
  readonly realmId: string;
  readonly reason: RealmSessionRevocationReason;
  /** The retired key, for `key_retired` and for nothing else. */
  readonly retiredKid?: string;
  /** End only the sessions used since then, in epoch ms, as it was asked for; `null` for every one. */
  readonly activeSince: number | null;
  /**
   * The `last_seen_at` a session counts as used since {@link activeSince}
   * from: earlier by the interval it is written at. The count of what the
   * run covers uses it, as the run itself does.
   */
  readonly seenSince: number | null;
  /** End only the sessions created by then, in epoch ms. */
  readonly createdThrough: number;
  readonly requestedBy: RequiredActionRequester;
  /** The refresh-token families the same transaction revoked. */
  readonly families: number;
}

/** One realm-wide sign-out, and how far it is. The times are epoch ms. */
export interface RealmSessionRevocation {
  readonly id: string;
  readonly realmId: string;
  readonly reason: RealmSessionRevocationReason;
  readonly retiredKid: string | null;
  readonly activeSince: number | null;
  readonly createdThrough: number;
  readonly requestedBy: RequiredActionRequester;
  readonly state: RealmSessionRevocationState;
  /** The sessions it covered when it started. */
  readonly total: number;
  /** The sessions it ended so far. */
  readonly ended: number;
  /** The refresh-token families it revoked. */
  readonly families: number;
  /** The last session a batch read, by id; `null` before a pass's first batch. */
  readonly cursor: string | null;
  readonly createdAt: number;
  /** When a batch last moved it, or a run took it over. */
  readonly updatedAt: number;
  /** `null` while it runs. */
  readonly finishedAt: number | null;
}

/** An approval a person gave in a sign-in, as {@link RealmSessionRevocationsRepository.coversSignIn} reads it. */
export interface SignedInApproval {
  /** When the person signed in, in epoch ms. */
  readonly signedInAt: number;
  /** When the sign-in was used to approve, in epoch ms. */
  readonly usedAt: number;
}

/** The repository of the realm-wide sign-outs (#1510). */
export interface RealmSessionRevocationsRepository {
  /**
   * Record a sign-out as it starts, with the count of the sessions it covers:
   * those of the realm not yet ended, created by `createdThrough`, and used
   * since `seenSince` when it names a time.
   */
  start(
    input: StartRealmSessionRevocationInput,
    tx?: DbClient
  ): Promise<RealmSessionRevocation>;
  /** One sign-out of the realm; `undefined` when it holds no such one. */
  find(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<RealmSessionRevocation | undefined>;
  /**
   * Whether a sign-out of the realm may have ended the sign-in an approval
   * was given in: the person signed in by the time the sign-out covers, and
   * approved before it completed, give or take `clockSkewMs` between the
   * nodes' clocks. For an approval that is stored neither with a session nor
   * as a code, so no batch of the sign-out finds it: a device
   * authorization's (#659).
   *
   * A sign-out bounded by `active_since` counts whatever the approval's own
   * time: the session behind it may have been used again since, and ended,
   * and the approval does not say. An approval lives minutes, so the person
   * whose session stayed at most approves the device once more.
   */
  coversSignIn(
    realmId: string,
    approval: SignedInApproval,
    clockSkewMs: number,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * The running sign-out `id` of the realm, its row locked until `tx` ends:
   * two runs of one sign-out move it one after the other. `undefined` once it
   * completed.
   */
  lockRunning(
    realmId: string,
    id: string,
    tx: DbTransaction
  ): Promise<RealmSessionRevocation | undefined>;
  /**
   * Record one batch, in the transaction that ended its sessions: `ended`
   * more of them, and where the next one starts.
   */
  advance(
    realmId: string,
    id: string,
    batch: { readonly ended: number; readonly cursor: string | null },
    tx: DbTransaction
  ): Promise<void>;
  /** Complete the running sign-out, `families` more refresh families revoked. */
  complete(
    realmId: string,
    id: string,
    last: { readonly families: number },
    tx: DbTransaction
  ): Promise<void>;
  /**
   * Take over the running sign-outs, of every realm, that no batch moved for
   * `idleMs`: at most `limit`, the longest idle first. Each one's
   * `updated_at` moves to now, so another node does not take it too.
   */
  takeOverIdle(
    idleMs: number,
    limit: number
  ): Promise<RealmSessionRevocation[]>;
}

/** The database's clock, in epoch ms: what the idle check compares. */
const NOW_MS = sql<number>`(extract(epoch from clock_timestamp()) * 1000)::bigint`;

type RevocationRow = typeof realmSessionRevocations.$inferSelect;

function revocationOf(row: RevocationRow): RealmSessionRevocation {
  const { requestedByType, requestedById, ...rest } = row;
  return { ...rest, requestedBy: { type: requestedByType, id: requestedById } };
}

export function createRealmSessionRevocationsRepository(
  defaultDb: DbClient
): RealmSessionRevocationsRepository {
  const isRunning = (realmId: string, id: string) =>
    and(
      eq(realmSessionRevocations.realmId, realmId),
      eq(realmSessionRevocations.id, id),
      eq(realmSessionRevocations.state, 'running')
    );

  return {
    async start(input, tx) {
      const invoker = tx ?? defaultDb;
      const [covered] = await invoker
        .select({ value: count() })
        .from(sessions)
        .where(
          and(
            eq(sessions.realmId, input.realmId),
            isNull(sessions.revokedAt),
            lte(sessions.createdAt, input.createdThrough),
            input.seenSince === null
              ? undefined
              : gte(sessions.lastSeenAt, input.seenSince)
          )
        );
      const [row] = await invoker
        .insert(realmSessionRevocations)
        .values({
          realmId: input.realmId,
          reason: input.reason,
          retiredKid: input.retiredKid ?? null,
          activeSince: input.activeSince,
          createdThrough: input.createdThrough,
          requestedByType: input.requestedBy.type,
          requestedById: input.requestedBy.id,
          total: covered?.value ?? 0,
          families: input.families,
          // The millisecond clock of every later write of the row: the
          // columns' default is rounded to the second.
          createdAt: NOW_MS,
          updatedAt: NOW_MS,
        })
        .returning();
      if (row === undefined)
        throw new Error('The realm-wide sign-out was not written');
      return revocationOf(row);
    },

    async find(realmId, id, tx) {
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(realmSessionRevocations)
        .where(
          and(
            eq(realmSessionRevocations.realmId, realmId),
            eq(realmSessionRevocations.id, id)
          )
        )
        .limit(1);
      return row === undefined ? undefined : revocationOf(row);
    },

    async coversSignIn(realmId, approval, clockSkewMs, tx) {
      const [row] = await (tx ?? defaultDb)
        .select({ id: realmSessionRevocations.id })
        .from(realmSessionRevocations)
        .where(
          and(
            eq(realmSessionRevocations.realmId, realmId),
            gte(realmSessionRevocations.createdThrough, approval.signedInAt),
            // One that completed ended every session it covers: a sign-in
            // used after it is one it left.
            or(
              isNull(realmSessionRevocations.finishedAt),
              gte(
                realmSessionRevocations.finishedAt,
                approval.usedAt - clockSkewMs
              )
            )
          )
        )
        .limit(1);
      return row !== undefined;
    },

    async lockRunning(realmId, id, tx) {
      const [row] = await tx
        .select()
        .from(realmSessionRevocations)
        .where(isRunning(realmId, id))
        .for('update');
      return row === undefined ? undefined : revocationOf(row);
    },

    async advance(realmId, id, batch, tx) {
      await tx
        .update(realmSessionRevocations)
        .set({
          ended: sql`${realmSessionRevocations.ended} + ${batch.ended}`,
          cursor: batch.cursor,
          updatedAt: NOW_MS,
        })
        .where(isRunning(realmId, id));
    },

    async complete(realmId, id, last, tx) {
      await tx
        .update(realmSessionRevocations)
        .set({
          state: 'completed',
          families: sql`${realmSessionRevocations.families} + ${last.families}`,
          cursor: null,
          updatedAt: NOW_MS,
          finishedAt: NOW_MS,
        })
        .where(isRunning(realmId, id));
    },

    async takeOverIdle(idleMs, limit) {
      const idle = defaultDb
        .select({ id: realmSessionRevocations.id })
        .from(realmSessionRevocations)
        .where(
          and(
            eq(realmSessionRevocations.state, 'running'),
            lte(
              realmSessionRevocations.updatedAt,
              sql`${NOW_MS} - ${Math.max(0, Math.trunc(idleMs))}::bigint`
            )
          )
        )
        .orderBy(
          asc(realmSessionRevocations.updatedAt),
          asc(realmSessionRevocations.id)
        )
        .limit(limit)
        .for('update', { skipLocked: true });
      const rows = await defaultDb
        .update(realmSessionRevocations)
        .set({ updatedAt: NOW_MS })
        .where(inArray(realmSessionRevocations.id, idle))
        .returning();
      return rows.map(revocationOf);
    },
  };
}
