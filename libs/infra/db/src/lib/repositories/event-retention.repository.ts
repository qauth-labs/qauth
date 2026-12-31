import {
  EVENT_CATEGORIES,
  type EventCategory,
} from '@qauth-labs/shared-events';
import {
  type EventRetentionPolicy,
  eventRetentionProblems,
} from '@qauth-labs/shared-validation';
import { sql } from 'drizzle-orm';

import type {
  Database,
  DbTransaction,
  EventChainPoint,
  EventRetentionBatch,
  EventRetentionBatchRequest,
  EventRetentionChainBreak,
  EventRetentionRepository,
  OldestEventTimes,
  RealmEventRetention,
} from '../../types';
import { EVENT_CHAIN_GENESIS_HASH } from '../events/chain';
import {
  decodeEventPosition,
  encodeEventPosition,
  type EventPositionParts,
} from '../events/position';
import { realms } from '../schema/core';
import { eventChainAnchors, events } from '../schema/events';
import { offeredPosition } from './event-deliveries.repository';
import {
  type ChainRow,
  checkChainRow,
  ENVELOPE_COLUMNS,
} from './events.repository';
import { returnedRow } from './returned-row';

/**
 * The prefix of a realm's retention lock key. The lock is
 * `pg_try_advisory_xact_lock(hashtextextended(prefix || realm_id, 0))`, a key
 * no other lock of QAuth uses but `events_delete_expired`, which takes the
 * same one (migration 0146).
 */
export const EVENT_RETENTION_LOCK_PREFIX = 'qauth:events:retention:';

/** The most rows one batch may delete. */
export const EVENT_RETENTION_BATCH_MAX = 10_000;

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function checkRealmId(realmId: string, caller: string): string {
  if (typeof realmId !== 'string' || !UUID_PATTERN.test(realmId)) {
    throw new TypeError(`eventRetention.${caller}: a realm id must be a UUID`);
  }
  return realmId.toLowerCase();
}

function checkBefore(value: number): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(
      'eventRetention.deleteBatch: before must be epoch milliseconds'
    );
  }
  return value;
}

/**
 * The distinct realms of `events`, as a recursive CTE: a loose index scan,
 * one descent per realm, so it costs as many index probes as there are
 * realms, not rows.
 */
const REALMS_WITH_EVENTS = sql`with recursive "seen" as (
    (select ${events.realmId} as "realm_id" from ${events} order by ${events.realmId} limit 1)
    union all
    select (
      select ${events.realmId} from ${events}
      where ${events.realmId} > "seen"."realm_id"
      order by ${events.realmId} limit 1
    ) from "seen" where "seen"."realm_id" is not null
  )`;

/** What bounds one batch: a realm's rows of one category. */
interface BatchBounds {
  readonly realmId: string;
  readonly category: EventCategory;
  readonly before: number;
  readonly through: EventPositionParts;
  readonly limit: number;
}

/**
 * Delete a batch through `events_delete_expired` (migration 0146), the only
 * way the retention role deletes an event: the rows outside the admin chain
 * (every user row, and admin rows written before migration 0032), and then
 * the start of the chain as far as `checked` lists it. The function applies
 * the realm's retention by the database's clock whatever `before` says, so it
 * may delete fewer rows than `checked` holds. It moves the anchor to the last
 * chained row it deletes.
 *
 * @param checked - The `seq` of the chain's first rows, each verified.
 */
async function deleteExpired(
  tx: DbTransaction,
  { realmId, category, before, through, limit }: BatchBounds,
  checked: readonly string[] = []
): Promise<{ deleted: number; anchor: EventChainPoint | null }> {
  const { rows } = await tx.execute<{
    deleted: number;
    anchor_seq: string | null;
    anchor_hash: Buffer | null;
  }>(sql`
    select "batch"."deleted", "batch"."anchor_seq"::text as "anchor_seq", "batch"."anchor_hash"
    from "events_delete_expired"(${realmId}::uuid, ${category}::text, ${before}::bigint,
      ${through.xid.toString()}::xid8, ${through.seq.toString()}::bigint,
      ${limit}::integer, ${sql.param([...checked])}::bigint[]) as "batch"
  `);
  const row = returnedRow(rows, 'eventRetention: deleting a batch');
  return {
    deleted: row.deleted,
    anchor:
      row.anchor_seq === null || row.anchor_hash === null
        ? null
        : {
            seq: BigInt(row.anchor_seq),
            hash: row.anchor_hash.toString('hex'),
          },
  };
}

/**
 * Check the start of a realm's admin chain: up to `limit` chained rows in
 * `seq` order, stopping at the first that is too young, not yet offered,
 * the chain's head, or does not verify against the row before it (the
 * stored anchor, or the genesis hash, for the first). The database can hold
 * the rows' order and links, not their hashes, so this runs before
 * {@link deleteExpired}.
 */
async function checkChainStart(
  tx: DbTransaction,
  { realmId, before, through, limit }: BatchBounds
): Promise<{
  checked: string[];
  chainBreak: EventRetentionChainBreak | null;
}> {
  const [stored] = await tx
    .select({ hash: eventChainAnchors.hash })
    .from(eventChainAnchors)
    .where(sql`${eventChainAnchors.realmId} = ${realmId}`);
  const { rows: headRows } = await tx.execute<{ seq: string }>(sql`
    select ${events.seq}::text as "seq" from ${events}
    where ${events.realmId} = ${realmId} and ${events.hash} is not null
    order by ${events.seq} desc limit 1
  `);
  const head = headRows[0] === undefined ? undefined : BigInt(headRows[0].seq);
  const { rows } = await tx.execute<ChainRow>(sql`
    select ${ENVELOPE_COLUMNS}, ${events.prevHash} as "prev_hash", ${events.hash} as "hash"
    from ${events}
    where ${events.realmId} = ${realmId} and ${events.hash} is not null
    order by ${events.seq}
    limit ${limit}
  `);

  let expectedPrev: Buffer = stored?.hash ?? EVENT_CHAIN_GENESIS_HASH;
  const checked: string[] = [];
  for (const row of rows) {
    const seq = BigInt(row.seq);
    const xid = BigInt(row.xid);
    const offered =
      xid < through.xid || (xid === through.xid && seq <= through.seq);
    // The head stays: the next admin event follows it, and a chain whose
    // every row was deleted would start again at the genesis hash.
    if (seq === head || Number(row.time) >= before || !offered) break;
    const reason = checkChainRow(row, expectedPrev);
    if (reason) {
      // A changed or cut row is evidence: it stays for verifyChain to report.
      return { checked, chainBreak: { id: row.id, seq, reason } };
    }
    checked.push(row.seq);
    expectedPrev = row.hash;
  }
  return { checked, chainBreak: null };
}

/**
 * Factory for the retention job's repository (ADR-020 §3, ADR-019 Decision 7,
 * issue #536). See {@link EventRetentionRepository} for the rules.
 *
 * @param db - The database, connected as the retention role
 *   (`eventRetentionGrantStatements`).
 * @returns Repository implementing {@link EventRetentionRepository}
 */
export function createEventRetentionRepository(
  db: Database
): EventRetentionRepository {
  return {
    async realms(
      fallback: EventRetentionPolicy
    ): Promise<RealmEventRetention[]> {
      const problems = eventRetentionProblems(fallback);
      if (problems.length > 0) {
        throw new TypeError(`eventRetention.realms: ${problems.join('; ')}`);
      }
      const { rows } = await db.execute<{
        realm_id: string;
        user_days: number | null;
        admin_days: number | null;
      }>(sql`
        ${REALMS_WITH_EVENTS}
        select "seen"."realm_id"::text as "realm_id",
          ${realms.userEventRetentionDays} as "user_days",
          ${realms.adminEventRetentionDays} as "admin_days"
        from "seen" left join ${realms} on ${realms.id} = "seen"."realm_id"
        where "seen"."realm_id" is not null
        order by "seen"."realm_id"
      `);
      return rows.map((row) => ({
        realmId: row.realm_id,
        realmExists: row.user_days !== null,
        userEventRetentionDays:
          row.user_days ?? fallback.userEventRetentionDays,
        adminEventRetentionDays:
          row.admin_days ?? fallback.adminEventRetentionDays,
      }));
    },

    async offeredThrough(realmId, served) {
      const realm = checkRealmId(realmId, 'offeredThrough');
      return encodeEventPosition(await offeredPosition(db, realm, served));
    },

    async deleteBatch(
      request: EventRetentionBatchRequest
    ): Promise<EventRetentionBatch> {
      const realm = checkRealmId(request.realmId, 'deleteBatch');
      if (!(EVENT_CATEGORIES as readonly string[]).includes(request.category)) {
        throw new TypeError(
          'eventRetention.deleteBatch: the category must be user or admin'
        );
      }
      const before = checkBefore(request.before);
      if (
        !Number.isSafeInteger(request.limit) ||
        request.limit < 1 ||
        request.limit > EVENT_RETENTION_BATCH_MAX
      ) {
        throw new TypeError(
          `eventRetention.deleteBatch: the limit must be an integer from 1 to ${EVENT_RETENTION_BATCH_MAX}`
        );
      }
      const through = decodeEventPosition(request.through);
      if (through.realmId !== realm) {
        throw new TypeError(
          'eventRetention.deleteBatch: the position belongs to another realm'
        );
      }
      const limit = request.limit;

      return db.transaction(
        async (tx): Promise<EventRetentionBatch> => {
          const { rows: lock } = await tx.execute<{ locked: boolean }>(sql`
            select pg_try_advisory_xact_lock(hashtextextended(${EVENT_RETENTION_LOCK_PREFIX}::text || (${realm})::uuid::text, 0)) as "locked"
          `);
          if (lock[0]?.locked !== true) return { status: 'busy' };

          const { category } = request;
          const bounds = { realmId: realm, category, before, through };
          const unchained = await deleteExpired(tx, { ...bounds, limit });
          if (category === 'user' || unchained.deleted === limit) {
            return {
              status: 'done',
              deleted: unchained.deleted,
              more: unchained.deleted === limit,
              anchor: null,
              chainBreak: null,
            };
          }
          const rest = { ...bounds, limit: limit - unchained.deleted };
          const { checked, chainBreak } = await checkChainStart(tx, rest);
          const last = checked.at(-1);
          if (last === undefined) {
            return {
              status: 'done',
              deleted: unchained.deleted,
              more: false,
              anchor: null,
              chainBreak,
            };
          }
          const chain = await deleteExpired(tx, rest, checked);
          return {
            status: 'done',
            deleted: unchained.deleted + chain.deleted,
            more: chain.deleted === rest.limit,
            anchor: chain.anchor,
            // The database kept a row before the break: that one is the
            // oldest left, and a later batch meets the break.
            chainBreak: chain.anchor?.seq === BigInt(last) ? chainBreak : null,
          };
        },
        { isolationLevel: 'read committed' }
      );
    },

    async oldestEventTimes(): Promise<OldestEventTimes> {
      // Per realm, the first row of the category in idx_events_retention,
      // then the oldest of those: two descents per realm.
      const { rows } = await db.execute<{
        category: EventCategory;
        oldest: string | null;
      }>(sql`
        ${REALMS_WITH_EVENTS}
        select "category"."name" as "category", (
          select min("first"."time") from "seen" cross join lateral (
            select ${events.time} as "time" from ${events}
            where ${events.realmId} = "seen"."realm_id" and ${events.category} = "category"."name"
            order by ${events.time}
            limit 1
          ) as "first"
          where "seen"."realm_id" is not null
        )::text as "oldest"
        from (values ('user'), ('admin')) as "category"("name")
      `);
      const times: Record<EventCategory, number | null> = {
        user: null,
        admin: null,
      };
      for (const row of rows) {
        times[row.category] = row.oldest === null ? null : Number(row.oldest);
      }
      return times;
    },
  };
}
