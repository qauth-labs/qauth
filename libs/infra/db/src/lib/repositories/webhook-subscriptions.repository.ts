import {
  and,
  asc,
  count,
  desc,
  eq,
  inArray,
  isNotNull,
  lt,
  lte,
  or,
  sql,
} from 'drizzle-orm';

import type { DbClient } from '../../types';
import type { KeysetPage } from '../../types/repository';
import {
  eventDeliveries,
  type EventDeliveryAttemptResult,
  eventDeliveryAttempts,
  type EventDeliveryStatus,
} from '../schema/event-deliveries';
import { EPOCH_MS_NOW } from '../schema/sql-helpers';
import {
  type WebhookEventCategory,
  webhookSubscriptions,
} from '../schema/webhook-subscriptions';

/**
 * The webhook subscriptions of a realm (#537): `webhook_subscriptions`. The
 * admin API writes them; the signer role's job ends a secret rotation's
 * overlap; the sender (the delivery role's webhook route) reads them.
 *
 * The repository stores what it is given: the admin API checks the URL
 * through the egress client, the event types against the registry and the
 * texts before it calls it. The table's CHECKs hold the shapes besides. No
 * method reads or writes a secret: the secrets are the realm's
 * `webhook_signing` keys, which only the signer holds.
 */

/** The route kind a webhook delivery is queued under (`event_deliveries.destination_kind`). */
export const WEBHOOK_DELIVERY_KIND = 'webhook';

/** One webhook subscription of a realm. */
export interface WebhookSubscription {
  readonly id: string;
  readonly realmId: string;
  readonly url: string;
  readonly description: string | null;
  /** The event types sent, or `null` for every type. */
  readonly eventTypes: readonly string[] | null;
  readonly categories: readonly WebhookEventCategory[];
  readonly enabled: boolean;
  readonly disabledReason: string | null;
  /** The `kid` of the newest signing secret. */
  readonly secretRef: string;
  /** Epoch ms. When the secret a rotation replaced stops signing; `null` outside an overlap. */
  readonly previousSecretExpiresAt: number | null;
  readonly consecutiveFailures: number;
  readonly failureCount: number;
  readonly lastFailureAt: number | null;
  readonly createdBy: string | null;
  /** Raised by one with every admin change. */
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

/**
 * The most attempts {@link WebhookSubscriptionsRepository.pageDeliveries}
 * gives of one delivery: its latest. A delivery makes at most
 * EVENT_DELIVERY_MAX_ATTEMPTS a run, and each redelivery starts a run.
 */
export const WEBHOOK_DELIVERY_ATTEMPTS_SHOWN = 50;

/** One attempt of a webhook delivery, as the delivery history keeps it (#538). */
export interface WebhookDeliveryAttempt {
  readonly id: string;
  /** The delivery's attempt count when it ran; a redelivery counts from 1 again. */
  readonly attempt: number;
  readonly result: EventDeliveryAttemptResult;
  readonly statusCode: number | null;
  readonly errorClass: string | null;
  /** At most 256 characters of the answer, cleaned; never the whole answer. */
  readonly responseExcerpt: string | null;
  /** Epoch ms. */
  readonly startedAt: number;
  /** Epoch ms. */
  readonly finishedAt: number;
}

/** One delivery of an event to a subscription, with its latest attempts, oldest first. */
export interface WebhookDelivery {
  readonly id: string;
  /** The event, and the `webhook-id` of every attempt. */
  readonly eventId: string;
  readonly status: EventDeliveryStatus;
  readonly attemptCount: number;
  /** Epoch ms. When the next attempt is due, while it is pending. */
  readonly nextAttemptAt: number;
  readonly lastStatusCode: number | null;
  readonly lastErrorClass: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly finishedAt: number | null;
  readonly attempts: readonly WebhookDeliveryAttempt[];
}

/** A delivery as the history shows it: with the type of its event. */
export interface WebhookHistoryDelivery extends WebhookDelivery {
  /** The event's type, `urn:qauth:event:<name>:<version>`. */
  readonly eventType: string;
}

/** What narrows a page of the delivery history (#1509). */
export interface WebhookDeliveryFilters {
  /** Only deliveries that stand so now. */
  readonly status?: EventDeliveryStatus;
  /** Only deliveries of an event of one of these types. */
  readonly eventTypes?: readonly string[];
}

/** One page of the delivery history. */
export interface WebhookDeliveryPage {
  readonly deliveries: readonly WebhookHistoryDelivery[];
  /**
   * Where the read stopped because it had looked at
   * {@link WEBHOOK_DELIVERY_WINDOW} deliveries: the created time and id of the
   * last of them, on the page or not. More may follow: read on from here.
   * `null` when it stopped at the page's limit or at the end of the history.
   */
  readonly scannedTo: { readonly at: number; readonly id: string } | null;
}

/**
 * The most deliveries one read of the history looks at, as
 * `event_deliveries_read_history` (migration 0125) bounds it: a filter few
 * deliveries match never reads the whole history at once.
 */
export const WEBHOOK_DELIVERY_WINDOW = 5000;

/** Where a subscription's newest delivery stands: the last result an admin sees beside it (#1509). */
export interface LatestWebhookDelivery {
  readonly status: EventDeliveryStatus;
  /** The HTTP status its latest attempt was answered with; `null` when none was. */
  readonly statusCode: number | null;
  /** Why its latest attempt failed; `null` when it did not, or none ran. */
  readonly errorClass: string | null;
  /** Epoch ms. When it last changed: queued, attempted or finished. */
  readonly updatedAt: number;
}

/** What an admin sets on a subscription. */
export interface WebhookSubscriptionSettings {
  readonly url: string;
  readonly description: string | null;
  /** `null` for every type; otherwise one or more types. */
  readonly eventTypes: readonly string[] | null;
  /** One or more categories. */
  readonly categories: readonly WebhookEventCategory[];
  readonly enabled: boolean;
  /** Required while disabled, `null` while enabled. */
  readonly disabledReason: string | null;
}

/** Input of {@link WebhookSubscriptionsRepository.create}. */
export interface NewWebhookSubscription extends WebhookSubscriptionSettings {
  /** The subscription's id, a UUID: its signing secret is scoped to it before the row is written. */
  readonly id: string;
  /** The `kid` of its first signing secret. */
  readonly secretRef: string;
  /** The admin account that creates it. */
  readonly createdBy: string | null;
}

/** A rotation's overlap that has run out, as the signer role's job reads it. */
export interface EndedWebhookSecretOverlap {
  readonly realmId: string;
  readonly id: string;
  readonly previousSecretExpiresAt: number;
}

/** The webhook subscription repository (#537). Every id-keyed method takes the realm first. */
export interface WebhookSubscriptionsRepository {
  /** One page of the realm's subscriptions, newest first by `created_at` and then `id`. */
  pageByRealm(
    realmId: string,
    page: KeysetPage,
    tx?: DbClient
  ): Promise<WebhookSubscription[]>;
  /** The subscription `id` of the realm, or `undefined`. */
  findById(
    realmId: string,
    id: string,
    tx?: DbClient
  ): Promise<WebhookSubscription | undefined>;
  /**
   * The subscription `id` of the realm, locked `FOR NO KEY UPDATE` in `tx`
   * until it commits, or `undefined`.
   */
  findByIdForUpdate(
    realmId: string,
    id: string,
    tx: DbClient
  ): Promise<WebhookSubscription | undefined>;
  /**
   * How many subscriptions the realm holds, for a creation in `tx`: the
   * realm's creations take turns from here to the end of the transaction, so
   * none counts past another.
   */
  countForCreate(realmId: string, tx: DbClient): Promise<number>;
  /**
   * A new subscription id, a UUIDv7 from Postgres (`uuidv7()`), as every
   * primary key of the schema is. A subscription's signing secret is scoped
   * to its id, so the id is reserved, in `tx`, before either is written.
   */
  newId(tx: DbClient): Promise<string>;
  /** Store a new subscription at version 1. */
  create(
    realmId: string,
    input: NewWebhookSubscription,
    tx?: DbClient
  ): Promise<WebhookSubscription>;
  /**
   * Replace the settings of the subscription `id` while it is at
   * `expectedVersion`, raising its version by one. With `resetFailures`, its
   * consecutive failure count starts again at zero (an admin enabled it
   * again). Answers the written row, or `undefined` when it is gone or at
   * another version.
   */
  update(
    realmId: string,
    id: string,
    settings: WebhookSubscriptionSettings,
    options: {
      readonly expectedVersion: number;
      readonly resetFailures: boolean;
    },
    tx?: DbClient
  ): Promise<WebhookSubscription | undefined>;
  /**
   * Record a rotation of the subscription's secret while it is at
   * `expectedVersion`, raising its version by one: `secretRef` is the new
   * secret's `kid`, and `previousSecretExpiresAt` when the secret it replaced
   * stops signing (`null` when it stopped at once). Answers the written row,
   * or `undefined`.
   */
  recordSecretRotation(
    realmId: string,
    id: string,
    rotation: {
      readonly secretRef: string;
      readonly previousSecretExpiresAt: number | null;
    },
    expectedVersion: number,
    tx?: DbClient
  ): Promise<WebhookSubscription | undefined>;
  /**
   * Remove the subscription `id` while it is at `expectedVersion`. Answers
   * whether a row was removed. Its keys are the caller's to delete, in the
   * same transaction.
   */
  delete(
    realmId: string,
    id: string,
    expectedVersion: number,
    tx?: DbClient
  ): Promise<boolean>;
  /**
   * The rotations, of every realm, whose overlap ran out at or before `now`
   * (epoch ms), oldest first, at most `limit`.
   */
  listEndedSecretOverlaps(
    now: number,
    limit: number,
    tx?: DbClient
  ): Promise<EndedWebhookSecretOverlap[]>;
  /**
   * Mark the overlap of the subscription `id` ended, while it still ends at
   * `expiresAt`: one secret signs from now on. The version stays: no admin
   * changed anything. Answers whether the row changed.
   */
  endSecretOverlap(
    realmId: string,
    id: string,
    expiresAt: number,
    tx: DbClient
  ): Promise<boolean>;
  /**
   * Queue the event `eventId`, written in `tx`, for the subscription alone
   * (`webhooks.test`): one `event_deliveries` row of the `webhook` route.
   * Answers whether it was queued; `false` when the subscription is not of
   * the event's realm.
   */
  enqueueForEvent(
    tx: DbClient,
    request: {
      readonly subscriptionId: string;
      readonly eventId: string;
      readonly now: number;
    }
  ): Promise<boolean>;
  /**
   * One page of the subscription's deliveries (#538), newest first, each with
   * its event's type and its latest {@link WEBHOOK_DELIVERY_ATTEMPTS_SHOWN}
   * attempts; `page.after` is where the previous page ended. `filters` narrow
   * the page and never move a position (#1509). It reads through
   * `event_deliveries_read_history` (migration 0125): the `admin` role holds
   * no SELECT on `events`.
   */
  pageDeliveries(
    realmId: string,
    subscriptionId: string,
    page: KeysetPage,
    filters?: WebhookDeliveryFilters,
    tx?: DbClient
  ): Promise<WebhookDeliveryPage>;
  /**
   * The newest delivery of each of the realm's subscriptions `ids`, by
   * subscription id (#1509). A subscription with no delivery is not in it.
   */
  latestDeliveries(
    realmId: string,
    ids: readonly string[],
    tx?: DbClient
  ): Promise<ReadonlyMap<string, LatestWebhookDelivery>>;
  /** One delivery of the subscription, with its latest attempts, or `undefined`. */
  findDelivery(
    realmId: string,
    subscriptionId: string,
    deliveryId: string,
    tx?: DbClient
  ): Promise<WebhookDelivery | undefined>;
  /**
   * Send a finished delivery of the subscription again (#538,
   * `webhooks.deliveries.redeliver`): pending, due at `now`, its attempts
   * counted from 1 again, through `event_deliveries_redeliver` (migration
   * 0094). `undefined` when the subscription has no such delivery, or it is
   * still pending.
   */
  redeliver(
    tx: DbClient,
    request: {
      readonly realmId: string;
      readonly subscriptionId: string;
      readonly deliveryId: string;
      readonly now: number;
    }
  ): Promise<
    { readonly id: string; readonly nextAttemptAt: number } | undefined
  >;
}

/**
 * The deliveries of one subscription: the `webhook` route's rows for its id, in its realm.
 * `destination_id` holds the id as Postgres prints a UUID, in lowercase, whatever case
 * the caller spelled it in.
 */
function ofSubscription(realmId: string, subscriptionId: string) {
  return and(
    eq(eventDeliveries.destinationKind, WEBHOOK_DELIVERY_KIND),
    eq(eventDeliveries.destinationId, subscriptionId.toLowerCase()),
    eq(eventDeliveries.realmId, realmId)
  );
}

const DELIVERY_COLUMNS = {
  id: eventDeliveries.id,
  eventId: eventDeliveries.eventId,
  status: eventDeliveries.status,
  attemptCount: eventDeliveries.attemptCount,
  nextAttemptAt: eventDeliveries.nextAttemptAt,
  lastStatusCode: eventDeliveries.lastStatusCode,
  lastErrorClass: eventDeliveries.lastErrorClass,
  createdAt: eventDeliveries.createdAt,
  updatedAt: eventDeliveries.updatedAt,
  finishedAt: eventDeliveries.finishedAt,
};

type DeliveryRow = Omit<WebhookDelivery, 'attempts'>;

/** The deliveries' latest attempts, oldest first, each delivery's in order. */
async function withAttempts<Row extends DeliveryRow>(
  db: DbClient,
  rows: Row[]
): Promise<(Row & Pick<WebhookDelivery, 'attempts'>)[]> {
  if (rows.length === 0) return [];
  const ranked = db
    .select({
      id: eventDeliveryAttempts.id,
      deliveryId: eventDeliveryAttempts.deliveryId,
      attempt: eventDeliveryAttempts.attempt,
      result: eventDeliveryAttempts.result,
      statusCode: eventDeliveryAttempts.statusCode,
      errorClass: eventDeliveryAttempts.errorClass,
      responseExcerpt: eventDeliveryAttempts.responseExcerpt,
      startedAt: eventDeliveryAttempts.startedAt,
      finishedAt: eventDeliveryAttempts.finishedAt,
      rank: sql<number>`row_number() over (partition by ${eventDeliveryAttempts.deliveryId} order by ${eventDeliveryAttempts.id} desc)`.as(
        'rank'
      ),
    })
    .from(eventDeliveryAttempts)
    .where(
      inArray(
        eventDeliveryAttempts.deliveryId,
        rows.map((row) => row.id)
      )
    )
    .as('ranked');
  const attempts = await db
    .select()
    .from(ranked)
    .where(lte(ranked.rank, WEBHOOK_DELIVERY_ATTEMPTS_SHOWN))
    .orderBy(asc(ranked.deliveryId), asc(ranked.id));
  const byDelivery = new Map<string, WebhookDeliveryAttempt[]>();
  for (const { deliveryId, rank: _rank, ...attempt } of attempts) {
    const list = byDelivery.get(deliveryId) ?? [];
    list.push({
      ...attempt,
      startedAt: Number(attempt.startedAt),
      finishedAt: Number(attempt.finishedAt),
    });
    byDelivery.set(deliveryId, list);
  }
  return rows.map((row) => ({
    ...row,
    attempts: byDelivery.get(row.id) ?? [],
  }));
}

/** One row of `event_deliveries_read_history`: node-postgres answers a `bigint` as text. */
type HistoryRow = {
  id: string;
  event_id: string;
  event_type: string;
  status: EventDeliveryStatus;
  attempt_count: number;
  next_attempt_at: string | number;
  last_status_code: number | null;
  last_error_class: string | null;
  created_at: string | number;
  updated_at: string | number;
  finished_at: string | number | null;
  matches: boolean;
  window_end: boolean;
};

/** A row of the history as a delivery, before its attempts. */
function historyDeliveryOf(
  row: HistoryRow
): Omit<WebhookHistoryDelivery, 'attempts'> {
  return {
    id: row.id,
    eventId: row.event_id,
    eventType: row.event_type,
    status: row.status,
    attemptCount: row.attempt_count,
    nextAttemptAt: Number(row.next_attempt_at),
    lastStatusCode: row.last_status_code,
    lastErrorClass: row.last_error_class,
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
    finishedAt: row.finished_at === null ? null : Number(row.finished_at),
  };
}

/** The advisory lock a realm's creations take in turn, followed by the realm's id. */
const CREATION_LOCK_PREFIX = 'qauth:webhook-subscriptions:create:';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Refuse an id Postgres would refuse with an error (22P02) before it reaches it. */
const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && UUID_PATTERN.test(value);

const isVersion = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;

/** The stored columns of `settings`: plain copies, so no caller object is stored by reference. */
function columnsOf(settings: WebhookSubscriptionSettings) {
  return {
    url: settings.url,
    description: settings.description,
    eventTypes: settings.eventTypes === null ? null : [...settings.eventTypes],
    categories: [...settings.categories],
    enabled: settings.enabled === true,
    disabledReason: settings.enabled === true ? null : settings.disabledReason,
  };
}

/**
 * Factory for the webhook subscription repository (#537).
 *
 * @param defaultDb - The database a call without a transaction runs on.
 */
export function createWebhookSubscriptionsRepository(
  defaultDb: DbClient
): WebhookSubscriptionsRepository {
  const ofRealm = (realmId: string, id: string) =>
    and(
      eq(webhookSubscriptions.realmId, realmId),
      eq(webhookSubscriptions.id, id)
    );

  return {
    async pageByRealm(realmId, page, tx) {
      if (!isUuid(realmId)) return [];
      const after = page.after;
      return (tx ?? defaultDb)
        .select()
        .from(webhookSubscriptions)
        .where(
          and(
            eq(webhookSubscriptions.realmId, realmId),
            after === undefined
              ? undefined
              : or(
                  lt(webhookSubscriptions.createdAt, after.at),
                  and(
                    eq(webhookSubscriptions.createdAt, after.at),
                    lt(webhookSubscriptions.id, after.id)
                  )
                )
          )
        )
        .orderBy(
          desc(webhookSubscriptions.createdAt),
          desc(webhookSubscriptions.id)
        )
        .limit(page.limit);
    },

    async findById(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      const [row] = await (tx ?? defaultDb)
        .select()
        .from(webhookSubscriptions)
        .where(ofRealm(realmId, id))
        .limit(1);
      return row;
    },

    async findByIdForUpdate(realmId, id, tx) {
      if (!isUuid(realmId) || !isUuid(id)) return undefined;
      const [row] = await tx
        .select()
        .from(webhookSubscriptions)
        .where(ofRealm(realmId, id))
        .limit(1)
        .for('no key update');
      return row;
    },

    async countForCreate(realmId, tx) {
      if (!isUuid(realmId)) {
        throw new TypeError(
          'webhookSubscriptions.countForCreate: the realm id must be a UUID'
        );
      }
      // Held to the end of the transaction, so a creation counts the one
      // before it. A statement of its own: the count's snapshot is taken once
      // the lock is held.
      await tx.execute(
        sql`select pg_advisory_xact_lock(hashtextextended(${CREATION_LOCK_PREFIX}::text || (${realmId})::uuid::text, 0))`
      );
      const [row] = await tx
        .select({ held: count() })
        .from(webhookSubscriptions)
        .where(eq(webhookSubscriptions.realmId, realmId));
      return row?.held ?? 0;
    },

    async newId(tx) {
      const { rows } = await tx.execute<{ id: string }>(
        sql`select uuidv7()::text as "id"`
      );
      const id = rows[0]?.id;
      if (id === undefined)
        throw new Error('webhookSubscriptions.newId: uuidv7() returned no row');
      return id;
    },

    async create(realmId, input, tx) {
      if (!isUuid(realmId) || !isUuid(input.id)) {
        throw new TypeError(
          'webhookSubscriptions.create: the realm and subscription ids must be UUIDs'
        );
      }
      const [row] = await (tx ?? defaultDb)
        .insert(webhookSubscriptions)
        .values({
          id: input.id,
          realmId,
          ...columnsOf(input),
          secretRef: input.secretRef,
          createdBy: input.createdBy,
        })
        .returning();
      if (row === undefined)
        throw new Error('webhookSubscriptions.create: no row was written');
      return row;
    },

    async update(realmId, id, settings, options, tx) {
      if (
        !isUuid(realmId) ||
        !isUuid(id) ||
        !isVersion(options.expectedVersion)
      )
        return undefined;
      const [row] = await (tx ?? defaultDb)
        .update(webhookSubscriptions)
        .set({
          ...columnsOf(settings),
          ...(options.resetFailures ? { consecutiveFailures: 0 } : {}),
          version: sql`${webhookSubscriptions.version} + 1`,
          updatedAt: EPOCH_MS_NOW,
        })
        .where(
          and(
            ofRealm(realmId, id),
            eq(webhookSubscriptions.version, options.expectedVersion)
          )
        )
        .returning();
      return row;
    },

    async recordSecretRotation(realmId, id, rotation, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return undefined;
      const [row] = await (tx ?? defaultDb)
        .update(webhookSubscriptions)
        .set({
          secretRef: rotation.secretRef,
          previousSecretExpiresAt: rotation.previousSecretExpiresAt,
          version: sql`${webhookSubscriptions.version} + 1`,
          updatedAt: EPOCH_MS_NOW,
        })
        .where(
          and(
            ofRealm(realmId, id),
            eq(webhookSubscriptions.version, expectedVersion)
          )
        )
        .returning();
      return row;
    },

    async delete(realmId, id, expectedVersion, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !isVersion(expectedVersion))
        return false;
      const removed = await (tx ?? defaultDb)
        .delete(webhookSubscriptions)
        .where(
          and(
            ofRealm(realmId, id),
            eq(webhookSubscriptions.version, expectedVersion)
          )
        )
        .returning({ id: webhookSubscriptions.id });
      return removed.length > 0;
    },

    async listEndedSecretOverlaps(now, limit, tx) {
      if (
        !Number.isSafeInteger(now) ||
        !Number.isSafeInteger(limit) ||
        limit < 1
      )
        return [];
      const rows = await (tx ?? defaultDb)
        .select({
          realmId: webhookSubscriptions.realmId,
          id: webhookSubscriptions.id,
          previousSecretExpiresAt: webhookSubscriptions.previousSecretExpiresAt,
        })
        .from(webhookSubscriptions)
        .where(
          and(
            isNotNull(webhookSubscriptions.previousSecretExpiresAt),
            lte(webhookSubscriptions.previousSecretExpiresAt, now)
          )
        )
        .orderBy(
          asc(webhookSubscriptions.previousSecretExpiresAt),
          asc(webhookSubscriptions.id)
        )
        .limit(limit);
      return rows.map((row) => ({
        realmId: row.realmId,
        id: row.id,
        previousSecretExpiresAt: row.previousSecretExpiresAt as number,
      }));
    },

    async endSecretOverlap(realmId, id, expiresAt, tx) {
      if (!isUuid(realmId) || !isUuid(id) || !Number.isSafeInteger(expiresAt))
        return false;
      const ended = await tx
        .update(webhookSubscriptions)
        .set({ previousSecretExpiresAt: null })
        .where(
          and(
            ofRealm(realmId, id),
            eq(webhookSubscriptions.previousSecretExpiresAt, expiresAt)
          )
        )
        .returning({ id: webhookSubscriptions.id });
      return ended.length > 0;
    },

    async enqueueForEvent(tx, request) {
      if (!isUuid(request.subscriptionId) || !isUuid(request.eventId)) {
        throw new TypeError(
          'webhookSubscriptions.enqueueForEvent: the subscription and event ids must be UUIDs'
        );
      }
      // `events_own_row` returns the event only to the transaction that wrote
      // it (migration 0033), so a subscription cannot be handed another
      // event, and only a subscription of the event's own realm gets the row.
      // The destination is the stored id, as Postgres prints it, whatever
      // spelling the caller passed: one subscription is one destination.
      const result = await tx.execute(sql`
        insert into ${eventDeliveries} (destination_kind, destination_id, event_id, realm_id,
          event_xid, event_seq, event_time, next_attempt_at, created_at, updated_at)
        select ${WEBHOOK_DELIVERY_KIND}, ${webhookSubscriptions.id}::text, "own"."id",
          "own"."realm_id", "own"."xid", "own"."seq", "own"."time", ${request.now},
          ${request.now}, ${request.now}
        from events_own_row(${request.eventId}::uuid) as "own"
        join ${webhookSubscriptions}
          on ${webhookSubscriptions.id} = ${request.subscriptionId}
          and ${webhookSubscriptions.realmId} = "own"."realm_id"
        on conflict on constraint event_deliveries_event_destination_unique do nothing
      `);
      return (result.rowCount ?? 0) > 0;
    },

    async pageDeliveries(realmId, subscriptionId, page, filters = {}, tx) {
      if (!isUuid(realmId) || !isUuid(subscriptionId))
        return { deliveries: [], scannedTo: null };
      const db = tx ?? defaultDb;
      const { rows } = await db.execute<HistoryRow>(sql`
        select "id"::text as "id", "event_id"::text as "event_id", "event_type", "status",
          "attempt_count", "next_attempt_at", "last_status_code", "last_error_class",
          "created_at", "updated_at", "finished_at", "matches", "window_end"
        from "event_deliveries_read_history"(${realmId}::uuid, ${subscriptionId}::uuid,
          ${page.after?.at ?? null}::bigint, ${page.after?.id ?? null}::uuid,
          ${page.limit}::integer, ${filters.status ?? null}::text,
          ${filters.eventTypes === undefined ? null : sql.param([...filters.eventTypes])}::text[])
      `);
      const deliveries = await withAttempts(
        db,
        rows.filter((row) => row.matches).map(historyDeliveryOf)
      );
      // A read that reached the end of its window may have left deliveries
      // behind it, whether that last row is on the page or not.
      const last = rows.at(-1);
      const scannedTo =
        last?.window_end === true
          ? { at: Number(last.created_at), id: last.id }
          : null;
      return { deliveries, scannedTo };
    },

    async latestDeliveries(realmId, ids, tx) {
      const known = ids.filter(isUuid);
      if (!isUuid(realmId) || known.length === 0) return new Map();
      // One descent of idx_event_deliveries_destination_history per subscription.
      const { rows } = await (tx ?? defaultDb).execute<{
        subscription_id: string;
        status: EventDeliveryStatus;
        last_status_code: number | null;
        last_error_class: string | null;
        updated_at: string | number;
      }>(sql`
        select "of"."id"::text as "subscription_id", "latest"."status",
          "latest"."last_status_code", "latest"."last_error_class", "latest"."updated_at"
        from unnest(${sql.param(known)}::uuid[]) as "of"("id")
        cross join lateral (
          select "d"."status", "d"."last_status_code", "d"."last_error_class", "d"."updated_at"
          from ${eventDeliveries} as "d"
          where "d"."destination_kind" = ${WEBHOOK_DELIVERY_KIND}
            and "d"."destination_id" = "of"."id"::text
            and "d"."realm_id" = ${realmId}::uuid
          order by "d"."created_at" desc, "d"."id" desc
          limit 1
        ) as "latest"
      `);
      return new Map(
        rows.map((row) => [
          row.subscription_id,
          {
            status: row.status,
            statusCode: row.last_status_code,
            errorClass: row.last_error_class,
            updatedAt: Number(row.updated_at),
          },
        ])
      );
    },

    async findDelivery(realmId, subscriptionId, deliveryId, tx) {
      if (!isUuid(realmId) || !isUuid(subscriptionId) || !isUuid(deliveryId))
        return undefined;
      const db = tx ?? defaultDb;
      const rows = await db
        .select(DELIVERY_COLUMNS)
        .from(eventDeliveries)
        .where(
          and(
            ofSubscription(realmId, subscriptionId),
            eq(eventDeliveries.id, deliveryId)
          )
        )
        .limit(1);
      const [delivery] = await withAttempts(db, rows);
      return delivery;
    },

    async redeliver(tx, request) {
      if (
        !isUuid(request.realmId) ||
        !isUuid(request.subscriptionId) ||
        !isUuid(request.deliveryId)
      ) {
        return undefined;
      }
      if (!Number.isSafeInteger(request.now) || request.now < 0) {
        throw new TypeError(
          'webhookSubscriptions.redeliver: now must be epoch milliseconds'
        );
      }
      const result = await tx.execute<{
        id: string;
        next_attempt_at: string | number;
      }>(sql`
        select "id", "next_attempt_at"
        from "event_deliveries_redeliver"(${request.realmId}::uuid,
          ${request.subscriptionId}::uuid, ${request.deliveryId}::uuid, ${request.now}::bigint)
      `);
      const [row] = result.rows;
      return row === undefined
        ? undefined
        : { id: row.id, nextAttemptAt: Number(row.next_attempt_at) };
    },
  };
}
