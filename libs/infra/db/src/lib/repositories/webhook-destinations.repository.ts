import { asc, eq, sql } from 'drizzle-orm';

import type {
  Database,
  DbTransaction,
  EventRowToWrite,
  EventsRepository,
  WebhookDestinationsRepository,
  WebhookSubscriptionForDelivery,
} from '../../types';
import { realms } from '../schema/core';
import { webhookSubscriptions } from '../schema/webhook-subscriptions';
import { createEventsRepository } from './events.repository';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && UUID_PATTERN.test(value);

/** The event of a subscription the sender disabled (`@qauth-labs/shared-events`). */
const SUBSCRIPTION_DISABLED_EVENT =
  'urn:qauth:event:webhook.subscription_disabled:v1-rc.0';

/** The most failed events in a row a subscription may be allowed (WEBHOOK_DISABLE_AFTER_FAILURES). */
const DISABLE_AFTER_MAX = 1_000_000;

/**
 * Stores the `webhook.subscription_disabled` row through
 * `events_append_webhook_subscription_disabled` (migration 0094): the
 * delivery role holds no `INSERT` on `events` (ADR-019 Decision 8), and the
 * function writes this one event, of a subscription the same transaction
 * disabled, and no other.
 */
async function appendSubscriptionDisabled(
  tx: DbTransaction,
  row: EventRowToWrite
): Promise<void> {
  const json = (value: unknown) =>
    value === null ? null : JSON.stringify(value);
  await tx.execute(sql`
    select "events_append_webhook_subscription_disabled"(
      ${row.id}::uuid, ${row.realmId}::uuid, ${row.category}::varchar, ${row.type}::varchar,
      ${row.time}::bigint, ${row.actorType}::varchar, ${row.actorId}::varchar,
      ${json(row.actorDelegationChain)}::jsonb, ${row.subjectType}::varchar,
      ${row.subjectId}::varchar, ${row.clientId}::varchar, ${row.requestId}::varchar,
      ${row.requestIp}::varchar, ${row.requestUserAgent}::varchar, ${json(row.data)}::jsonb,
      ${row.schemaVersion}::smallint, ${row.prevHash ?? null}::bytea, ${row.hash ?? null}::bytea)
  `);
}

/** Options of {@link createWebhookDestinationsRepository}. */
export interface WebhookDestinationsRepositoryOptions {
  /** Writes the disable event; the repository builds its own on `db` when absent. */
  readonly events?: Pick<EventsRepository, 'emit'>;
}

/**
 * Factory for the webhook route's reads and count of `webhook_subscriptions`
 * (issue #538). It runs as the delivery role's database user, so it reads
 * only the columns `EVENT_DELIVERY_COLUMNS` grants it, changes a
 * subscription only through `webhook_subscriptions_record_delivery`, and
 * writes the event of one it disabled only through
 * `events_append_webhook_subscription_disabled` (migration 0094).
 *
 * @param db - The delivery role's database
 */
export function createWebhookDestinationsRepository(
  db: Database,
  options: WebhookDestinationsRepositoryOptions = {}
): WebhookDestinationsRepository {
  const events = options.events ?? createEventsRepository(db);

  return {
    async listDestinations() {
      return db
        .select({
          id: webhookSubscriptions.id,
          realmId: webhookSubscriptions.realmId,
          eventTypes: webhookSubscriptions.eventTypes,
          categories: webhookSubscriptions.categories,
        })
        .from(webhookSubscriptions)
        .where(eq(webhookSubscriptions.enabled, true))
        .orderBy(asc(webhookSubscriptions.id));
    },

    async findForDelivery(
      id
    ): Promise<WebhookSubscriptionForDelivery | undefined> {
      // Refuse an id that is not a UUID before it reaches Postgres (22P02).
      if (!isUuid(id)) return undefined;
      const [row] = await db
        .select({
          id: webhookSubscriptions.id,
          realmId: webhookSubscriptions.realmId,
          eventTypes: webhookSubscriptions.eventTypes,
          categories: webhookSubscriptions.categories,
          url: webhookSubscriptions.url,
          enabled: webhookSubscriptions.enabled,
          realmName: realms.name,
        })
        .from(webhookSubscriptions)
        .innerJoin(realms, eq(realms.id, webhookSubscriptions.realmId))
        .where(eq(webhookSubscriptions.id, id));
      return row;
    },

    async recordFinished(delivery) {
      if (!isUuid(delivery.realmId) || !isUuid(delivery.subscriptionId)) {
        throw new TypeError(
          'webhookDestinations.recordFinished: the realm and subscription ids must be UUIDs'
        );
      }
      if (!Number.isSafeInteger(delivery.at) || delivery.at < 0) {
        throw new TypeError(
          'webhookDestinations.recordFinished: at must be epoch milliseconds'
        );
      }
      if (
        !Number.isSafeInteger(delivery.disableAfter) ||
        delivery.disableAfter < 1 ||
        delivery.disableAfter > DISABLE_AFTER_MAX
      ) {
        throw new TypeError(
          `webhookDestinations.recordFinished: disableAfter must be an integer from 1 to ${DISABLE_AFTER_MAX}`
        );
      }
      return db.transaction(async (tx) => {
        const result = await tx.execute<{
          disabled: boolean;
          failures: number;
        }>(sql`
          select "disabled", "failures"
          from "webhook_subscriptions_record_delivery"(${delivery.realmId}::uuid,
            ${delivery.subscriptionId}::uuid, ${delivery.delivered}::boolean,
            ${delivery.at}::bigint, ${delivery.disableAfter}::integer)
        `);
        const [row] = result.rows;
        if (row === undefined) return undefined;
        const count = {
          disabled: row.disabled,
          consecutiveFailures: Number(row.failures),
        };
        if (count.disabled) {
          // In the transaction that disabled it: the event is written exactly
          // when the subscription was.
          await events.emit(
            tx as DbTransaction,
            {
              type: SUBSCRIPTION_DISABLED_EVENT,
              realm: delivery.realmId,
              actor: { type: 'system' },
              subject: {
                type: 'webhook_subscription',
                id: delivery.subscriptionId,
              },
              data: {
                reason: 'consecutive_failures',
                consecutiveFailures: count.consecutiveFailures,
              },
            },
            { write: appendSubscriptionDisabled }
          );
        }
        return count;
      });
    },
  };
}
