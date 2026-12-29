import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';

/**
 * THE WEBHOOK SUBSCRIPTION REPRESENTATION OF THE ADMIN API (ADR-019
 * Decisions 7 to 9, issue #537): a subscription of a realm
 * (`webhook_subscriptions`) as an admin reads it, and the state its
 * operations render and bind an approval to.
 *
 * It shows where the realm's events are sent, which of them, whether the
 * subscription is enabled, when a rotation's previous secret stops signing,
 * the delivery failures and the row's version, which is its `ETag`. It never
 * shows a signing secret: the answers of `webhooks.create` and
 * `webhooks.rotateSecret` carry the new one, once, beside it.
 *
 * It also shows a subscription's delivery history (#538): each delivery of an
 * event and its attempts, with their status codes, error classes and the
 * start of each answer. Never a signature, a header or a whole answer. A read
 * of a subscription shows its newest delivery beside it (#1509), kept out of
 * the state above: a delivery is no change of the subscription, so it moves no
 * version and is in no diff.
 *
 * Kept apart from the definitions (`./operations.ts`), which the operation
 * registry imports, and from the routes: it imports no environment.
 */

const isoTime = z.iso.datetime();

/** What `eventTypes` holds for a subscription that receives every type its categories admit. */
export const ALL_EVENT_TYPES = 'all';

/** The reason a subscription an admin disabled carries. */
export const DISABLED_BY_ADMIN = 'disabled_by_admin';

/** The webhook subscription representation. */
export const adminWebhookSubscriptionSchema = z
  .object({
    id: z.uuid().meta({
      description:
        "The id the admin API names the subscription by. Each delivery's webhook-id header is the event's id, not this one.",
    }),
    url: z.string().meta({
      description:
        'The destination, an https URL with no user name or password, which every delivery is POSTed to.',
    }),
    description: z.string().nullable().meta({
      description:
        'What the subscription is for, as an admin wrote it; null when none was.',
    }),
    eventTypes: z
      .union([z.literal(ALL_EVENT_TYPES), z.array(z.string())])
      .meta({
        description:
          'The event types sent, by their identifier (urn:qauth:event:…), or all: every type of the categories below. webhook.test is sent only by webhooks.test, whatever this says.',
      }),
    categories: z.array(z.enum(['user', 'admin'])).meta({
      description:
        'The event categories sent: user, the events of what people and clients do, and admin, the changes admins make, each diff masked. An event is sent when its category is listed and eventTypes admits its type.',
    }),
    enabled: z.boolean().meta({
      description:
        'Whether events are sent. A disabled subscription receives nothing.',
    }),
    disabledReason: z.string().nullable().meta({
      description:
        'Why the subscription is disabled, as a snake_case code: disabled_by_admin, or consecutive_failures when the sender disabled it after WEBHOOK_DISABLE_AFTER_FAILURES events in a row (10 by default) failed for good, and recorded webhook.subscription_disabled. The set may grow. null while it is enabled.',
    }),
    previousSecretExpiresAt: isoTime.nullable().meta({
      description:
        'While a rotation’s overlap runs, when the secret it replaced stops signing: until then each delivery carries a signature by each secret, so the receiver can switch without a gap. null when one secret signs.',
    }),
    failures: z
      .object({
        consecutive: z.int().min(0).meta({
          description:
            'The events whose delivery failed for good, after every attempt, since the last one that was delivered.',
        }),
        total: z
          .int()
          .min(0)
          .meta({ description: 'Every event whose delivery failed for good.' }),
        lastFailureAt: isoTime.nullable().meta({
          description:
            'When the last delivery failed for good; null when none has.',
        }),
      })
      .meta({
        description:
          'The delivery failures the sender counted: only the destination’s own (a status other than 2xx, a refused address, a redirect, no answer in time, a network failure, an answer over 64 KiB), not the failures QAuth knows to be its own.',
      }),
    createdBy: z.uuid().nullable().meta({
      description:
        'The admin account that created the subscription; null once that account is deleted.',
    }),
    version: z.int().min(1).meta({
      description:
        'Raised by one with every admin change, a rotation included, and when the sender disables it: the subscription’s ETag.',
    }),
    createdAt: isoTime,
    updatedAt: isoTime,
  })
  .meta({ id: 'AdminWebhookSubscription' });

/** A webhook subscription, as the admin API shows it. */
export type AdminWebhookSubscription = z.infer<
  typeof adminWebhookSubscriptionSchema
>;

/** One `webhook_subscriptions` row, as the repository returns it. */
export type WebhookSubscriptionRecord = NonNullable<
  Awaited<
    ReturnType<
      FastifyInstance['repositories']['webhookSubscriptions']['findById']
    >
  >
>;

/** The representation of a stored subscription: plain copies, never the row's own objects. */
export function adminWebhookSubscriptionOf(
  row: WebhookSubscriptionRecord
): AdminWebhookSubscription {
  return {
    id: row.id,
    url: row.url,
    description: row.description,
    eventTypes: row.eventTypes === null ? ALL_EVENT_TYPES : [...row.eventTypes],
    categories: [...row.categories],
    enabled: row.enabled,
    disabledReason: row.enabled ? null : row.disabledReason,
    previousSecretExpiresAt:
      row.previousSecretExpiresAt === null
        ? null
        : rfc3339(row.previousSecretExpiresAt),
    failures: {
      consecutive: row.consecutiveFailures,
      total: row.failureCount,
      lastFailureAt:
        row.lastFailureAt === null ? null : rfc3339(row.lastFailureAt),
    },
    createdBy: row.createdBy,
    version: row.version,
    createdAt: rfc3339(row.createdAt),
    updatedAt: rfc3339(row.updatedAt),
  };
}

/**
 * The version of a subscription: its row version, raised by one with every
 * admin change, as the opaque value of its `ETag`. An approval approves a
 * request against that version only.
 */
export function adminWebhookSubscriptionVersion(
  subscription: Pick<AdminWebhookSubscription, 'version'>
): string {
  return String(subscription.version);
}

/**
 * A subscription with the secret its call generated: the answer of
 * `webhooks.create` and `webhooks.rotateSecret`, the only ones that carry it.
 */
export const adminWebhookSubscriptionWithSecretSchema =
  adminWebhookSubscriptionSchema
    .extend({
      secret: z.string().meta({
        description:
          'The new signing secret in the Standard Webhooks form, whsec_ and the base64 of its 32 bytes: answered here once and never again. The receiver verifies each delivery’s webhook-signature with it.',
      }),
    })
    .meta({ id: 'AdminWebhookSubscriptionWithSecret' });

/** Where the newest delivery of a subscription stands (#1509). */
const lastDeliverySchema = z
  .object({
    status: z.enum(['pending', 'delivered', 'failed']).meta({
      description:
        'pending while attempts remain, delivered, or failed for good.',
    }),
    statusCode: z.int().min(100).max(599).nullable().meta({
      description:
        'The HTTP status the destination answered its latest attempt with; null when it did not answer, or no attempt ran yet.',
    }),
    errorClass: z.string().nullable().meta({
      description:
        'Why its latest attempt failed, as a snake_case word, as in the delivery history; null when it did not fail, or no attempt ran yet.',
    }),
    updatedAt: isoTime.meta({
      description: 'When it last changed: queued, attempted or finished.',
    }),
  })
  .meta({ id: 'AdminWebhookLastDelivery' });

/**
 * A subscription as `webhooks.list` and `webhooks.get` answer it: with its
 * newest delivery. A write answers the subscription alone.
 */
export const adminWebhookSubscriptionReadSchema = adminWebhookSubscriptionSchema
  .extend({
    lastDelivery: lastDeliverySchema.nullable().meta({
      description:
        'Where the newest delivery to the subscription stands; null when nothing was sent to it, or its events are deleted. It is no part of the ETag.',
    }),
  })
  .meta({ id: 'AdminWebhookSubscriptionRead' });

/** A subscription as a read answers it. */
export type AdminWebhookSubscriptionRead = z.infer<
  typeof adminWebhookSubscriptionReadSchema
>;

/** Where a subscription's newest delivery stands, as the repository returns it. */
type LatestWebhookDeliveryRecord =
  Awaited<
    ReturnType<
      FastifyInstance['repositories']['webhookSubscriptions']['latestDeliveries']
    >
  > extends ReadonlyMap<string, infer Latest>
    ? Latest
    : never;

/** `subscription` as a read answers it, with its newest delivery. */
export function adminWebhookSubscriptionReadOf(
  subscription: AdminWebhookSubscription,
  latest: LatestWebhookDeliveryRecord | undefined
): AdminWebhookSubscriptionRead {
  return {
    ...subscription,
    lastDelivery:
      latest === undefined
        ? null
        : {
            status: latest.status,
            statusCode: latest.statusCode,
            errorClass: latest.errorClass,
            updatedAt: rfc3339(latest.updatedAt),
          },
  };
}

/** One attempt of a delivery, as the delivery history keeps it (#538). */
export const adminWebhookDeliveryAttemptSchema = z
  .object({
    attempt: z.int().min(1).meta({
      description:
        'The attempt’s number in its run: 1 for the first. A redelivery starts a new run at 1; the list keeps the order the attempts ran in.',
    }),
    result: z.enum(['delivered', 'retry', 'failed']).meta({
      description:
        'delivered; retry, failed and tried again later; or failed, failed for good, after the last attempt or on a refusal no retry changes.',
    }),
    statusCode: z.int().min(100).max(599).nullable().meta({
      description:
        'The HTTP status the destination answered; null when it did not answer.',
    }),
    errorClass: z.string().nullable().meta({
      description:
        'Why the attempt failed, as a snake_case word, such as http_status, destination_blocked (the destination’s address was refused when this attempt resolved it, and nothing was sent), redirect, destination_timeout or network; null when it was delivered. The set may grow.',
    }),
    responseExcerpt: z.string().nullable().meta({
      description:
        'At most the first 256 characters of the destination’s answer, its control characters turned into spaces; never the whole answer. null when it answered nothing.',
    }),
    startedAt: isoTime,
    finishedAt: isoTime,
  })
  .meta({ id: 'AdminWebhookDeliveryAttempt' });

/** One delivery of an event to a subscription, with its latest attempts (#538). */
export const adminWebhookDeliverySchema = z
  .object({
    id: z
      .uuid()
      .meta({ description: 'The delivery: what a redelivery names.' }),
    eventId: z.uuid().meta({
      description:
        'The event sent: the webhook-id header of every attempt, and the body’s id. The event API reads it.',
    }),
    eventType: z.string().meta({
      description:
        'The event’s type, by its identifier (urn:qauth:event:…): webhook.test for a test event.',
    }),
    status: z.enum(['pending', 'delivered', 'failed']).meta({
      description:
        'pending while attempts remain, delivered, or failed for good. Only a finished delivery is sent again.',
    }),
    attemptCount: z.int().min(0).meta({
      description:
        'The attempts of its current run, the one in progress included.',
    }),
    nextAttemptAt: isoTime.nullable().meta({
      description:
        'While it is pending, when its next attempt is due; null once it finished.',
    }),
    finishedAt: isoTime.nullable().meta({
      description:
        'When it was delivered or failed for good; null while it is pending.',
    }),
    createdAt: isoTime,
    updatedAt: isoTime,
    attempts: z.array(adminWebhookDeliveryAttemptSchema).meta({
      description:
        'Its latest 50 attempts, oldest first: each with its time, result, status code, error class and the start of the answer.',
    }),
  })
  .meta({ id: 'AdminWebhookDelivery' });

/** A delivery, as the admin API shows it. */
export type AdminWebhookDelivery = z.infer<typeof adminWebhookDeliverySchema>;

/** One delivery of the history, as the repository returns it. */
export type WebhookDeliveryRecord = Awaited<
  ReturnType<
    FastifyInstance['repositories']['webhookSubscriptions']['pageDeliveries']
  >
>['deliveries'][number];

/** The representation of a stored delivery: plain copies, never the row's own objects. */
export function adminWebhookDeliveryOf(
  row: WebhookDeliveryRecord
): AdminWebhookDelivery {
  const pending = row.status === 'pending';
  return {
    id: row.id,
    eventId: row.eventId,
    eventType: row.eventType,
    status: row.status,
    attemptCount: row.attemptCount,
    nextAttemptAt: pending ? rfc3339(row.nextAttemptAt) : null,
    finishedAt: row.finishedAt === null ? null : rfc3339(row.finishedAt),
    createdAt: rfc3339(row.createdAt),
    updatedAt: rfc3339(row.updatedAt),
    attempts: row.attempts.map((attempt) => ({
      attempt: attempt.attempt,
      result: attempt.result,
      statusCode: attempt.statusCode,
      errorClass: attempt.errorClass,
      responseExcerpt: attempt.responseExcerpt,
      startedAt: rfc3339(attempt.startedAt),
      finishedAt: rfc3339(attempt.finishedAt),
    })),
  };
}
