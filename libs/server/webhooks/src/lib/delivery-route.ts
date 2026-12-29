import {
  type EgressClient,
  type EgressLimits,
  isEgressError,
} from '@qauth-labs/server-egress';
import {
  type Delivery,
  type DeliveryFinish,
  type DeliveryOutcome,
  type DeliveryRoute,
  responseExcerptOf,
  type RouteDestination,
} from '@qauth-labs/server-event-delivery';

import {
  DEFAULT_WEBHOOK_DISABLE_AFTER_FAILURES,
  WEBHOOK_COUNTED_FAILURES,
  WEBHOOK_DELIVERY_KIND,
  WEBHOOK_EGRESS_PURPOSE,
  WEBHOOK_ERROR_CLASSES,
  WEBHOOK_HEADERS,
  WEBHOOK_MAX_RESPONSE_BYTES,
  WEBHOOK_MEDIA_TYPE,
  WEBHOOK_TEST_EVENT,
} from './constants';

/** The event categories a subscription filters on. */
export type WebhookEventCategory = 'user' | 'admin';

/** An enabled subscription, as the fan-out lists it. */
export interface WebhookDestinationRecord {
  readonly id: string;
  readonly realmId: string;
  /** The event types it takes; `null` takes every type of its categories. */
  readonly eventTypes: readonly string[] | null;
  readonly categories: readonly WebhookEventCategory[];
}

/** A subscription as one attempt reads it, whatever its state. */
export interface WebhookSubscriptionRecord extends WebhookDestinationRecord {
  /** The `https` URL an admin set: the egress client checks it again at every attempt. */
  readonly url: string;
  readonly enabled: boolean;
  /** Its realm's name, which the egress allowlist's entries name. */
  readonly realmName: string;
}

/**
 * Where the route reads its subscriptions and counts their finished
 * deliveries: the delivery role's view of `webhook_subscriptions`. It holds
 * no secret: only the signer resolves a subscription's secrets.
 */
export interface WebhookSubscriptionSource {
  /** The enabled subscriptions, every realm's. */
  listDestinations(): Promise<readonly WebhookDestinationRecord[]>;
  /** One subscription, or `undefined` once it no longer exists. */
  findForDelivery(id: string): Promise<WebhookSubscriptionRecord | undefined>;
  /**
   * Count one event that finished for the subscription: a delivered one
   * starts the run of failures again; a failed one adds to it, and the one
   * that reaches `disableAfter` disables the subscription and records
   * `webhook.subscription_disabled`, in one transaction.
   */
  recordFinished(delivery: {
    readonly realmId: string;
    readonly subscriptionId: string;
    readonly delivered: boolean;
    readonly at: number;
    readonly disableAfter: number;
  }): Promise<
    | { readonly disabled: boolean; readonly consecutiveFailures: number }
    | undefined
  >;
}

/** What the route logs: a subscription it disabled. */
export interface WebhookRouteLogger {
  warn(details: Record<string, unknown>, message: string): void;
}

/** Options of {@link createWebhookRoute}. */
export interface WebhookRouteOptions {
  readonly subscriptions: WebhookSubscriptionSource;
  /** The SSRF-safe egress client: every POST goes through it, and it checks the address again. */
  readonly egress: Pick<EgressClient, 'request'>;
  /**
   * How many events in a row that fail for good disable a subscription
   * (WEBHOOK_DISABLE_AFTER_FAILURES); {@link DEFAULT_WEBHOOK_DISABLE_AFTER_FAILURES}
   * when absent.
   */
  readonly disableAfterFailures?: number;
  /** Caps of a POST, over the route's own (no redirect, a 64 KiB answer). */
  readonly limits?: Partial<EgressLimits>;
  /** Now, in epoch milliseconds; `Date.now` unless a test sets it. */
  readonly now?: () => number;
  readonly log?: WebhookRouteLogger;
}

const DEFAULT_LIMITS: Partial<EgressLimits> = {
  maxRedirects: 0,
  maxResponseBytes: WEBHOOK_MAX_RESPONSE_BYTES,
};

/** A refusal no retry changes: the delivery ends `failed` at once. */
const dropped = (errorClass: string): DeliveryOutcome => ({
  ok: false,
  errorClass,
  retry: false,
});

/** Whether the subscription takes the event now, as the fan-out would choose it. */
function offered(
  subscription: WebhookSubscriptionRecord,
  event: {
    readonly type: string;
    readonly category: string;
    readonly subject?: { readonly type: string; readonly id: string };
  }
): boolean {
  // `webhooks.test` queues its event for its own subscription alone, whatever
  // its filters.
  if (event.type === WEBHOOK_TEST_EVENT) {
    return (
      event.subject?.type === 'webhook_subscription' &&
      event.subject.id === subscription.id
    );
  }
  if (!(subscription.categories as readonly string[]).includes(event.category))
    return false;
  return (
    subscription.eventTypes === null ||
    subscription.eventTypes.includes(event.type)
  );
}

/** The error class of an egress failure, and whether a later attempt may fare otherwise. */
function egressFailure(
  reason: string,
  outcome: 'blocked' | 'failed'
): DeliveryOutcome {
  if (outcome === 'blocked') {
    switch (reason) {
      // An address may resolve elsewhere later. A URL's form never changes,
      // and refusing it is the egress policy's doing, not the receiver's.
      case 'address':
        return {
          ok: false,
          errorClass: WEBHOOK_ERROR_CLASSES.destinationBlocked,
        };
      case 'redirect':
        return { ok: false, errorClass: WEBHOOK_ERROR_CLASSES.redirect };
      case 'size':
        return dropped(WEBHOOK_ERROR_CLASSES.requestTooLarge);
      default:
        return dropped(WEBHOOK_ERROR_CLASSES.urlRefused);
    }
  }
  switch (reason) {
    case 'timeout':
      return {
        ok: false,
        errorClass: WEBHOOK_ERROR_CLASSES.destinationTimeout,
      };
    case 'size':
      return { ok: false, errorClass: WEBHOOK_ERROR_CLASSES.responseTooLarge };
    case 'busy':
      return { ok: false, errorClass: WEBHOOK_ERROR_CLASSES.busy };
    default:
      return { ok: false, errorClass: WEBHOOK_ERROR_CLASSES.network };
  }
}

/**
 * The webhook delivery route (Standard Webhooks, issue #538), run by the
 * delivery role (ADR-019 Decision 8; ADR-020 §4).
 *
 * - **What it sends.** Each enabled subscription is a destination taking the
 *   event types and categories it lists; `webhooks.test` queues its event for
 *   one subscription itself. The body is the event's envelope as JSON, the
 *   exact bytes the signature covers.
 * - **Checked again at send time.** A delivery may wait in the queue, retried
 *   for hours: before each attempt the route reads the subscription as it is
 *   now. A deleted or disabled subscription, one of another realm, or one that
 *   no longer takes the event ends the delivery at once.
 * - **The headers.** `webhook-id` is the event's id, the same on every retry
 *   and redelivery; `webhook-timestamp` is this attempt's time in Unix
 *   seconds; `webhook-signature` is `v1,<base64 HMAC-SHA256>` over
 *   `id.timestamp.body`, one per secret, both during a rotation's overlap.
 *   The signer signs: the route holds no secret, and asks again at every
 *   attempt, so every retry carries a fresh timestamp and signature.
 * - **The POST.** Through the egress client, which resolves the URL's host
 *   again at every attempt and refuses a private, loopback or link-local
 *   address (`destination_blocked`): nothing is sent then. The subscription's
 *   URL is an admin's, so the deployment's allowlist may admit it for the
 *   realm it names. No redirect is followed: a redirect fails the attempt
 *   (`redirect`), as following one would resend, or turn the POST into a
 *   GET. The answer is read up to 64 KiB, within the egress client's time
 *   caps.
 * - **Outcomes.** A `2xx` delivers. Any other status, a refused address, a
 *   redirect, no answer in time or a network failure is retried on the delivery
 *   role's schedule. The first 256 characters of the answer, cleaned, go to
 *   the delivery history; never the whole answer.
 * - **Disabling.** Once an event has finished for good, the route counts it:
 *   a delivered one starts the subscription's run of failures again; one that
 *   failed after every retry adds to it, and the one that reaches
 *   `disableAfterFailures` disables the subscription (`consecutive_failures`)
 *   and records `webhook.subscription_disabled`. Only the destination's own
 *   failures count (`WEBHOOK_COUNTED_FAILURES`), never QAuth's.
 */
export function createWebhookRoute(
  options: WebhookRouteOptions
): DeliveryRoute {
  const limits = { ...DEFAULT_LIMITS, ...options.limits };
  const now = options.now ?? Date.now;
  const disableAfter =
    options.disableAfterFailures ?? DEFAULT_WEBHOOK_DISABLE_AFTER_FAILURES;
  if (!Number.isSafeInteger(disableAfter) || disableAfter < 1) {
    throw new TypeError(
      'createWebhookRoute: disableAfterFailures must be a positive integer'
    );
  }

  return {
    kind: WEBHOOK_DELIVERY_KIND,

    async destinations(): Promise<RouteDestination[]> {
      const subscriptions = await options.subscriptions.listDestinations();
      return subscriptions.map((subscription) => ({
        id: subscription.id,
        realmId: subscription.realmId,
        categories: [...subscription.categories],
        ...(subscription.eventTypes === null
          ? {}
          : { types: [...subscription.eventTypes] }),
      }));
    },

    async deliver(delivery, event, context): Promise<DeliveryOutcome> {
      const subscription = await options.subscriptions.findForDelivery(
        delivery.destinationId
      );
      if (subscription === undefined)
        return dropped(WEBHOOK_ERROR_CLASSES.subscriptionDeleted);
      if (
        subscription.realmId !== delivery.realmId ||
        event.realm !== subscription.realmId
      ) {
        return dropped(WEBHOOK_ERROR_CLASSES.realmMismatch);
      }
      if (!subscription.enabled)
        return dropped(WEBHOOK_ERROR_CLASSES.subscriptionDisabled);
      if (!offered(subscription, event))
        return dropped(WEBHOOK_ERROR_CLASSES.eventNotOffered);

      // The exact bytes sent are the bytes signed.
      const body = Buffer.from(JSON.stringify(event), 'utf8');
      const timestamp = Math.floor(now() / 1000);
      const signature = await context.signer.signWebhook({
        realmId: subscription.realmId,
        subscriptionId: subscription.id,
        id: event.id,
        timestamp,
        body,
      });

      let status: number;
      let answer: Buffer;
      try {
        const response = await options.egress.request({
          method: 'POST',
          url: subscription.url,
          headers: {
            'content-type': WEBHOOK_MEDIA_TYPE,
            [WEBHOOK_HEADERS.id]: event.id,
            [WEBHOOK_HEADERS.timestamp]: String(timestamp),
            [WEBHOOK_HEADERS.signature]: signature,
          },
          body,
          purpose: WEBHOOK_EGRESS_PURPOSE,
          // An admin set the URL: the allowlist may admit it, for its realm.
          source: 'admin',
          realm: subscription.realmName,
          limits,
        });
        status = response.status;
        answer = response.body;
      } catch (error) {
        if (!isEgressError(error)) throw error;
        return egressFailure(error.reason, error.outcome);
      }

      const responseExcerpt = responseExcerptOf(answer);
      const excerpt = responseExcerpt === undefined ? {} : { responseExcerpt };
      if (status >= 200 && status < 300)
        return { ok: true, statusCode: status, ...excerpt };
      return {
        ok: false,
        statusCode: status,
        errorClass: WEBHOOK_ERROR_CLASSES.httpStatus,
        ...excerpt,
      };
    },

    async finished(delivery: Delivery, finish: DeliveryFinish): Promise<void> {
      // QAuth's own failures never count against a receiver.
      if (
        finish.result === 'failed' &&
        !WEBHOOK_COUNTED_FAILURES.has(finish.errorClass)
      )
        return;
      const count = await options.subscriptions.recordFinished({
        realmId: delivery.realmId,
        subscriptionId: delivery.destinationId,
        delivered: finish.result === 'delivered',
        at: finish.at,
        disableAfter,
      });
      if (count?.disabled) {
        options.log?.warn(
          {
            realmId: delivery.realmId,
            subscriptionId: delivery.destinationId,
            consecutiveFailures: count.consecutiveFailures,
          },
          'a webhook subscription was disabled after too many failed events in a row'
        );
      }
    },
  };
}
