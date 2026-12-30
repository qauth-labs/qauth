import type { WebhookEventCategory } from '../lib/schema/webhook-subscriptions';

/**
 * The webhook route's view of `webhook_subscriptions` (issue #538), as the
 * delivery role's database user reads it: where a subscription sends, which
 * events, and whether it is enabled. Never its secret reference, which only
 * the signer resolves.
 */

/** An enabled subscription, as the fan-out lists it. */
export interface WebhookDestination {
  readonly id: string;
  readonly realmId: string;
  /** The event types it takes; `null` takes every type of its categories. */
  readonly eventTypes: readonly string[] | null;
  readonly categories: readonly WebhookEventCategory[];
}

/**
 * A subscription as one delivery attempt reads it, whatever its state, with
 * its filters as they are now: a retry hours later sends only what it still
 * takes.
 */
export interface WebhookSubscriptionForDelivery extends WebhookDestination {
  /** Where the attempt POSTs: an `https` URL an admin set. */
  readonly url: string;
  readonly enabled: boolean;
  /** Its realm's name, which the egress allowlist's entries name. */
  readonly realmName: string;
}

/** A delivery that has finished for good, as the sender's count takes it. */
export interface WebhookFinishedDelivery {
  readonly realmId: string;
  readonly subscriptionId: string;
  /** Delivered, or failed after every retry. */
  readonly delivered: boolean;
  /** When it finished, in epoch milliseconds. */
  readonly at: number;
  /** How many failed events in a row disable the subscription (WEBHOOK_DISABLE_AFTER_FAILURES). */
  readonly disableAfter: number;
}

/** What the count did. */
export interface WebhookDeliveryCount {
  /** This delivery disabled the subscription, and its event was written. */
  readonly disabled: boolean;
  /** The failed events in a row, after this one. */
  readonly consecutiveFailures: number;
}

/** The delivery role's reads and the one write of `webhook_subscriptions`. */
export interface WebhookDestinationsRepository {
  /** The enabled subscriptions, every realm's. */
  listDestinations(): Promise<WebhookDestination[]>;
  /** One subscription, or `undefined` when it no longer exists. */
  findForDelivery(
    id: string
  ): Promise<WebhookSubscriptionForDelivery | undefined>;
  /**
   * Count one finished delivery: a delivered one starts the run of failures
   * again; a failed one adds to it, and the one that reaches
   * `disableAfter` disables the subscription with the reason
   * `consecutive_failures` and writes `webhook.subscription_disabled`, in
   * one transaction. `undefined` when the subscription is gone.
   */
  recordFinished(
    delivery: WebhookFinishedDelivery
  ): Promise<WebhookDeliveryCount | undefined>;
}
