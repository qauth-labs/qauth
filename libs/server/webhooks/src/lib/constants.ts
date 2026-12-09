/**
 * The fixed names of QAuth's webhooks (Standard Webhooks, issue #538).
 */

/**
 * The delivery route's kind: a destination is a webhook subscription
 * (`event_deliveries.destination_kind`). The admin API's `webhooks.test`
 * queues under the same kind (#537).
 */
export const WEBHOOK_DELIVERY_KIND = 'webhook';

/** The egress client's purpose label for a webhook's POST and its address check. */
export const WEBHOOK_EGRESS_PURPOSE = 'webhook';

/** The media type of the POST body: the event's envelope, as JSON. */
export const WEBHOOK_MEDIA_TYPE = 'application/json';

/** The Standard Webhooks headers of every POST. */
export const WEBHOOK_HEADERS = Object.freeze({
  /** The event's id: the same on every attempt and every redelivery of it. */
  id: 'webhook-id',
  /** The attempt's time, in whole Unix seconds: new on every attempt. */
  timestamp: 'webhook-timestamp',
  /** `v1,<base64>`, one per secret, space-separated during a rotation's overlap. */
  signature: 'webhook-signature',
} as const);

/**
 * How many events in a row that fail for good disable a subscription, unless
 * the operator sets WEBHOOK_DISABLE_AFTER_FAILURES.
 */
export const DEFAULT_WEBHOOK_DISABLE_AFTER_FAILURES = 10;

/**
 * The most of the destination's answer the egress client reads, in bytes. A
 * receiver acknowledges a webhook with its status; a longer answer fails the
 * attempt as `response_too_large`. The history keeps 256 characters of it.
 */
export const WEBHOOK_MAX_RESPONSE_BYTES = 64 * 1024;

/**
 * The error classes of an attempt that the route records. Every class is a
 * short word the delivery history shows; none is a message.
 *
 * The destination's own failures, which count towards disabling it:
 *
 * - `http_status`: it answered with a status other than `2xx`.
 * - `destination_blocked`: the egress client refused its address (private,
 *   loopback, link-local and the like) when this attempt resolved it.
 *   Nothing was sent.
 * - `redirect`: it answered with a redirect. No redirect is followed.
 * - `destination_timeout`, `network`: no complete answer within the egress
 *   client's time caps, or the connection failed. Not the delivery role's own
 *   `timeout`, which ends an attempt that ran past its deadline anywhere,
 *   the signer included, and does not count.
 * - `response_too_large`: its answer was longer than
 *   {@link WEBHOOK_MAX_RESPONSE_BYTES}.
 *
 * The route's own refusals, which do not count: the subscription is gone,
 * disabled or of another realm, or no longer takes the event; the egress
 * client refuses its URL's form (`url_refused`), which only a change of the
 * egress policy causes, as the admin API admits only `https` URLs without
 * credentials; the body is longer than the egress client sends; the egress
 * client had no room.
 */
export const WEBHOOK_ERROR_CLASSES = Object.freeze({
  httpStatus: 'http_status',
  destinationBlocked: 'destination_blocked',
  redirect: 'redirect',
  destinationTimeout: 'destination_timeout',
  network: 'network',
  responseTooLarge: 'response_too_large',
  subscriptionDeleted: 'subscription_deleted',
  subscriptionDisabled: 'subscription_disabled',
  realmMismatch: 'realm_mismatch',
  eventNotOffered: 'event_not_offered',
  requestTooLarge: 'request_too_large',
  urlRefused: 'url_refused',
  busy: 'busy',
} as const);

/**
 * The classes of a delivery that failed for good that count towards
 * disabling its subscription: the destination's own failures. A failure of
 * QAuth's (the route refused, threw or could not read the event) never
 * disables a receiver.
 */
export const WEBHOOK_COUNTED_FAILURES: ReadonlySet<string> = new Set([
  WEBHOOK_ERROR_CLASSES.httpStatus,
  WEBHOOK_ERROR_CLASSES.destinationBlocked,
  WEBHOOK_ERROR_CLASSES.redirect,
  WEBHOOK_ERROR_CLASSES.destinationTimeout,
  WEBHOOK_ERROR_CLASSES.network,
  WEBHOOK_ERROR_CLASSES.responseTooLarge,
]);

/** The event `webhooks.test` writes, sent to its subscription whatever its filters. */
export const WEBHOOK_TEST_EVENT = 'urn:qauth:event:webhook.test:v1-rc.0';
