/**
 * What both the server and the console's pages need of the webhook screens (#1509), with nothing of
 * the server's: the paths, the tabs, a delivery's results, and which event type is the test's.
 */

/** The page of the realm's webhooks. */
export const WEBHOOKS_PATH = '/webhooks';

/** The page that adds a webhook. */
export const NEW_WEBHOOK_PATH = '/webhooks/new';

/** The page of one webhook. */
export const webhookPath = (subscriptionId: string): string =>
  `${WEBHOOKS_PATH}/${encodeURIComponent(subscriptionId)}`;

/** The tabs of a webhook's page. */
export const WEBHOOK_TABS = ['settings', 'deliveries'] as const;

/** A tab of {@link WEBHOOK_TABS}. */
export type WebhookTab = (typeof WEBHOOK_TABS)[number];

/** A delivery's result, as the history is narrowed by it. */
export const DELIVERY_RESULTS = ['delivered', 'failed', 'pending'] as const;

/** A result of {@link DELIVERY_RESULTS}. */
export type DeliveryResult = (typeof DELIVERY_RESULTS)[number];

/** Whether `type` is the test event's, whatever its version: `webhooks.test` alone sends it. */
export const isTestEventType = (type: string): boolean =>
  type.startsWith('urn:qauth:event:webhook.test:');
