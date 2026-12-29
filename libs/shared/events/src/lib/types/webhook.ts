import { z } from 'zod';

import { defineEventType } from '../definition';
import { extensibleEnum } from '../envelope';

/**
 * The webhook subscriptions of the admin API (issue #537). A subscription is
 * the subject, by its id; the admin that asked is the actor, or QAuth itself
 * (actor `system`) for what the sender does on its own (#538).
 */

export const webhookTest = defineEventType({
  name: 'webhook.test',
  version: 1,
  rc: 0,
  title: 'Webhook test event',
  description:
    "An admin asked for a test event on one of the realm's webhook subscriptions (`webhooks.test`). QAuth sends it to that subscription only, signed with the subscription's secrets like every other webhook, so its receiver can check that it gets and verifies QAuth's webhooks. It carries nothing beyond its envelope.",
  category: 'user',
  severity: 'info',
  since: 'v0.2.10',
  subject: 'webhook_subscription',
  data: z.strictObject({}),
});

/** Why the sender disabled a subscription on its own: the set may grow in a minor release. */
export const WEBHOOK_SENDER_DISABLED_REASONS = [
  'consecutive_failures',
] as const;

export const webhookSubscriptionDisabled = defineEventType({
  name: 'webhook.subscription_disabled',
  version: 1,
  rc: 0,
  title: 'Webhook subscription disabled',
  description:
    "QAuth disabled one of the realm's webhook subscriptions on its own: its last `WEBHOOK_DISABLE_AFTER_FAILURES` events in a row each failed for good, after every retry. It sends the subscription nothing more until an admin enables it again (`webhooks.update`); its delivery history (`webhooks.deliveries.list`) says why each attempt failed. The actor is `system`.",
  category: 'admin',
  severity: 'warning',
  since: 'v0.2.11',
  subject: 'webhook_subscription',
  data: z.strictObject({
    reason: extensibleEnum(WEBHOOK_SENDER_DISABLED_REASONS).describe(
      "Why QAuth disabled it, the subscription's `disabledReason`: `consecutive_failures`. The set may grow in a minor release."
    ),
    consecutiveFailures: z
      .number()
      .int()
      .min(1)
      .describe(
        'How many events in a row failed for good, the last of them included.'
      ),
  }),
});

export const WEBHOOK_EVENT_TYPES = [
  webhookTest,
  webhookSubscriptionDisabled,
] as const;
