import { defineKeys } from '../types';

/**
 * The delivery role's retry schedule (ADR-019 Decision 8, issue #460), and
 * how many failed events disable a webhook subscription (#538): the keys of
 * `eventDeliveryEnvSchema`.
 *
 * `advanced`: the defaults suit webhooks and SSF streams alike.
 */
export const EVENT_DELIVERY_KEYS = defineKeys([
  {
    name: 'EVENT_DELIVERY_MAX_ATTEMPTS',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['delivery'],
    owner: 'events',
    default: '12',
    since: '0.2.0',
    docs: 'The attempts an event delivery to a webhook or another route gets before it ends `failed`; a failed delivery stays in the delivery history.',
  },
  {
    name: 'EVENT_DELIVERY_RETRY_INITIAL_DELAY',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['delivery'],
    owner: 'events',
    default: '30',
    since: '0.2.0',
    docs: 'Seconds an event delivery waits after its first failed attempt; each later wait doubles, less up to 20% at random.',
  },
  {
    name: 'EVENT_DELIVERY_RETRY_MAX_DELAY',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['delivery'],
    owner: 'events',
    default: '21600',
    since: '0.2.0',
    docs: 'The longest wait between two attempts of an event delivery, in seconds; at least `EVENT_DELIVERY_RETRY_INITIAL_DELAY`.',
  },
  {
    name: 'WEBHOOK_DISABLE_AFTER_FAILURES',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    digestRoles: ['delivery'],
    owner: 'events',
    default: '10',
    since: '0.2.11',
    docs: "How many events in a row that each fail for good, after every attempt and through the receiver's own failures, disable a webhook subscription, which records `webhook.subscription_disabled` until an admin enables it again.",
  },
]);
