import { describe, expect, it } from 'vitest';

import { eventDeliveryEnvSchema } from './event-delivery';

describe('eventDeliveryEnvSchema (#460)', () => {
  it('defaults to 12 attempts, 30 seconds first and 6 hours at most, and 10 failed events', () => {
    expect(eventDeliveryEnvSchema.parse({})).toEqual({
      EVENT_DELIVERY_MAX_ATTEMPTS: 12,
      EVENT_DELIVERY_RETRY_INITIAL_DELAY: 30,
      EVENT_DELIVERY_RETRY_MAX_DELAY: 21_600,
      WEBHOOK_DISABLE_AFTER_FAILURES: 10,
    });
  });

  it('reads whole numbers', () => {
    expect(
      eventDeliveryEnvSchema.parse({
        EVENT_DELIVERY_MAX_ATTEMPTS: '5',
        EVENT_DELIVERY_RETRY_INITIAL_DELAY: '10',
        EVENT_DELIVERY_RETRY_MAX_DELAY: '600',
        WEBHOOK_DISABLE_AFTER_FAILURES: '3',
      })
    ).toEqual({
      EVENT_DELIVERY_MAX_ATTEMPTS: 5,
      EVENT_DELIVERY_RETRY_INITIAL_DELAY: 10,
      EVENT_DELIVERY_RETRY_MAX_DELAY: 600,
      WEBHOOK_DISABLE_AFTER_FAILURES: 3,
    });
  });

  it.each([
    ['no attempt', { EVENT_DELIVERY_MAX_ATTEMPTS: '0' }],
    ['more than 100 attempts', { EVENT_DELIVERY_MAX_ATTEMPTS: '101' }],
    ['a fraction', { EVENT_DELIVERY_RETRY_INITIAL_DELAY: '1.5' }],
    ['a wait over 7 days', { EVENT_DELIVERY_RETRY_MAX_DELAY: '604801' }],
    ['a word', { EVENT_DELIVERY_RETRY_MAX_DELAY: 'six hours' }],
    [
      'a webhook that is never disabled',
      { WEBHOOK_DISABLE_AFTER_FAILURES: '0' },
    ],
    ['over 10000 failed events', { WEBHOOK_DISABLE_AFTER_FAILURES: '10001' }],
  ])('refuses %s', (_label, input) => {
    expect(eventDeliveryEnvSchema.safeParse(input).success).toBe(false);
  });
});
