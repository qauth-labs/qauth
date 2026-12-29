import { createHmac, timingSafeEqual } from 'node:crypto';

import { EgressError } from '@qauth-labs/server-egress';
import type {
  Delivery,
  DeliveryContext,
  DeliveryOutcome,
  DeliverySigner,
} from '@qauth-labs/server-event-delivery';
import type { EventEnvelope } from '@qauth-labs/shared-events';
import { describe, expect, it, vi } from 'vitest';

import {
  WEBHOOK_DELIVERY_KIND,
  WEBHOOK_EGRESS_PURPOSE,
  WEBHOOK_MAX_RESPONSE_BYTES,
  WEBHOOK_TEST_EVENT,
} from './constants';
import {
  createWebhookRoute,
  type WebhookSubscriptionRecord,
  type WebhookSubscriptionSource,
} from './delivery-route';

const REALM = '0199f2b4-1a2b-7c3d-8e4f-5a6b7c8d9e0f';
const OTHER_REALM = '0199f2b4-1a2b-7c3d-8e4f-000000000000';
const SUBSCRIPTION = '0199f2b4-5c6d-7e8f-9a0b-1c2d3e4f5a6b';
const EVENT_ID = '0199f2b4-7c3e-7a51-9d2b-3a6c8e1f0a42';
const NOW = 1_792_661_400_123;
/** A throwaway test secret: the bytes after `whsec_`, base64-decoded. */
const SECRET = 'whsec_cWF1dGggdGhyb3dhd2F5IHRlc3QgIzAx';
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';

function envelope(overrides: Partial<EventEnvelope> = {}): EventEnvelope {
  return {
    id: EVENT_ID,
    type: SIGNED_IN,
    time: '2026-10-22T09:30:00.123Z',
    realm: REALM,
    category: 'user',
    actor: { type: 'user', id: '0199f2b4-2b3c-7d4e-9f5a-6b7c8d9e0f1a' },
    subject: { type: 'user', id: '0199f2b4-2b3c-7d4e-9f5a-6b7c8d9e0f1a' },
    data: { method: 'password' },
    ...overrides,
  } as EventEnvelope;
}

function delivery(overrides: Partial<Delivery> = {}): Delivery {
  return {
    id: '0199f2b4-9999-7a51-9d2b-3a6c8e1f0a42',
    destinationKind: WEBHOOK_DELIVERY_KIND,
    destinationId: SUBSCRIPTION,
    realmId: REALM,
    eventId: EVENT_ID,
    attempt: 1,
    ...overrides,
  };
}

function subscription(
  overrides: Partial<WebhookSubscriptionRecord> = {}
): WebhookSubscriptionRecord {
  return {
    id: SUBSCRIPTION,
    realmId: REALM,
    url: 'https://receiver.example.test/hooks',
    enabled: true,
    realmName: 'acme',
    eventTypes: null,
    categories: ['user', 'admin'],
    ...overrides,
  };
}

/** HMAC-SHA256 of `id.timestamp.body` with the test secret, as a Standard Webhooks sender signs. */
function sign(
  id: string,
  timestamp: number,
  body: Uint8Array | string
): string {
  const key = Buffer.from(SECRET.slice('whsec_'.length), 'base64');
  const mac = createHmac('sha256', key)
    .update(`${id}.${timestamp}.`)
    .update(body)
    .digest();
  return `v1,${mac.toString('base64')}`;
}

/** Whether `header` carries a `v1` signature of the message, as a receiver checks it. */
function verifies(
  header: string,
  id: string,
  timestamp: string,
  body: Buffer
): boolean {
  const expected = Buffer.from(
    sign(id, Number(timestamp), body).slice(3),
    'base64'
  );
  return header.split(' ').some((part) => {
    const [version, value] = part.split(',');
    const actual = Buffer.from(value ?? '', 'base64');
    return (
      version === 'v1' &&
      actual.length === expected.length &&
      timingSafeEqual(actual, expected)
    );
  });
}

function setup(
  options: {
    found?: WebhookSubscriptionRecord | undefined;
    answer?: { status: number; body?: string } | Error;
    disableAfterFailures?: number;
  } = {}
) {
  let clock = NOW;
  const source = {
    listDestinations: vi.fn<WebhookSubscriptionSource['listDestinations']>(
      async () => [
        {
          id: SUBSCRIPTION,
          realmId: REALM,
          eventTypes: null,
          categories: ['user'],
        },
        {
          id: 'other',
          realmId: REALM,
          eventTypes: [SIGNED_IN],
          categories: ['user', 'admin'],
        },
      ]
    ),
    findForDelivery: vi.fn<WebhookSubscriptionSource['findForDelivery']>(
      async () => ('found' in options ? options.found : subscription())
    ),
    recordFinished: vi.fn<WebhookSubscriptionSource['recordFinished']>(
      async () => ({
        disabled: false,
        consecutiveFailures: 0,
      })
    ),
  };
  const answer = options.answer ?? { status: 204 };
  const egress = {
    request: vi.fn(async () => {
      if (answer instanceof Error) throw answer;
      return {
        status: answer.status,
        headers: {},
        body: Buffer.from(answer.body ?? '', 'utf8'),
        url: 'https://receiver.example.test/hooks',
        redirects: 0,
      };
    }),
  };
  const signer = {
    signWebhook: vi.fn<DeliverySigner['signWebhook']>(async (request) =>
      sign(request.id, request.timestamp, request.body)
    ),
    signEventToken: vi.fn(),
    decrypt: vi.fn(),
  } as unknown as DeliverySigner & { signWebhook: ReturnType<typeof vi.fn> };
  const log = { warn: vi.fn() };
  const route = createWebhookRoute({
    subscriptions: source,
    egress,
    now: () => clock,
    log,
    ...(options.disableAfterFailures === undefined
      ? {}
      : { disableAfterFailures: options.disableAfterFailures }),
  });
  const context: DeliveryContext = {
    signal: new AbortController().signal,
    signer,
  };
  return {
    route,
    source,
    egress,
    signer,
    log,
    context,
    advance: (ms: number) => {
      clock += ms;
    },
  };
}

/** The one POST the egress client was asked for. */
function sent(egress: { request: ReturnType<typeof vi.fn> }, call = 0) {
  return egress.request.mock.calls[call]?.[0] as {
    method: string;
    url: string;
    headers: Record<string, string>;
    body: Buffer;
    purpose: string;
    source: string;
    realm: string;
    limits: { maxRedirects: number; maxResponseBytes: number };
  };
}

describe('createWebhookRoute (#538)', () => {
  it('lists each enabled subscription as a destination with its types and categories', async () => {
    const { route } = setup();
    expect(route.kind).toBe('webhook');
    expect(await route.destinations()).toEqual([
      { id: SUBSCRIPTION, realmId: REALM, categories: ['user'] },
      {
        id: 'other',
        realmId: REALM,
        categories: ['user', 'admin'],
        types: [SIGNED_IN],
      },
    ]);
  });

  it('POSTs the envelope as JSON with the Standard Webhooks headers, signed over the exact bytes sent', async () => {
    const { route, egress, signer, context } = setup();
    const event = envelope();

    expect(await route.deliver(delivery(), event, context)).toEqual({
      ok: true,
      statusCode: 204,
    });

    const request = sent(egress);
    expect(request).toMatchObject({
      method: 'POST',
      url: 'https://receiver.example.test/hooks',
      purpose: WEBHOOK_EGRESS_PURPOSE,
      source: 'admin',
      realm: 'acme',
      limits: { maxRedirects: 0, maxResponseBytes: WEBHOOK_MAX_RESPONSE_BYTES },
    });
    expect(JSON.parse(request.body.toString('utf8'))).toEqual(event);
    expect(request.headers['content-type']).toBe('application/json');
    expect(request.headers['webhook-id']).toBe(EVENT_ID);
    expect(request.headers['webhook-timestamp']).toBe(
      String(Math.floor(NOW / 1000))
    );
    expect(
      verifies(
        request.headers['webhook-signature'] ?? '',
        request.headers['webhook-id'] ?? '',
        request.headers['webhook-timestamp'] ?? '',
        request.body
      )
    ).toBe(true);
    // One byte changed, and the signature no longer holds.
    const changed = Buffer.from(request.body);
    changed[changed.length - 2] = (changed[changed.length - 2] ?? 0) ^ 1;
    expect(
      verifies(
        request.headers['webhook-signature'] ?? '',
        request.headers['webhook-id'] ?? '',
        request.headers['webhook-timestamp'] ?? '',
        changed
      )
    ).toBe(false);
    // The signer signed the very bytes the POST carried.
    expect(signer.signWebhook).toHaveBeenCalledWith({
      realmId: REALM,
      subscriptionId: SUBSCRIPTION,
      id: EVENT_ID,
      timestamp: Math.floor(NOW / 1000),
      body: request.body,
    });
  });

  it('repeats the webhook-id on a retry, with a new timestamp and signature', async () => {
    const { route, egress, context, advance } = setup({
      answer: { status: 503 },
    });
    await route.deliver(delivery(), envelope(), context);
    advance(30_000);
    await route.deliver(delivery({ attempt: 2 }), envelope(), context);

    const [first, second] = [sent(egress, 0), sent(egress, 1)];
    expect(second.headers['webhook-id']).toBe(first.headers['webhook-id']);
    expect(Number(second.headers['webhook-timestamp'])).toBe(
      Number(first.headers['webhook-timestamp']) + 30
    );
    expect(second.headers['webhook-signature']).not.toBe(
      first.headers['webhook-signature']
    );
    expect(second.body.equals(first.body)).toBe(true);
  });

  it('keeps the start of the answer, and retries any status but 2xx', async () => {
    const failing = setup({
      answer: { status: 500, body: '  {"error":"down"}\n' },
    });
    expect(
      await failing.route.deliver(delivery(), envelope(), failing.context)
    ).toEqual({
      ok: false,
      statusCode: 500,
      errorClass: 'http_status',
      responseExcerpt: '{"error":"down"}',
    });
    const gone = setup({ answer: { status: 410 } });
    const outcome = (await gone.route.deliver(
      delivery(),
      envelope(),
      gone.context
    )) as Extract<DeliveryOutcome, { ok: false; errorClass: string }>;
    expect(outcome.errorClass).toBe('http_status');
    expect(outcome.retry).toBeUndefined();
    const fine = setup({ answer: { status: 200, body: 'ok' } });
    expect(
      await fine.route.deliver(delivery(), envelope(), fine.context)
    ).toEqual({
      ok: true,
      statusCode: 200,
      responseExcerpt: 'ok',
    });
  });

  it.each([
    [
      'an address the egress client refuses',
      'address',
      'blocked',
      'destination_blocked',
      undefined,
    ],
    ['a URL whose form it refuses', 'scheme', 'blocked', 'url_refused', false],
    ['a URL with credentials', 'credentials', 'blocked', 'url_refused', false],
    ['a redirect', 'redirect', 'blocked', 'redirect', undefined],
    [
      'a body over the request cap',
      'size',
      'blocked',
      'request_too_large',
      false,
    ],
    ['a timeout', 'timeout', 'failed', 'destination_timeout', undefined],
    [
      'an answer over the cap',
      'size',
      'failed',
      'response_too_large',
      undefined,
    ],
    ['a network failure', 'network', 'failed', 'network', undefined],
    ['a full pool', 'busy', 'failed', 'busy', undefined],
  ] as const)(
    'classes %s',
    async (_label, reason, outcome, errorClass, retry) => {
      const error = new EgressError({
        reason,
        outcome,
        purpose: WEBHOOK_EGRESS_PURPOSE,
        host: 'receiver.example.test',
        message: 'refused',
      });
      const { route, context } = setup({ answer: error });
      expect(await route.deliver(delivery(), envelope(), context)).toEqual({
        ok: false,
        errorClass,
        ...(retry === undefined ? {} : { retry }),
      });
    }
  );

  it('lets any other error through, for the role to class', async () => {
    const { route, context } = setup({ answer: new Error('bug') });
    await expect(
      route.deliver(delivery(), envelope(), context)
    ).rejects.toThrow('bug');
  });

  it.each([
    ['a deleted subscription', { found: undefined }, 'subscription_deleted'],
    [
      'a disabled one',
      { found: subscription({ enabled: false }) },
      'subscription_disabled',
    ],
    [
      'one of another realm',
      { found: subscription({ realmId: OTHER_REALM }) },
      'realm_mismatch',
    ],
    [
      'one that no longer takes the type',
      {
        found: subscription({
          eventTypes: ['urn:qauth:event:user.signed_out:v1-rc.0'],
        }),
      },
      'event_not_offered',
    ],
    [
      'one that no longer takes the category',
      { found: subscription({ categories: ['admin'] }) },
      'event_not_offered',
    ],
  ] as const)(
    'ends the delivery for %s, and neither signs nor sends',
    async (_label, found, errorClass) => {
      const { route, egress, signer, context } = setup(found);
      expect(await route.deliver(delivery(), envelope(), context)).toEqual({
        ok: false,
        errorClass,
        retry: false,
      });
      expect(signer.signWebhook).not.toHaveBeenCalled();
      expect(egress.request).not.toHaveBeenCalled();
    }
  );

  it('sends a test event to its own subscription whatever its filters, and to no other', async () => {
    const test = envelope({
      type: WEBHOOK_TEST_EVENT,
      category: 'user',
      subject: { type: 'webhook_subscription', id: SUBSCRIPTION },
      data: {},
    } as Partial<EventEnvelope>);
    const own = setup({
      found: subscription({ eventTypes: [SIGNED_IN], categories: ['admin'] }),
    });
    expect(
      await own.route.deliver(delivery(), test, own.context)
    ).toMatchObject({ ok: true });
    const other = setup({ found: subscription({ id: 'another' }) });
    expect(
      await other.route.deliver(
        delivery({ destinationId: 'another' }),
        test,
        other.context
      )
    ).toMatchObject({
      errorClass: 'event_not_offered',
    });
  });

  it('refuses a delivery whose event is of another realm than its row', async () => {
    const { route, egress, context } = setup();
    expect(
      await route.deliver(delivery(), envelope({ realm: OTHER_REALM }), context)
    ).toMatchObject({
      errorClass: 'realm_mismatch',
    });
    expect(egress.request).not.toHaveBeenCalled();
  });

  describe('counting finished deliveries', () => {
    it('counts a delivered event and a failed one of the destination’s own, with the threshold', async () => {
      const { route, source } = setup({ disableAfterFailures: 3 });
      await route.finished?.(delivery(), {
        result: 'delivered',
        statusCode: 204,
        at: NOW,
      });
      await route.finished?.(delivery(), {
        result: 'failed',
        errorClass: 'destination_timeout',
        at: NOW + 1,
      });
      expect(source.recordFinished.mock.calls).toEqual([
        [
          {
            realmId: REALM,
            subscriptionId: SUBSCRIPTION,
            delivered: true,
            at: NOW,
            disableAfter: 3,
          },
        ],
        [
          {
            realmId: REALM,
            subscriptionId: SUBSCRIPTION,
            delivered: false,
            at: NOW + 1,
            disableAfter: 3,
          },
        ],
      ]);
    });

    it.each([
      'subscription_disabled',
      'route_error',
      'unreadable_event',
      // The delivery role's own deadline, which a slow signer reaches too.
      'timeout',
      'busy',
      'request_too_large',
      'url_refused',
    ])('never counts %s, a failure of QAuth’s own', async (errorClass) => {
      const { route, source } = setup();
      await route.finished?.(delivery(), {
        result: 'failed',
        errorClass,
        at: NOW,
      });
      expect(source.recordFinished).not.toHaveBeenCalled();
    });

    it('takes 10 failed events in a row by default, and logs the subscription it disabled', async () => {
      const { route, source, log } = setup();
      source.recordFinished.mockResolvedValueOnce({
        disabled: true,
        consecutiveFailures: 10,
      });
      await route.finished?.(delivery(), {
        result: 'failed',
        errorClass: 'http_status',
        statusCode: 500,
        at: NOW,
      });
      expect(source.recordFinished.mock.calls[0]?.[0].disableAfter).toBe(10);
      expect(log.warn).toHaveBeenCalledWith(
        {
          realmId: REALM,
          subscriptionId: SUBSCRIPTION,
          consecutiveFailures: 10,
        },
        'a webhook subscription was disabled after too many failed events in a row'
      );
    });

    it.each([0, -1, 1.5, Number.NaN])(
      'refuses a threshold of %s',
      (disableAfterFailures) => {
        expect(() =>
          createWebhookRoute({
            subscriptions: setup().source,
            egress: { request: vi.fn() },
            disableAfterFailures,
          })
        ).toThrow(TypeError);
      }
    );
  });
});
