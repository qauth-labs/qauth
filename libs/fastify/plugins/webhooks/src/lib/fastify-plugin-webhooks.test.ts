import { EGRESS_PLUGIN_NAME } from '@qauth-labs/fastify-plugin-egress';
import { WEBHOOK_DELIVERY_KIND } from '@qauth-labs/server-webhooks';
import Fastify, { type FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { webhooksPlugin } from './fastify-plugin-webhooks';

const apps: FastifyInstance[] = [];

afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

const SUBSCRIPTION = {
  id: '0192a000-0000-7000-8000-0000000000cc',
  realmId: '0192a000-0000-7000-8000-000000000001',
  eventTypes: null,
  categories: ['user' as const],
};

async function build(options: { egress?: boolean } = {}) {
  const app = Fastify({ logger: false });
  apps.push(app);
  const subscriptions = {
    listDestinations: vi.fn(async () => [SUBSCRIPTION]),
    findForDelivery: vi.fn(async () => undefined),
    recordFinished: vi.fn(async () => ({
      disabled: false,
      consecutiveFailures: 0,
    })),
  };
  if (options.egress !== false) {
    await app.register(
      fp(
        async (instance) => {
          instance.decorate('egress', { request: vi.fn() } as never);
        },
        { name: EGRESS_PLUGIN_NAME }
      )
    );
  }
  await app.register(webhooksPlugin, {
    subscriptions,
    disableAfterFailures: 4,
  });
  await app.ready();
  return { app, subscriptions };
}

describe('webhooksPlugin (#538)', () => {
  it('builds the delivery route over the subscriptions and the threshold the app hands it', async () => {
    const { app, subscriptions } = await build();

    const route = app.webhooks.deliveryRoute;
    expect(route.kind).toBe(WEBHOOK_DELIVERY_KIND);
    expect(await route.destinations()).toEqual([
      {
        id: SUBSCRIPTION.id,
        realmId: SUBSCRIPTION.realmId,
        categories: ['user'],
      },
    ]);
    await route.finished?.(
      {
        id: 'delivery',
        destinationKind: WEBHOOK_DELIVERY_KIND,
        destinationId: SUBSCRIPTION.id,
        realmId: SUBSCRIPTION.realmId,
        eventId: 'event',
        attempt: 12,
      },
      { result: 'failed', errorClass: 'destination_timeout', at: 1 }
    );
    expect(subscriptions.recordFinished).toHaveBeenCalledWith(
      expect.objectContaining({ disableAfter: 4, delivered: false })
    );
  });

  it('refuses to register without the egress plugin, whose allowlist the route needs', async () => {
    await expect(build({ egress: false })).rejects.toThrow(EGRESS_PLUGIN_NAME);
  });
});
