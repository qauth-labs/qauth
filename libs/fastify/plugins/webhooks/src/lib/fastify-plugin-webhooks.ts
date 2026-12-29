import { EGRESS_PLUGIN_NAME } from '@qauth-labs/fastify-plugin-egress';
import type { DeliveryRoute } from '@qauth-labs/server-event-delivery';
import {
  createWebhookRoute,
  type WebhookSubscriptionSource,
} from '@qauth-labs/server-webhooks';
import type { FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';

import packageJson from '../../package.json';

/** Webhooks, as the delivery role and the retention job use them. */
export interface Webhooks {
  /** The delivery route that signs each event and POSTs it to a subscription. */
  readonly deliveryRoute: DeliveryRoute;
}

/** What the app hands the plugin. */
export interface WebhooksPluginOptions {
  /**
   * The delivery role's view of the subscriptions: the `webhookDestinations`
   * repository. The app hands it over, so that the role's repositories stay
   * named in one place (`service-roles.ts`).
   */
  readonly subscriptions: WebhookSubscriptionSource;
  /**
   * How many events in a row that fail for good disable a subscription
   * (WEBHOOK_DISABLE_AFTER_FAILURES).
   */
  readonly disableAfterFailures: number;
}

declare module 'fastify' {
  interface FastifyInstance {
    /** Webhook delivery (#538), in a process that delivers. */
    webhooks: Webhooks;
  }
}

/**
 * The webhook delivery route's wiring (issue #538).
 *
 * It builds the route over the subscriptions the app hands it and
 * `fastify.egress`, the egress client built with the deployment's allowlist,
 * which a subscription's URL, an admin's, may use for its realm. Register it
 * after the egress plugin, in a process that delivers: the roles that write
 * events only write them.
 */
export const webhooksPlugin = fp<WebhooksPluginOptions>(
  async (fastify: FastifyInstance, options) => {
    fastify.decorate(
      'webhooks',
      Object.freeze({
        deliveryRoute: createWebhookRoute({
          subscriptions: options.subscriptions,
          egress: fastify.egress,
          disableAfterFailures: options.disableAfterFailures,
          log: fastify.log,
        }),
      })
    );
  },
  {
    name: packageJson.name,
    dependencies: [EGRESS_PLUGIN_NAME],
  }
);

export default webhooksPlugin;
