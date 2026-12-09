# @qauth-labs/fastify-plugin-webhooks

The wiring of webhook delivery in the Standard Webhooks format (issue #538).

```typescript
import { webhooksPlugin } from '@qauth-labs/fastify-plugin-webhooks';

await fastify.register(webhooksPlugin, {
  subscriptions: fastify.repositories.webhookDestinations,
  disableAfterFailures: env.WEBHOOK_DISABLE_AFTER_FAILURES,
});
const routes = [fastify.webhooks.deliveryRoute];
```

`fastify.webhooks.deliveryRoute` is the route of `@qauth-labs/server-webhooks` over the
subscriptions the app hands the plugin (the `webhookDestinations` repository) and `fastify.egress`,
the egress client the egress plugin built with the deployment's allowlist: a subscription's URL is
an admin's, so it may use the allowlist for its realm. The app hands the route to the delivery
role, in a process that delivers.

It re-exports `@qauth-labs/server-webhooks`, which the app may not import itself. Register it after
the egress plugin.
