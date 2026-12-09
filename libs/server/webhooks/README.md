# @qauth-labs/server-webhooks

The webhook route of the delivery role ([ADR-019 Decision 8](../../../docs/adr/019-deployment-topology-and-trust-boundaries.md),
issue #538): it `POST`s each event envelope to each webhook subscription that takes it, signed in
the [Standard Webhooks](https://www.standardwebhooks.com/) format.

- **Signing.** The body is serialized once, and those bytes are both signed and sent. The
  signature comes from the signer role (`context.signer.signWebhook`): the route sends the bytes
  and gets the `webhook-signature` value back, one `v1,` value per secret during a rotation. It
  never sees a secret, and no import path leads from it to key-loading code
  (`key-isolation.test.ts`).
- **Sending.** Through the egress client, which resolves and checks the destination's address
  again at every attempt. A refused address fails with the class `destination_blocked` and is
  retried; a redirect is not followed (class `redirect`). A `2xx` within the time limit is
  delivered, and at most 64 KiB of the answer is read.
- **Retries.** The delivery role's schedule: every attempt has the same `webhook-id`, the event's
  id, and a new `webhook-timestamp` and signature.
- **Disabling.** When a delivery finishes for good, the route counts it on the subscription
  (`recordFinished`): a delivered event resets the count, a failed one raises it, and after
  `disableAfterFailures` failed events in a row (`WEBHOOK_DISABLE_AFTER_FAILURES`, 10 by default)
  the subscription is disabled with the reason `consecutive_failures` and the event
  `webhook.subscription_disabled` is recorded, in one transaction. Only the destination's own
  failures count.

```typescript
import { createWebhookRoute } from '@qauth-labs/server-webhooks';

const route = createWebhookRoute({
  subscriptions, // listDestinations, findForDelivery, recordFinished
  egress, // the egress client
  disableAfterFailures: 10,
});
```

The receiver's side is documented on the docs site's _Receiving webhooks_ page.
