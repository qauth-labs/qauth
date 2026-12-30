# @qauth-labs/fastify-plugin-ssf

The Shared Signals Framework transmitter's wiring (issues #410, #1659).

```typescript
import { ssfPlugin } from '@qauth-labs/fastify-plugin-ssf';

await fastify.register(ssfPlugin, {
  enabled: env.SSF_TRANSMITTER_ENABLED,
  pollMaxWaiting: env.SSF_POLL_MAX_WAITING,
});
const routes = fastify.ssf ? [fastify.ssf.deliveryRoute] : [];
```

- **Off** (`enabled: false`, the default deployment): `fastify.ssf` is `null`, and the plugin creates
  no egress client and no route. The app then names `ssf` to the retention job as a kind no node
  serves, so SSF deliveries left from when it was on hold no event back.
- **On**: `fastify.ssf.deliveryRoute` is the delivery route of `@qauth-labs/server-ssf` over the
  `ssfStreams` and `ssfPollSets` repositories and an egress client; the app hands it to the delivery role and the
  retention job. `fastify.ssf.checkEndpoint(url)` checks a stream's `endpoint_url` at registration
  and throws `SsfRequestError` (a `400`) when the egress client refuses it. `fastify.ssf.polls`
  holds the polls that wait in this process; they end when the server begins to close.

It re-exports `@qauth-labs/server-ssf`, which the app may not import itself. Register it after the
database plugin.

`src/testing/egress-network.ts` re-exports the egress client's fixture network for a suite that
pushes to local HTTPS receivers by mocking the egress transport module.
