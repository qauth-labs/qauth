/**
 * Starts the spike's whole set-up: the stub auth server, the client, two app
 * servers from the one build (`dist/apps/ceremony-spike`, so build first) and
 * the three proxies of `ports.mts`. Playwright runs it as its web server; run
 * it by hand to look at the pages:
 *
 *   pnpm exec nx run ceremony-spike:build
 *   node apps/ceremony-spike/harness/serve.mts
 *   open http://localhost:4710/authorize
 */
import { spawn } from 'node:child_process';
import { createServer, type RequestListener } from 'node:http';
import { fileURLToPath } from 'node:url';

import { clientHandler, createInteractionStub } from './interaction-stub.mts';
import { CLIENT_ORIGIN, ORIGINS, PORTS } from './ports.mts';
import { startProxy } from './proxy.mts';
import {
  SPIKE_POLICY,
  SPIKE_POLICY_WITH_FORM_ACTION,
} from './proxy-policy.mts';

const serverEntry = fileURLToPath(
  new URL('../../../dist/apps/ceremony-spike/server/index.mjs', import.meta.url)
);

function listen(port: number, handler: RequestListener): Promise<void> {
  return new Promise((resolve, reject) => {
    const server = createServer(handler);
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => resolve());
  });
}

function startApp(port: number, hydration: 'on' | 'off' | 'transform'): void {
  const child = spawn(process.execPath, [serverEntry], {
    env: {
      PATH: process.env['PATH'] ?? '',
      NODE_ENV: 'production',
      HOST: '127.0.0.1',
      PORT: String(port),
      INTERACTION_API_URL: `http://127.0.0.1:${PORTS.stub}`,
      SPIKE_HYDRATION: hydration,
    },
    stdio: ['ignore', 'inherit', 'inherit'],
  });
  child.on('exit', (code) => {
    console.error(
      `[ceremony-spike] the ${hydration} app server exited (${code})`
    );
    process.exit(1);
  });
  process.on('exit', () => child.kill());
}

const stub = createInteractionStub({
  realmOrigins: Object.values(ORIGINS),
  clientOrigin: CLIENT_ORIGIN,
});

await listen(PORTS.stub, stub.handler);
await listen(PORTS.client, clientHandler);
startApp(PORTS.staticApp, 'off');
startApp(PORTS.hydrateApp, 'on');
startApp(PORTS.transformApp, 'transform');
await startProxy({
  port: PORTS.staticProxy,
  appPort: PORTS.staticApp,
  authServerPort: PORTS.stub,
  policy: SPIKE_POLICY,
});
await startProxy({
  port: PORTS.hydrateProxy,
  appPort: PORTS.hydrateApp,
  authServerPort: PORTS.stub,
  policy: SPIKE_POLICY,
});
await startProxy({
  port: PORTS.formActionProxy,
  appPort: PORTS.staticApp,
  authServerPort: PORTS.stub,
  policy: SPIKE_POLICY_WITH_FORM_ACTION,
});
for (const signal of ['SIGINT', 'SIGTERM'] as const)
  process.on(signal, () => process.exit(0));
console.log(
  `[ceremony-spike] ready: ${ORIGINS.static} (static), ${ORIGINS.hydrate} (hydrate)`
);
