/**
 * The account console's Node server: the developer portal's srvx entry
 * (`apps/developer-portal/src/node-entry.ts`), with the request rules and the
 * headers of `server/handler.ts`.
 *
 * `vite build` builds this file as the SSR environment's entry, in place of
 * Start's own server entry, which it imports (see `vite.config.mts`). srvx and
 * every runtime dependency are bundled into `server/`, so the image needs no
 * node_modules.
 *
 * Settings, from the environment (`server/settings.ts`):
 * - `ACCOUNT_CONSOLE_SESSION_SECRET` (required, 32 characters or more): the
 *   console's own session secret, its only secret. It holds no signing key.
 * - `ACCOUNT_CONSOLE_TRUST_PROXY`: the proxies whose `X-Forwarded-*` headers
 *   srvx believes (default: none).
 * - `PORT` (default 3000) and `HOST` (default: every interface), read by srvx.
 *
 * An invalid setting stops the server here, before it listens.
 */
import { fileURLToPath } from 'node:url';

import { serve } from 'srvx';
import { staticMiddleware } from 'srvx/static';
import serverEntry from 'virtual:tanstack-start-server-entry';

import { createConsoleHandler, MAX_REQUEST_BODY_BYTES } from './server/handler';
import { consoleLogger } from './server/log';
import { checkSessionSecret, parseTrustProxy } from './server/settings';

let trustProxy: false | string[];
try {
  checkSessionSecret(process.env['ACCOUNT_CONSOLE_SESSION_SECRET']);
  trustProxy = parseTrustProxy(process.env['ACCOUNT_CONSOLE_TRUST_PROXY']);
} catch (error) {
  consoleLogger('error', error instanceof Error ? error.message : String(error));
  process.exit(1);
}

const publicDir = fileURLToPath(new URL('../public', import.meta.url));

// Vite names every file under assets/ by a hash of its content, so a hit can
// be kept for good.
const hashedAssets = staticMiddleware({ dir: publicDir, maxAge: 31_536_000, immutable: true });

const handler = createConsoleHandler({
  render: (request) => serverEntry.fetch(request),
  assets: (request, next) => hashedAssets(request, next),
});

serve({
  trustProxy,
  // srvx counts the bytes of a body the app reads, and the console reads none
  // (its pages answer GET and HEAD). A body declared larger gets 413 from the
  // handler; one with no declared length is never read, and the request
  // timeout below bounds how long its bytes are taken in and discarded.
  maxRequestBodySize: MAX_REQUEST_BODY_BYTES,
  // A request must arrive in full within 30 s, its headers within 15 s
  // (Node's defaults: 300 s and 60 s), so a slow client does not hold a
  // connection for long.
  node: { requestTimeout: 30_000, headersTimeout: 15_000 },
  fetch: handler,
});
