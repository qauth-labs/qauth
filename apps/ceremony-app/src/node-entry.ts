/**
 * The ceremony app's Node server: the developer portal's srvx entry
 * (`apps/developer-portal/src/node-entry.ts`), under `/ui/` (ADR-019
 * Decision 5, ADR-020 §6).
 *
 * `vite build` builds this file as the SSR environment's entry, in place of
 * Start's own server entry, which it imports (see `vite.config.mts`). srvx and
 * every runtime dependency are bundled into `server/`, so the image needs no
 * node_modules. Every request goes through `server/handler.ts`: the QAuth
 * cookie refusal, the body cap, the health route, the hashed files under
 * `/ui/assets/`, then Start for the pages.
 *
 * Settings, from the environment (`server/config.ts`, the one place the app
 * reads it):
 * - `INTERACTION_API_URL` (required): the origin of the Interaction API the
 *   pages read each step from. The app holds no secret and no key.
 * - `CEREMONY_TRUST_PROXY`: the proxies whose `X-Forwarded-*` headers srvx
 *   believes (default: none; `server/trust-proxy.ts`).
 * - `CEREMONY_PSEUDO_LOCALE`: `on` installs the test locale `en-XA` for the
 *   browser checks (default `off`; `server/locales.ts`).
 * - `CEREMONY_CHALLENGE_ORIGIN`: the challenge host a hosted bot challenge
 *   runs on (default: none, and a hosted challenge shows its error state;
 *   `server/challenge-frame.ts`).
 * - `PORT` (default 3000) and `HOST` (default: every interface), read by srvx.
 *
 * An invalid setting stops the server here, before it listens.
 */
import { fileURLToPath } from 'node:url';

import { serve } from 'srvx';
import { staticMiddleware } from 'srvx/static';
import serverEntry from 'virtual:tanstack-start-server-entry';

import { CHALLENGE_FRAME_SCRIPT_URL } from './enhance/scripts';
import { type CeremonyConfig, readCeremonyConfig } from './server/config';
import {
  ASSET_PREFIX,
  createCeremonyHandler,
  MAX_REQUEST_BODY_BYTES,
} from './server/handler';
import { consoleLogger } from './server/log';

let config: CeremonyConfig;
try {
  config = readCeremonyConfig();
} catch (error) {
  consoleLogger(
    'error',
    error instanceof Error ? error.message : String(error)
  );
  process.exit(1);
}

// The step-read limit counts each browser by its address. Behind a proxy the
// app does not trust, every browser has the proxy's address, and one client
// can spend the reads of all (`server/step-read-limit.ts`).
if (config.trustProxy === false) {
  consoleLogger(
    'warn',
    'CEREMONY_TRUST_PROXY names no proxy: behind a proxy, every browser shares one step-read limit'
  );
}

const publicDir = fileURLToPath(new URL('../public', import.meta.url));

// Vite names every file under assets/ by a hash of its content, so a hit can
// be kept for good. srvx/static resolves the path against `dir`: the `/ui`
// base is taken off first.
const hashedAssets = staticMiddleware({
  dir: publicDir,
  maxAge: 31_536_000,
  immutable: true,
});
const uiBase = ASSET_PREFIX.slice(0, -'/assets/'.length);

const handler = createCeremonyHandler({
  render: (request) => serverEntry.fetch(request),
  assets: (request, next) => {
    const url = new URL(request.url);
    const stripped = new URL(
      url.pathname.slice(uiBase.length) + url.search,
      url
    );
    return hashedAssets(new Request(stripped, request), next);
  },
  locales: config.locales,
  challengeFrameScript: CHALLENGE_FRAME_SCRIPT_URL,
});

serve({
  trustProxy: config.trustProxy,
  // srvx counts the bytes of a body the app reads, and the app reads none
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
