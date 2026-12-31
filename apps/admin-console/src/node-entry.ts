/**
 * The admin console's Node server: the developer portal's srvx entry
 * (`apps/developer-portal/src/node-entry.ts`), with the request rules and the
 * headers of `server/handler.ts`.
 *
 * `vite build` builds this file as the SSR environment's entry, in place of
 * Start's own server entry, which it imports (see `vite.config.mts`). srvx and
 * every runtime dependency are bundled into `server/`, so the image needs no
 * node_modules.
 *
 * Settings, from the environment (`server/settings.ts`):
 * - `ADMIN_CONSOLE_SESSION_SECRET` (required, 32 characters or more): the
 *   console's own session secret, which keys its forms' check value.
 * The five sign-in settings below are all given or none: with none, the
 * console starts with sign-in not set up, and nothing but its signed-out page
 * opens.
 * - `ADMIN_CONSOLE_ISSUER`: the issuer of the realm the console
 *   signs admins in to, exactly as its discovery document names it.
 * - `ADMIN_CONSOLE_REALM_ID`: that realm's id.
 * - `ADMIN_CONSOLE_CLIENT_ID` (default `admin-console`): the console's client.
 * - `ADMIN_CONSOLE_CLIENT_KEY_FILE`: the file of the console's
 *   client key, a private JWK whose public half the client's registration
 *   holds. It is no key of the realm's.
 * - `ADMIN_CONSOLE_URL`: the console's public origin; the
 *   client's redirect URI is `<origin>/auth/callback`.
 * - `ADMIN_CONSOLE_ADMIN_API_URL`: the admin API's base URL.
 * - `ADMIN_CONSOLE_TRUST_PROXY`: the proxies whose `X-Forwarded-*` headers
 *   srvx believes (default: none).
 * - `SECURITY_HSTS_ENABLED` (default `true`) and `SECURITY_HSTS_MAX_AGE`
 *   (default one year, in seconds), the auth server's own settings:
 *   `Strict-Transport-Security` for the console's host, sent when
 *   `ADMIN_CONSOLE_URL` is https and no loopback name.
 * - `PORT` (default 3000) and `HOST` (default: every interface), read by srvx.
 *
 * An invalid setting stops the server here, before it listens.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { serve } from 'srvx';
import { staticMiddleware } from 'srvx/static';
import serverEntry from 'virtual:tanstack-start-server-entry';

import { createConsoleAuth } from './server/console-auth';
import { createConsoleHandler, MAX_REQUEST_BODY_BYTES } from './server/handler';
import { consoleLogger } from './server/log';
import {
  type ConsoleSettings,
  parseTrustProxy,
  readConsoleSettings,
} from './server/settings';

let trustProxy: false | string[];
let settings: ConsoleSettings | undefined;
try {
  settings = readConsoleSettings(
    {
      sessionSecret: process.env['ADMIN_CONSOLE_SESSION_SECRET'],
      issuer: process.env['ADMIN_CONSOLE_ISSUER'],
      clientId: process.env['ADMIN_CONSOLE_CLIENT_ID'],
      clientKeyFile: process.env['ADMIN_CONSOLE_CLIENT_KEY_FILE'],
      realmId: process.env['ADMIN_CONSOLE_REALM_ID'],
      publicUrl: process.env['ADMIN_CONSOLE_URL'],
      hstsEnabled: process.env['SECURITY_HSTS_ENABLED'],
      hstsMaxAge: process.env['SECURITY_HSTS_MAX_AGE'],
      adminApiUrl: process.env['ADMIN_CONSOLE_ADMIN_API_URL'],
    },
    (path) => readFileSync(path, 'utf8')
  );
  trustProxy = parseTrustProxy(process.env['ADMIN_CONSOLE_TRUST_PROXY']);
} catch (error) {
  consoleLogger(
    'error',
    error instanceof Error ? error.message : String(error)
  );
  process.exit(1);
}

const publicDir = fileURLToPath(new URL('../public', import.meta.url));

// Vite names every file under assets/ by a hash of its content, so a hit can
// be kept for good.
const hashedAssets = staticMiddleware({
  dir: publicDir,
  maxAge: 31_536_000,
  immutable: true,
});

const handler = createConsoleHandler({
  render: (request) => serverEntry.fetch(request),
  assets: (request, next) => hashedAssets(request, next),
  // One process, one memory store: a deployment of several console
  // instances needs sticky sessions until a shared store is configured.
  // Without sign-in settings, nobody signs in and the signed-out page says so.
  ...(settings === undefined
    ? {}
    : { auth: createConsoleAuth({ settings, log: consoleLogger }) }),
});

serve({
  trustProxy,
  // srvx counts the bytes of a body the app reads: the console reads the
  // sign-out form and the step-up function's JSON. A body declared larger
  // gets 413 from the handler; one with no declared length that streams past
  // the limit is stopped here, and the request timeout below bounds how long
  // a body's bytes are taken in.
  maxRequestBodySize: MAX_REQUEST_BODY_BYTES,
  // A request must arrive in full within 30 s, its headers within 15 s
  // (Node's defaults: 300 s and 60 s), so a slow client does not hold a
  // connection for long.
  node: { requestTimeout: 30_000, headersTimeout: 15_000 },
  fetch: handler,
});
