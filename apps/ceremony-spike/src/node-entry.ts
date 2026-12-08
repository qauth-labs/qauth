/**
 * The spike's Node server: the developer portal's srvx entry
 * (`apps/developer-portal/src/node-entry.ts`), moved under `/ui/`.
 *
 * It serves the client build's hashed files at `/ui/assets/` and hands every
 * other request to TanStack Start. It refuses a request that carries a QAuth
 * cookie, as the reference ceremony app will (ADR-019 Decision 5): the proxy
 * strips them, so one arriving here means the proxy does not.
 *
 * Listens on PORT and HOST (default 127.0.0.1); reads INTERACTION_API_URL
 * (the auth server, here the stub) and SPIKE_HYDRATION (`on` renders Start's
 * `<Scripts />`, anything else renders no framework script).
 */
import { fileURLToPath } from 'node:url';

import { serve } from 'srvx';
import { staticMiddleware } from 'srvx/static';
import serverEntry from 'virtual:tanstack-start-server-entry';

import { FLOW_COOKIE_NAME } from './contract';

const publicDir = fileURLToPath(new URL('../public', import.meta.url));
const assets = staticMiddleware({ dir: publicDir, maxAge: 31_536_000, immutable: true });

/** QAuth's cookies all start so (`__Host-qauth_flow`, `__Host-qauth_session`, …). */
const QAUTH_COOKIE_PREFIX = FLOW_COOKIE_NAME.slice(0, FLOW_COOKIE_NAME.indexOf('_') + 1);

function carriesQauthCookie(request: Request): boolean {
  const header = request.headers.get('cookie') ?? '';
  return header.split(';').some((pair) => pair.trim().startsWith(QAUTH_COOKIE_PREFIX));
}

serve({
  hostname: process.env['HOST'] ?? '127.0.0.1',
  port: Number(process.env['PORT'] ?? 3000),
  maxRequestBodySize: 1024 * 1024,
  node: { requestTimeout: 30_000, headersTimeout: 15_000 },
  middleware: [
    (request, next) => {
      if (carriesQauthCookie(request)) {
        console.error('[ceremony-spike] refused a request carrying a QAuth cookie');
        return new Response('A QAuth cookie reached the ceremony app.', { status: 400 });
      }
      return next();
    },
    (request, next) => {
      const url = new URL(request.url);
      if (!url.pathname.startsWith('/ui/assets/')) return next();
      // srvx/static resolves the path against `dir`: strip the `/ui` base.
      const stripped = new URL(url.pathname.slice('/ui'.length) + url.search, url);
      return assets(new Request(stripped, request), next);
    },
  ],
  fetch: (request) => serverEntry.fetch(request),
});
