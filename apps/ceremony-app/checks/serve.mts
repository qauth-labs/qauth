/**
 * Serves the built ceremony app for the browser checks of apps/ui-checks
 * (`pages.json`), as a realm origin would: the app behind a front that sets
 * the reference proxy's `/ui/` headers, reading its steps from a stub
 * Interaction API.
 *
 * - `127.0.0.1:4430`, the front: `/ui/*` goes to the app with the browser's
 *   cookies stripped, and every answer gets the Content-Security-Policy,
 *   Referrer-Policy and Cache-Control that `deploy/reference/proxy` sets
 *   (ADR-019 Decision 5); the policy is read from `qauth/realm.conf` itself,
 *   so the checks run under the policy a deployment sends. `/` answers `200`
 *   so Playwright knows the server is up.
 * - `127.0.0.1:4431`, the stub Interaction API: the contract's example
 *   interaction (`EXAMPLE_INTERACTION_ID`) is at its identifier step; any
 *   other id has ended (`410`).
 * - `127.0.0.1:4432`, the app: `dist/apps/ceremony-app/server/index.mjs`,
 *   which the command in `pages.json` builds first.
 *
 * Node built-ins only, run with Node's type stripping: `node checks/serve.mts`
 * from apps/ceremony-app. It stops the app and its servers on SIGTERM or
 * SIGINT, and exits when the app does.
 */
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, request as httpRequest } from 'node:http';
import { join } from 'node:path';

const FRONT_PORT = 4430;
const API_PORT = 4431;
const APP_PORT = 4432;
const HOST = '127.0.0.1';

const WORKSPACE_ROOT = join(import.meta.dirname, '../../..');

/** The contract's example interaction id (`EXAMPLE_INTERACTION_ID`). */
const INTERACTION_ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';

/** The example interaction, at its first step. */
const STEP = {
  step: 'urn:qauth:ia:identifier:v1-rc.0',
  alternatives: [],
  params: {},
  csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
  brand: { name: 'Example realm' },
  expiresAt: '2099-01-01T00:00:00Z',
};

/**
 * The policy the reference proxy sends on every `/ui/` answer
 * (`location ^~ /ui/` of `qauth/realm.conf`). `/ui/interaction/*` sends
 * `$qauth_interaction_csp`, the same policy while no bot challenge is set.
 */
function referencePolicy(): string {
  const conf = readFileSync(
    join(WORKSPACE_ROOT, 'deploy/reference/proxy/qauth/realm.conf'),
    'utf8'
  );
  const block = conf.slice(conf.indexOf('location ^~ /ui/ {'));
  const policy = /add_header Content-Security-Policy "([^"]+)" always;/.exec(block)?.[1];
  if (policy === undefined) throw new Error('realm.conf sets no policy on /ui/');
  return policy;
}

/** `$qauth_ui_cache_control` of the reference proxy's nginx.conf. */
const HASHED_ASSET =
  /^\/ui\/assets\/(?:[A-Za-z0-9._-]+-)?[A-Za-z0-9_-]{8,}\.(?:js|mjs|css|woff2|woff|svg|png|jpg|jpeg|gif|webp|avif|ico)$/;

function cacheControlOf(method: string, path: string, status: number, setsCookie: boolean): string {
  const cacheable =
    (method === 'GET' || method === 'HEAD') &&
    (status === 200 || status === 304) &&
    !setsCookie &&
    HASHED_ASSET.test(path);
  return cacheable ? 'public, max-age=31536000, immutable' : 'no-store';
}

const policy = referencePolicy();

const api = createServer((request, response) => {
  if (request.url === `/interaction/v1-rc.0/${INTERACTION_ID}`) {
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end(JSON.stringify(STEP));
    return;
  }
  response.writeHead(410, { 'content-type': 'application/problem+json' });
  response.end(
    JSON.stringify({
      type: 'https://docs.qauth.dev/reference/problem-types/#interaction-expired',
      title: 'Gone',
      status: 410,
      code: 'interaction_expired',
      trace_id: 'stub-api-trace',
    })
  );
});

const app = spawn(process.execPath, ['../../dist/apps/ceremony-app/server/index.mjs'], {
  cwd: join(import.meta.dirname, '..'),
  env: {
    ...process.env,
    PORT: String(APP_PORT),
    HOST,
    INTERACTION_API_URL: `http://${HOST}:${API_PORT}`,
  },
  stdio: ['ignore', 'inherit', 'inherit'],
});

/** The request's headers for the app: the browser's, without its cookies. */
function forwardedHeaders(request: IncomingMessage): Record<string, string | string[]> {
  const headers: Record<string, string | string[]> = {};
  for (const [name, value] of Object.entries(request.headers)) {
    if (value !== undefined && name !== 'cookie') headers[name] = value;
  }
  return headers;
}

const front = createServer((request, response) => {
  const path = new URL(request.url ?? '/', `http://${HOST}`).pathname;
  if (path === '/') {
    response.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The ceremony app, for the browser checks: its pages are under /ui/.\n');
    return;
  }
  if (!path.startsWith('/ui/')) {
    response.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('Not found.\n');
    return;
  }
  const upstream = httpRequest(
    {
      host: HOST,
      port: APP_PORT,
      method: request.method,
      path: request.url,
      headers: forwardedHeaders(request),
    },
    (answer) => {
      const headers = { ...answer.headers };
      const setsCookie = headers['set-cookie'] !== undefined;
      delete headers['set-cookie'];
      headers['content-security-policy'] = policy;
      headers['referrer-policy'] = 'no-referrer';
      headers['cache-control'] = cacheControlOf(
        request.method ?? 'GET',
        path,
        answer.statusCode ?? 502,
        setsCookie
      );
      response.writeHead(answer.statusCode ?? 502, headers);
      answer.pipe(response);
    }
  );
  upstream.on('error', () => {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The ceremony app did not answer.\n');
  });
  request.pipe(upstream);
});

api.listen(API_PORT, HOST);
front.listen(FRONT_PORT, HOST);

function closeServers(): void {
  api.close();
  front.close();
  api.closeAllConnections();
  front.closeAllConnections();
}

function stop(code: number): void {
  app.kill('SIGTERM');
  closeServers();
  process.exitCode = code;
}

process.on('SIGTERM', () => stop(0));
process.on('SIGINT', () => stop(0));
app.on('exit', (code) => {
  closeServers();
  process.exitCode ??= code ?? 1;
});
