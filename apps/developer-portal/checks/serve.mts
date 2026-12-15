/**
 * Serves the built developer portal for the browser checks of apps/ui-checks
 * (`pages.json`), signed in, reading a stub developer API (#625):
 *
 * - `127.0.0.1:4460`, the front: every request goes to the portal with a
 *   session cookie the portal signed for this run alone, as a browser signed
 *   in to it sends one, and the portal's answer comes back as it is. The
 *   checks open a URL and nothing more, so they cannot sign in themselves;
 *   the portal's own pages, headers and server functions are what they read.
 * - `127.0.0.1:4462`, the stub developer API the portal reads
 *   (`AUTH_SERVER_URL`): a developer with no consents, and two public clients
 *   of theirs.
 *   `demo` has two users signed in and three refresh tokens, one of the users
 *   with no name on their profile; `empty` has neither. A revocation answers
 *   as the API does and changes nothing, so every check, in any order, reads
 *   the same page.
 * - `127.0.0.1:4461`, the portal: `dist/apps/developer-portal/server/index.mjs`,
 *   which the command in `pages.json` builds first.
 *
 * Node built-ins only, run with Node's type stripping: `node checks/serve.mts`
 * from apps/developer-portal. It stops the portal and its servers on SIGTERM
 * or SIGINT, and exits when the portal does.
 */
import { spawn } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import {
  createServer,
  type IncomingMessage,
  request as httpRequest,
  type ServerResponse,
} from 'node:http';
import { join } from 'node:path';

const HOST = '127.0.0.1';
const FRONT_PORT = 4460;
const PORTAL_PORT = 4461;
const API_PORT = 4462;
const DEVELOPER = '/developer/v1-rc.0';
const SESSION_COOKIE = '__Host-qauth_portal_session';
const SECRET = randomBytes(48).toString('base64url');

/** The session cookie's value, as `src/server/session-cookie.ts` signs it. */
function sessionCookie(): string {
  const payload = Buffer.from(
    JSON.stringify({
      accessToken: 'ui-checks-access-token',
      refreshToken: 'ui-checks-refresh-token',
      expiresAt: Date.now() + 7 * 24 * 3_600_000,
    })
  ).toString('base64url');
  const signature = createHmac('sha256', SECRET).update(payload).digest('base64url');
  return `${SESSION_COOKIE}=${payload}.${signature}`;
}

const COOKIE = sessionCookie();

// ── The stub developer API ──────────────────────────────────────────────────

const ADA = { id: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a11', displayName: 'Ada Lovelace' };
const GRACE = { id: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a12', displayName: 'Grace Hopper' };
const NAMELESS = { id: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a13', displayName: null };

function client(id: string, name: string, description: string | null) {
  return {
    id,
    client_id: `${id}-app-3f9a1c`,
    client_name: name,
    description,
    redirect_uris: [`https://${id}.example.com/callback`],
    scopes: ['openid', 'profile', 'email'],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
    enabled: true,
    suspended: false,
    requirePkce: true,
    environment: 'production',
    staticApiKeysAllowed: false,
    createdAt: '2026-11-02T09:00:00.000Z',
    updatedAt: '2026-12-01T10:30:00.000Z',
    lastUsedAt: '2026-12-14T08:15:00.000Z',
  };
}

const CLIENTS = {
  demo: {
    client: client('demo', 'Reports dashboard', 'Monthly reports for the finance team.'),
    families: [
      {
        familyId: '0190c1a0-0000-7000-8000-000000000001',
        user: ADA,
        scopes: ['openid', 'profile'],
        createdAt: '2026-12-10T08:00:00.000Z',
        lastUsedAt: '2026-12-14T07:45:00.000Z',
        expiresAt: '2027-01-09T08:00:00.000Z',
      },
      {
        familyId: '0190c1a0-0000-7000-8000-000000000002',
        user: GRACE,
        scopes: ['openid', 'profile', 'email'],
        createdAt: '2026-12-12T16:20:00.000Z',
        lastUsedAt: null,
        expiresAt: '2027-01-11T16:20:00.000Z',
      },
      {
        familyId: '0190c1a0-0000-7000-8000-000000000003',
        user: NAMELESS,
        scopes: ['openid'],
        createdAt: '2026-12-13T11:05:00.000Z',
        lastUsedAt: '2026-12-13T19:40:00.000Z',
        expiresAt: '2027-01-12T11:05:00.000Z',
      },
    ],
    sessions: [
      {
        sessionId: '0190c1b0-0000-7000-8000-000000000001',
        user: ADA,
        signedInAt: '2026-12-14T07:30:00.000Z',
        firstSeenAt: '2026-12-14T07:31:00.000Z',
        expiresAt: '2026-12-15T07:30:00.000Z',
      },
      {
        sessionId: '0190c1b0-0000-7000-8000-000000000002',
        user: NAMELESS,
        signedInAt: '2026-12-13T11:00:00.000Z',
        firstSeenAt: '2026-12-13T11:04:00.000Z',
        expiresAt: '2026-12-14T23:00:00.000Z',
      },
    ],
  },
  empty: {
    client: client('empty', 'Staging checkout', null),
    families: [],
    sessions: [],
  },
} as const;

type StubClient = (typeof CLIENTS)[keyof typeof CLIENTS];

function json(response: ServerResponse, status: number, body: unknown, headers = {}): void {
  response.writeHead(status, { 'content-type': 'application/json', ...headers });
  response.end(JSON.stringify(body));
}

function problem(response: ServerResponse, status: number, code: string, title: string): void {
  response.writeHead(status, { 'content-type': 'application/problem+json' });
  response.end(JSON.stringify({ type: 'about:blank', title, status, code }));
}

function page(items: readonly unknown[]) {
  return { items, nextCursor: null };
}

/** Reads a JSON body, `{}` when it is not one. */
async function body(request: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  try {
    const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    return typeof parsed === 'object' && parsed !== null ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

async function answerClient(
  request: IncomingMessage,
  response: ServerResponse,
  stub: StubClient,
  rest: readonly string[]
): Promise<void> {
  const method = request.method ?? 'GET';
  const [collection, member, action] = rest;
  if (collection === undefined && method === 'GET') {
    json(response, 200, stub.client, { etag: '"ui-checks-1"' });
  } else if (collection === 'api-keys' && member === undefined && method === 'GET') {
    json(response, 200, page([]));
  } else if (collection === 'secrets' && member === undefined && method === 'GET') {
    json(response, 200, page([]));
  } else if (collection === 'refresh-families' && member === undefined && method === 'GET') {
    json(response, 200, page(stub.families));
  } else if (collection === 'sessions' && member === undefined && method === 'GET') {
    json(response, 200, page(stub.sessions));
  } else if (collection === 'refresh-families' && member !== undefined && method === 'DELETE') {
    const known = stub.families.some((family) => family.familyId === member);
    if (known) response.writeHead(204).end();
    else problem(response, 404, 'not_found', 'Not Found');
  } else if (collection === 'sessions' && member === 'revoke-all' && method === 'POST') {
    const { confirm } = await body(request);
    if (confirm === stub.client.client_id) {
      json(response, 200, {
        revokedRefreshTokens: stub.families.length,
        endedSessions: stub.sessions.length,
      });
    } else {
      problem(response, 400, 'bad_request', 'Bad Request');
    }
  } else if (
    collection === 'sessions' &&
    member !== undefined &&
    action === undefined &&
    method === 'DELETE'
  ) {
    const known = stub.sessions.some((session) => session.sessionId === member);
    if (known) response.writeHead(204).end();
    else problem(response, 404, 'not_found', 'Not Found');
  } else {
    problem(response, 404, 'not_found', 'Not Found');
  }
}

const api = createServer((request, response) => {
  const path = new URL(request.url ?? '/', `http://${HOST}`).pathname;
  if (path === '/oauth/userinfo' && request.method === 'GET') {
    json(response, 200, {
      sub: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a01',
      email: 'developer@example.com',
      email_verified: true,
    });
    return;
  }
  if (path === `${DEVELOPER}/consents` && request.method === 'GET') {
    json(response, 200, page([]));
    return;
  }
  if (path === `${DEVELOPER}/clients` && request.method === 'GET') {
    json(response, 200, page(Object.values(CLIENTS).map((stub) => stub.client)));
    return;
  }
  if (path.startsWith(`${DEVELOPER}/clients/`)) {
    const [id, ...rest] = path.slice(`${DEVELOPER}/clients/`.length).split('/');
    const stub = (CLIENTS as Record<string, StubClient | undefined>)[decodeURIComponent(id ?? '')];
    if (stub !== undefined) {
      answerClient(request, response, stub, rest).catch(() => {
        response.destroy();
      });
      return;
    }
  }
  problem(response, 404, 'not_found', 'Not Found');
});

// ── The front ───────────────────────────────────────────────────────────────

const front = createServer((request, response) => {
  const headers = { ...request.headers, cookie: COOKIE };
  const upstream = httpRequest(
    { host: HOST, port: PORTAL_PORT, method: request.method, path: request.url, headers },
    (answer) => {
      response.writeHead(answer.statusCode ?? 502, answer.headers);
      answer.pipe(response);
    }
  );
  upstream.on('error', () => {
    // Until the portal listens: Playwright waits for the front's URL to answer.
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The developer portal did not answer.\n');
  });
  request.pipe(upstream);
});

api.listen(API_PORT, HOST);
front.listen(FRONT_PORT, HOST);

const portal = spawn(process.execPath, ['../../dist/apps/developer-portal/server/index.mjs'], {
  cwd: join(import.meta.dirname, '..'),
  env: {
    ...process.env,
    PORT: String(PORTAL_PORT),
    HOST,
    AUTH_SERVER_URL: `http://${HOST}:${API_PORT}`,
    PORTAL_SESSION_SECRET: SECRET,
  },
  stdio: ['ignore', 'inherit', 'inherit'],
});

const stop = (): void => {
  portal.kill('SIGTERM');
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
portal.on('exit', (code, signal) => {
  api.close();
  front.close();
  process.exitCode = code ?? (signal === 'SIGTERM' ? 0 : 1);
});
