/**
 * Serves the built admin console for the browser checks of apps/ui-checks
 * (`pages.json`), signed in to a fake operator realm (#677):
 *
 * - `127.0.0.1:4450`, the front: every request goes to the console with the
 *   session cookie of an admin this script signed in, as that admin's browser
 *   sends it, and the console's answer comes back as it is. The checks open a
 *   URL and nothing more, so they cannot sign in themselves; the console's own
 *   pages and headers are what they read. It answers `502` until the sign-in
 *   is done, and Playwright waits for it. `POST /__checks/sign-in`, which the
 *   front answers itself, signs the admin in again: a security operation
 *   needs a sign-in of the last five minutes, and a check that runs one
 *   (#679's end-to-end test) asks for it first. The earlier session stays
 *   valid, so a page another check loaded keeps working.
 * - A second admin (#680): `POST /__checks/sign-in?as=<account>` signs in
 *   one of the fake realm's other security admins instead, and answers a
 *   cookie, `qauth-checks-admin`, by which the front sends that browser
 *   the other admin's session from then on. Two browser contexts are then
 *   two admins, as the approvals end-to-end test needs: one files a
 *   request, the other approves it. A browser without the cookie is the
 *   first admin, as every other check is.
 * - `127.0.0.1:4452`, the fake operator realm (`src/testing/fake-operator-realm.ts`):
 *   its OpenID endpoints and its admin API, which check the console's client
 *   key and a DPoP proof on every call as QAuth does.
 * - `127.0.0.1:4451`, the console: `dist/apps/admin-console/server/index.mjs`,
 *   which the command in `pages.json` builds first, with a session secret and
 *   a client key made for this run alone. Its public URL is the front's.
 *
 * Node built-ins and jose (through the fake realm), run with Node's type
 * stripping: `node checks/serve.mts` from apps/admin-console. It stops the
 * console and its servers on SIGTERM or SIGINT, removes the key file, and
 * exits when the console does.
 */
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import {
  createServer,
  type IncomingMessage,
  request as httpRequest,
  type ServerResponse,
} from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  ACME_ADMIN_SUBJECT,
  ADMIN_SUBJECT,
  APPROVER_COOKIE,
  createClientKeyPair,
  createFakeOperatorRealm,
  OPERATOR_REALM_ID,
} from '../src/testing/fake-operator-realm.ts';

const HOST = '127.0.0.1';
const FRONT_PORT = 4450;
const CONSOLE_PORT = 4451;
const REALM_PORT = 4452;
const FRONT = `http://${HOST}:${FRONT_PORT}`;
const CONSOLE = `http://${HOST}:${CONSOLE_PORT}`;
const REALM = `http://${HOST}:${REALM_PORT}`;

const { privateJwk, publicJwk } = await createClientKeyPair();
const realm = await createFakeOperatorRealm({
  issuer: REALM,
  adminApiUrl: REALM,
  clientKey: publicJwk,
});

// The console reads its client key from a file, as a deployment's secret
// mount gives it; this one lives as long as the run.
const keyDirectory = mkdtempSync(join(tmpdir(), 'admin-console-checks-'));
const keyFile = join(keyDirectory, 'client-key.json');
writeFileSync(keyFile, JSON.stringify(privateJwk), { mode: 0o600 });

// ── The fake operator realm, over HTTP ───────────────────────────────────────

async function requestOf(incoming: IncomingMessage, origin: string): Promise<Request> {
  const chunks: Buffer[] = [];
  for await (const chunk of incoming) chunks.push(chunk as Buffer);
  const headers = new Headers();
  for (const [name, value] of Object.entries(incoming.headers)) {
    if (typeof value === 'string') headers.set(name, value);
    else if (Array.isArray(value)) for (const item of value) headers.append(name, item);
  }
  const method = incoming.method ?? 'GET';
  return new Request(new URL(incoming.url ?? '/', origin), {
    method,
    headers,
    ...(method === 'GET' || method === 'HEAD' ? {} : { body: Buffer.concat(chunks) }),
  });
}

async function send(response: ServerResponse, answer: Response): Promise<void> {
  response.writeHead(answer.status, Object.fromEntries(answer.headers));
  response.end(Buffer.from(await answer.arrayBuffer()));
}

const realmServer = createServer((incoming, response) => {
  requestOf(incoming, REALM)
    .then((request) => realm.handle(request))
    .then((answer) => send(response, answer))
    .catch(() => {
      response.writeHead(500).end();
    });
});

// ── The sign-in this script does, and the front ──────────────────────────────

/** Each signed-in admin's session cookie, by account. */
const sessions = new Map<string, string>();

/** The admins a check may sign in as: the first, and Acme's security admin (#680). */
const ADMINS = new Set([ADMIN_SUBJECT, ACME_ADMIN_SUBJECT]);

/**
 * The cookie that names the admin a browser is signed in as, when it is not the first. The fake
 * realm's approval page reads it too, and gives its approval as that admin.
 */
const ADMIN_COOKIE = APPROVER_COOKIE;

/** One request to the console, with the cookies given. */
async function consoleFetch(path: string, cookie?: string): Promise<Response> {
  return fetch(`${CONSOLE}${path}`, {
    redirect: 'manual',
    headers: cookie === undefined ? {} : { cookie },
  });
}

/** The `name=value` pairs of a response's cookies. */
const pairsOf = (response: Response): string[] =>
  response.headers.getSetCookie().map((cookie) => cookie.split(';')[0] ?? '');

/** Sign `subject` in through the console's own routes, as a browser would. */
async function signIn(subject: string = ADMIN_SUBJECT): Promise<void> {
  const start = await consoleFetch('/auth/login');
  const location = start.headers.get('location');
  if (start.status !== 302 || location === null) throw new Error(`sign-in: ${start.status}`);
  const login = pairsOf(start).join('; ');
  // The realm issues its code to the admin it signs in next; nothing awaits in between.
  realm.signInAs(subject);
  const authorized = realm.authorize(location);
  realm.signInAs(ADMIN_SUBJECT);
  const callback = new URL(authorized);
  const done = await consoleFetch(`${callback.pathname}${callback.search}`, login);
  const session = pairsOf(done).find((pair) => pair.startsWith('qauth-session='));
  if (done.status !== 303 || session === undefined) throw new Error(`callback: ${done.status}`);
  sessions.set(subject, session);
}

/** The admin a browser's request is signed in as: the one its cookie names, or the first. */
function adminOf(request: IncomingMessage): string {
  for (const pair of (request.headers.cookie ?? '').split(';')) {
    const [name, value] = pair.trim().split('=');
    if (name === ADMIN_COOKIE && value !== undefined && sessions.has(value)) return value;
  }
  return ADMIN_SUBJECT;
}

async function signInOnceUp(): Promise<void> {
  for (let attempt = 0; attempt < 600; attempt += 1) {
    try {
      await signIn();
      return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }
  process.stderr.write('The checks could not sign in to the admin console.\n');
  stop();
}

/** The front's own path that signs the admin in again. */
const FRESH_SIGN_IN_PATH = '/__checks/sign-in';

const front = createServer((request, response) => {
  const url = new URL(request.url ?? '/', FRONT);
  if (request.method === 'POST' && url.pathname === FRESH_SIGN_IN_PATH) {
    request.resume();
    const subject = url.searchParams.get('as') ?? adminOf(request);
    if (!ADMINS.has(subject)) {
      response.writeHead(400).end();
      return;
    }
    signIn(subject).then(
      () =>
        response
          .writeHead(204, {
            'set-cookie': `${ADMIN_COOKIE}=${subject}; Path=/; HttpOnly; SameSite=Strict`,
          })
          .end(),
      () => response.writeHead(502).end()
    );
    return;
  }
  const sessionCookie = sessions.get(adminOf(request));
  if (sessionCookie === undefined) {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The admin console is not signed in yet.\n');
    request.resume();
    return;
  }
  const headers = { ...request.headers, cookie: sessionCookie };
  const upstream = httpRequest(
    { host: HOST, port: CONSOLE_PORT, method: request.method, path: request.url, headers },
    (answer) => {
      response.writeHead(answer.statusCode ?? 502, answer.headers);
      answer.pipe(response);
    }
  );
  upstream.on('error', () => {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The admin console did not answer.\n');
  });
  request.pipe(upstream);
});

realmServer.listen(REALM_PORT, HOST);
front.listen(FRONT_PORT, HOST);

const app = spawn(process.execPath, ['../../dist/apps/admin-console/server/index.mjs'], {
  cwd: join(import.meta.dirname, '..'),
  env: {
    ...process.env,
    PORT: String(CONSOLE_PORT),
    HOST,
    ADMIN_CONSOLE_SESSION_SECRET: randomBytes(48).toString('base64'),
    ADMIN_CONSOLE_ISSUER: REALM,
    ADMIN_CONSOLE_REALM_ID: OPERATOR_REALM_ID,
    ADMIN_CONSOLE_CLIENT_KEY_FILE: keyFile,
    ADMIN_CONSOLE_URL: FRONT,
    ADMIN_CONSOLE_ADMIN_API_URL: REALM,
  },
  stdio: ['ignore', 'inherit', 'inherit'],
});

function stop(): void {
  app.kill('SIGTERM');
}
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
app.on('exit', (code, signal) => {
  rmSync(keyDirectory, { recursive: true, force: true });
  realmServer.close();
  front.close();
  process.exitCode = code ?? (signal === 'SIGTERM' ? 0 : 1);
});

void signInOnceUp();
