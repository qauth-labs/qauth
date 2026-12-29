/**
 * Serves the built account console for the browser checks of apps/ui-checks
 * (`pages.json`), signed in to a fake realm (#684):
 *
 * - `127.0.0.1:4440`, the front: every request goes to the console with the
 *   session cookie of a person this script signed in, as that person's
 *   browser sends it, and the console's answer comes back as it is. The
 *   checks open a URL and nothing more, so they cannot sign in themselves;
 *   the console's own pages and headers are what they read. It answers `502`
 *   until the sign-in is done, and Playwright waits for it. A browser that
 *   holds the cookie `qauth-checks-own-browser` keeps its own cookies: a
 *   check that changes an account signs in a person of its own, through the
 *   console and the fake realm, as a browser does, and the checks that read
 *   the shared person's pages meanwhile see them unchanged.
 * - `127.0.0.1:4442`, the fake realm (`src/testing/fake-account-realm.ts`):
 *   its OpenID endpoints and its account API, which check the console's
 *   client key and token as QAuth does. A browser signs in as the person its
 *   cookie `fake-realm-person` names, and its passkey set-up is a page on
 *   `localhost:4442`, where the browser's authenticator creates the passkey.
 *   It offers one mock provider and wallet sign-in, whose links are a page of
 *   its own that asks before it links.
 * - `127.0.0.1:4441`, the console: `dist/apps/account-console/server/index.mjs`,
 *   which the command in `pages.json` builds first (in the checks' mode, so
 *   `?state=` shows a section's loading and error states), with a session
 *   secret and a client key made for this run alone. Its public URL is the
 *   front's.
 *
 * Node built-ins and jose (through the fake realm), run with Node's type
 * stripping: `node checks/serve.mts` from apps/account-console. It stops the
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
  createClientKeyPair,
  createFakeAccountRealm,
} from '../src/testing/fake-account-realm.ts';

const HOST = '127.0.0.1';
const FRONT_PORT = 4440;
const CONSOLE_PORT = 4441;
const REALM_PORT = 4442;
const FRONT = `http://${HOST}:${FRONT_PORT}`;
const CONSOLE = `http://${HOST}:${CONSOLE_PORT}`;
const REALM = `http://${HOST}:${REALM_PORT}`;

const { privateJwk, publicJwk } = await createClientKeyPair();
// The checks sign in once and run for longer than the account API's five
// minutes: a change they make (a refused new password) is never challenged.
// Nor is the shared person's token refreshed during a run, which would leave
// the security log with no sign-in marked as this browser's.
const realm = await createFakeAccountRealm({
  issuer: REALM,
  clientKey: publicJwk,
  freshSeconds: 24 * 3600,
  tokenSeconds: 24 * 3600,
  browser: { passkeyOrigin: `http://localhost:${REALM_PORT}` },
});

realm.offerLinks({
  providers: [{ provider: 'oidc_work', providerName: 'Example Work' }],
  wallets: true,
});

// The realm's own texts (#1599), on the pages of one person alone, whom one check signs in: every
// other check reads QAuth's. One text the page shows, and one it cannot format.
realm.setTextOverrides(
  {
    en: {
      'account.name': 'Example account',
      'account.overview.heading': 'Everything about you',
      'account.shell.sign-out': 'Leave {nowhere',
    },
  },
  '1599f0a0-0000-4000-8000-000000001599'
);

/** The cookie by which a browser keeps its own cookies at the front. */
const OWN_BROWSER_COOKIE = 'qauth-checks-own-browser';

// The console reads its client key from a file, as a deployment's secret
// mount gives it; this one lives as long as the run.
const keyDirectory = mkdtempSync(join(tmpdir(), 'account-console-checks-'));
const keyFile = join(keyDirectory, 'client-key.json');
writeFileSync(keyFile, JSON.stringify(privateJwk), { mode: 0o600 });

// ── The fake realm, over HTTP ───────────────────────────────────────

async function requestOf(
  incoming: IncomingMessage,
  origin: string
): Promise<Request> {
  const chunks: Buffer[] = [];
  for await (const chunk of incoming) chunks.push(chunk as Buffer);
  const headers = new Headers();
  for (const [name, value] of Object.entries(incoming.headers)) {
    if (typeof value === 'string') headers.set(name, value);
    else if (Array.isArray(value))
      for (const item of value) headers.append(name, item);
  }
  const method = incoming.method ?? 'GET';
  return new Request(new URL(incoming.url ?? '/', origin), {
    method,
    headers,
    ...(method === 'GET' || method === 'HEAD'
      ? {}
      : { body: Buffer.concat(chunks) }),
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

let sessionCookie: string | undefined;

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

/** Sign the person in through the console's own routes, as a browser would. */
async function signIn(): Promise<void> {
  const start = await consoleFetch('/auth/login');
  const location = start.headers.get('location');
  if (start.status !== 302 || location === null)
    throw new Error(`sign-in: ${start.status}`);
  const login = pairsOf(start).join('; ');
  const callback = new URL(realm.authorize(location));
  const done = await consoleFetch(
    `${callback.pathname}${callback.search}`,
    login
  );
  const session = pairsOf(done).find((pair) =>
    pair.startsWith('qauth-session=')
  );
  if (done.status !== 303 || session === undefined)
    throw new Error(`callback: ${done.status}`);
  sessionCookie = session;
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
  process.stderr.write(
    'The checks could not sign in to the account console.\n'
  );
  stop();
}

const front = createServer((request, response) => {
  if (sessionCookie === undefined) {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The account console is not signed in yet.\n');
    request.resume();
    return;
  }
  const ownBrowser = (request.headers.cookie ?? '')
    .split(';')
    .some((pair) => pair.trim().startsWith(`${OWN_BROWSER_COOKIE}=`));
  const headers = ownBrowser
    ? request.headers
    : { ...request.headers, cookie: sessionCookie };
  const upstream = httpRequest(
    {
      host: HOST,
      port: CONSOLE_PORT,
      method: request.method,
      path: request.url,
      headers,
    },
    (answer) => {
      response.writeHead(answer.statusCode ?? 502, answer.headers);
      answer.pipe(response);
    }
  );
  upstream.on('error', () => {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The account console did not answer.\n');
  });
  request.pipe(upstream);
});

realmServer.listen(REALM_PORT, HOST);
front.listen(FRONT_PORT, HOST);

const app = spawn(
  process.execPath,
  ['../../dist/apps/account-console/server/index.mjs'],
  {
    cwd: join(import.meta.dirname, '..'),
    env: {
      ...process.env,
      PORT: String(CONSOLE_PORT),
      HOST,
      ACCOUNT_CONSOLE_SESSION_SECRET: randomBytes(48).toString('base64'),
      ACCOUNT_CONSOLE_ISSUER: REALM,
      ACCOUNT_CONSOLE_CLIENT_KEY_FILE: keyFile,
      ACCOUNT_CONSOLE_URL: FRONT,
    },
    stdio: ['ignore', 'inherit', 'inherit'],
  }
);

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
