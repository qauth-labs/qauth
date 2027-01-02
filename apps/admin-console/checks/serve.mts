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
 *   (#679's end-to-end test) asks for it first. The front is the proxy in
 *   front of the console, and the console trusts it as a deployment trusts
 *   its own (`ADMIN_CONSOLE_TRUST_PROXY`): the console lets one browser start
 *   only so many sign-ins a minute (`src/server/sign-in-limit.ts`), so each
 *   sign-in the script makes comes from an address of its own
 *   (`X-Forwarded-For`, from 192.0.2.0/24), as the browsers the checks are
 *   would, and a browser's own `X-Forwarded-*` is dropped (#704). The new
 *   session is that browser's alone: the answer sets a cookie, `qauth-checks-session`, by
 *   which the front sends it that session from then on. Every other browser
 *   keeps the session it had, so a page another check loaded, and the CSRF
 *   token the console bound to that session, keep working while the checks
 *   run in parallel. A realm a check creates is seen by the session that
 *   created it alone (`fake-realms.ts`, #1505), so no other check's page,
 *   each of which lists the realms, changes under it.
 * - A second admin (#680): `POST /__checks/sign-in?as=<account>` signs in
 *   one of the fake realm's other security admins instead. Two browser
 *   contexts are then two admins, as the approvals end-to-end test needs:
 *   one files a request, the other approves it. The answer also sets
 *   `qauth-checks-admin` to the account, which the fake realm's approval
 *   page reads to give its approval as that admin. A browser that never
 *   signed in is the first admin, as every other check is. The operator
 *   realm's second security admin holds a grant on the operator realm alone,
 *   so the realm screens show it what simple mode shows (#1505).
 * - The mail of a resource server's review (#705): `GET /__checks/review-notices`
 *   answers, as JSON, the notices the fake realm's admin API recorded when an
 *   admin approved or rejected a developer's resource server, which it mails
 *   the developer: the end-to-end test of an approval reads that the
 *   developer was told. It reads the fake realm and changes nothing.
 * - What the sign-in pages show of a realm (#1599): `GET /__checks/page-settings?realm=<id>`
 *   answers, as JSON, the brand, the logos and the texts the fake realm holds for it. The
 *   end-to-end test of the brand saves them here and hands them to the ceremony app's checks
 *   (`POST /__checks/page-settings` there), whose stub answers a step read with them, as the auth
 *   server does. It reads the fake realm and changes nothing.
 * - A walk of a flow graph (#568): `GET /__checks/person?to=<path>` signs a new admin in on this
 *   browser, at a realm of their own, and opens the path ({@link openAsNewPerson}). What the walk
 *   changes is so nobody else's.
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
import { createHash, randomBytes, randomUUID } from 'node:crypto';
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
  createSigningKeyPair,
  type FakeOperatorRealm,
  type FakeOperatorRealmOptions,
  OPERATOR_REALM_ID,
  SECOND_ADMIN_SUBJECT,
} from '../src/testing/fake-operator-realm.ts';

/** The cookie that names a browser's own session, once it signed in through the front. */
const SESSION_KEY_COOKIE = 'qauth-checks-session';

/** The cookie that names the person `/__checks/person` made, whose browser has a realm of its own. */
const PERSON_COOKIE = 'qauth-checks-person';

const HOST = '127.0.0.1';
const FRONT_PORT = 4450;
const CONSOLE_PORT = 4451;
const REALM_PORT = 4452;
const FRONT = `http://${HOST}:${FRONT_PORT}`;
const CONSOLE = `http://${HOST}:${CONSOLE_PORT}`;
const REALM = `http://${HOST}:${REALM_PORT}`;

const { privateJwk, publicJwk } = await createClientKeyPair();
const realmSettings = {
  issuer: REALM,
  adminApiUrl: REALM,
  clientKey: publicJwk,
  signingKey: await createSigningKeyPair(),
} satisfies FakeOperatorRealmOptions;
/** The realm every check shares. */
const realm = await createFakeOperatorRealm({
  ...realmSettings,
  privateRealms: true,
});

// The console reads its client key from a file, as a deployment's secret
// mount gives it; this one lives as long as the run.
const keyDirectory = mkdtempSync(join(tmpdir(), 'admin-console-checks-'));
const keyFile = join(keyDirectory, 'client-key.json');
writeFileSync(keyFile, JSON.stringify(privateJwk), { mode: 0o600 });

// ── The fake operator realm, over HTTP ───────────────────────────────────────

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

/** The realm of each person `/__checks/person` made, by the key their browser's cookie holds. */
const personRealms = new Map<string, FakeOperatorRealm>();

/** The value of the cookie `name`, or `undefined`. */
function cookieOf(cookies: string | null, name: string): string | undefined {
  for (const pair of (cookies ?? '').split(';')) {
    const [key, value] = pair.trim().split('=');
    if (key === name && value !== undefined) return value;
  }
  return undefined;
}

/**
 * The realm a request is for: the one of the person whose browser sends it, or, for a request the
 * console's server sends, the one that issued the code or the token it brings. Every other request is
 * the shared realm's.
 */
async function realmOf(request: Request): Promise<FakeOperatorRealm> {
  const person = cookieOf(request.headers.get('cookie'), PERSON_COOKIE);
  const own = person === undefined ? undefined : personRealms.get(person);
  if (own !== undefined) return own;
  const realms = [...personRealms.values()];
  const bearer = (request.headers.get('authorization') ?? '').split(' ')[1];
  if (bearer !== undefined)
    return realms.find((each) => each.issued(bearer)) ?? realm;
  if (request.method !== 'POST') return realm;
  const body = new URLSearchParams(await request.clone().text());
  const presented = ['code', 'refresh_token', 'token'].flatMap(
    (name) => body.get(name) ?? []
  );
  return (
    realms.find((each) => presented.some((value) => each.issued(value))) ??
    realm
  );
}

const realmServer = createServer((incoming, response) => {
  requestOf(incoming, REALM)
    .then(async (request) => (await realmOf(request)).handle(request))
    .then((answer) => send(response, answer))
    .catch(() => {
      response.writeHead(500).end();
    });
});

// ── The sign-in this script does, and the front ──────────────────────────────

/** A session the front sends a browser: the admin it signed in, and the console's session cookie. */
interface Session {
  readonly subject: string;
  readonly cookie: string;
}

/** The session the script signed in on start-up: a browser that never signed in has this one. */
let startUpSession: Session | undefined;

/** The sessions `POST /__checks/sign-in` made, each one browser's, by the key its cookie holds. */
const browserSessions = new Map<string, Session>();

/**
 * The admins a check may sign in as: the first, Acme's security admin (#680), and the operator
 * realm's second security admin, who is listed the operator realm alone (#1505).
 */
const ADMINS = new Set([
  ADMIN_SUBJECT,
  ACME_ADMIN_SUBJECT,
  SECOND_ADMIN_SUBJECT,
]);

/**
 * The cookie that names the admin a browser signed in as through the front. The fake realm's
 * approval page reads it, and gives its approval as that admin.
 */
const ADMIN_COOKIE = APPROVER_COOKIE;

/**
 * One request to the console, with the cookies given, from the browser at
 * `address` as the front, a proxy the console trusts, reports it.
 */
async function consoleFetch(
  path: string,
  address: string,
  cookie?: string
): Promise<Response> {
  return fetch(`${CONSOLE}${path}`, {
    redirect: 'manual',
    headers: {
      'x-forwarded-for': address,
      ...(cookie === undefined ? {} : { cookie }),
    },
  });
}

/** The sign-ins the script made, each from an address of its own. */
let signIns = 0;

/**
 * The address of the browser the next sign-in comes from: one of
 * 192.0.2.0/24 (TEST-NET-1), in turn. The console counts a browser's
 * sign-ins by its address, and no check makes 254 of them in a minute.
 */
function nextBrowserAddress(): string {
  signIns += 1;
  return `192.0.2.${(signIns % 254) + 1}`;
}

/** The `name=value` pairs of a response's cookies. */
const pairsOf = (response: Response): string[] =>
  response.headers.getSetCookie().map((cookie) => cookie.split(';')[0] ?? '');

/** Sign `subject` in through the console's own routes, as a browser would. */
async function signIn(subject: string = ADMIN_SUBJECT): Promise<Session> {
  const address = nextBrowserAddress();
  const start = await consoleFetch('/auth/login', address);
  const location = start.headers.get('location');
  if (start.status !== 302 || location === null)
    throw new Error(`sign-in: ${start.status}`);
  const login = pairsOf(start).join('; ');
  // The realm issues its code to the admin it signs in next; nothing awaits in between.
  realm.signInAs(subject);
  const authorized = realm.authorize(location);
  realm.signInAs(ADMIN_SUBJECT);
  const callback = new URL(authorized);
  const done = await consoleFetch(
    `${callback.pathname}${callback.search}`,
    address,
    login
  );
  const session = pairsOf(done).find((pair) =>
    pair.startsWith('qauth-session=')
  );
  if (done.status !== 303 || session === undefined)
    throw new Error(`callback: ${done.status}`);
  return { subject, cookie: session };
}

/** The session a browser's request goes with: its own, once it signed in, or the start-up one. */
function sessionOf(request: IncomingMessage): Session | undefined {
  for (const pair of (request.headers.cookie ?? '').split(';')) {
    const [name, value] = pair.trim().split('=');
    if (name !== SESSION_KEY_COOKIE || value === undefined) continue;
    const own = browserSessions.get(value);
    if (own !== undefined) return own;
  }
  return startUpSession;
}

async function signInOnceUp(): Promise<void> {
  for (let attempt = 0; attempt < 600; attempt += 1) {
    try {
      startUpSession = await signIn();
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

/** The front's own path that signs a new admin in, at a realm of their own. */
const PERSON_PATH = '/__checks/person';

/** The front's own path that answers the review mail the fake realm recorded (#705). */
const REVIEW_NOTICES_PATH = '/__checks/review-notices';

/** The front's own path that answers what a realm's sign-in pages show of it (#1599). */
const PAGE_SETTINGS_PATH = '/__checks/page-settings';

/** What a person's realm may be, by the `with` parameter of `/__checks/person`: names between commas. */
const HAVING = new Map<string, Partial<FakeOperatorRealmOptions>>(
  Object.entries({
    /** The admin's grant names the tenant realm alone. */
    tenantGrantOnly: { tenantGrantOnly: true },
    /** A second admin's approval is mandatory. */
    twoAdmin: { twoAdmin: 'mandatory' },
    /** No other admin could approve. */
    alone: { eligibleApprovers: 0 },
    /** The operator realm is the deployment's only realm. */
    simpleMode: { simpleMode: true },
    /** The tenant realm's own admin holds a second role. */
    secondRole: { administration: { tenantSecondRole: true } },
    /** The tenant realm has a second admin of its own, and two custom roles. */
    secondAdmin: {
      administration: { tenantSecondAdmin: true, tenantCustomRoles: true },
    },
    /** Two of the operator realm's admins may approve now. */
    twoApprovers: { administration: { secondAdminApproves: true } },
    /** No live realm has its paired sandbox yet. */
    unpaired: { unpaired: true },
    /** The operator realm has a second service account and workload issuer. */
    twoServiceAccounts: { twoServiceAccounts: true },
    /** A page of `realms.list` holds one realm. */
    smallPages: { realmPageSize: 1 },
    /** Each approval is given as soon as it is filed: the walk is not about the approval page. */
    approves: { decidesApprovals: 'approved' },
    /** Each approval is given a while after it is filed: the page shows that it waits. */
    approvesLater: { decidesApprovals: 'approved', decidesAfter: 5000 },
    /** Each approval is denied as soon as it is filed. */
    denies: { decidesApprovals: 'denied' },
    /** The server's Authority Tree is off: it serves no agent of a user. */
    treeOff: { authorityTree: false },
    /** The admin holds the role `viewer` alone. */
    viewer: { viewer: true },
    /** Someone else asks each required action of an account just before the admin does. */
    askedMeanwhile: { askedMeanwhile: true },
  })
);

/**
 * `GET /__checks/person?to=<path>`: signs a new admin in on this browser, through the console and a
 * realm of their own, and opens the path. A replay of a flow graph can only open an address, and each
 * of its walks starts here. Beside `to`:
 *
 * - `with=<name>,<name>`: what the realm is like ({@link HAVING});
 * - `as=<account>`: the admin, one of {@link ADMINS};
 * - `signIn=false`: nobody is signed in, and the path opens as it is;
 * - `age=<seconds>`: how long ago the sign-in was, for a security operation that asks for a fresh one;
 * - `fail=<METHOD> <path after the realm>`: the admin API's call that fails, with `status` and `code`,
 *   or with `unreachable=true` as a call nothing answers. Without `fail`, `status` fails every call.
 *   `failRealm=<id>` fails it on that realm alone.
 * - `stale=true`: a page with only the sign-out form of a session that ended, in place of `to`.
 */
async function openAsNewPerson(
  url: URL,
  response: ServerResponse
): Promise<void> {
  const query = url.searchParams;
  const having = (query.get('with') ?? '').split(',').filter(Boolean);
  const subject = query.get('as') ?? ADMIN_SUBJECT;
  if (having.some((name) => !HAVING.has(name)) || !ADMINS.has(subject)) {
    response.writeHead(400).end();
    return;
  }
  const own = await createFakeOperatorRealm({
    ...realmSettings,
    ...Object.assign({}, ...having.map((name) => HAVING.get(name))),
  });
  own.signInAs(subject);
  const age = query.get('age');
  if (age !== null) own.ageSignIn(Number(age));
  const route = query.get('fail');
  const status = query.get('status');
  const code = query.get('code');
  const failRealm = query.get('failRealm');
  if (route !== null || status !== null)
    own.failAdminApi('failed for a walk', {
      ...(route === null ? {} : { route }),
      ...(status === null ? {} : { status: Number(status) }),
      ...(code === null ? {} : { code }),
      ...(failRealm === null ? {} : { realm: failRealm }),
      unreachable: query.get('unreachable') === 'true',
    });
  const person = randomUUID();
  personRealms.set(person, own);
  const to = query.get('to') ?? '/';
  const cookies = [
    `${PERSON_COOKIE}=${person}; Path=/; HttpOnly; SameSite=Lax`,
    `${ADMIN_COOKIE}=${subject}; Path=/; HttpOnly; SameSite=Lax`,
  ];
  if (query.get('stale') === 'true') {
    // What is left on the screen of a console page once its session ended: the button that signs out.
    response.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'set-cookie': cookies,
    });
    response.end(
      '<!doctype html><html lang="en"><title>Admin console</title><main>' +
        '<form method="post" action="/auth/logout">' +
        '<input type="hidden" name="csrf" value="of-a-session-that-ended">' +
        '<button>Sign out</button></form></main></html>'
    );
    return;
  }
  response.writeHead(302, {
    // `/.` begins the path, so nothing in `to` can change the host. A browser drops it.
    location:
      query.get('signIn') === 'false'
        ? `${FRONT}/.${to}`
        : `/auth/login?returnTo=${encodeURIComponent(to)}`,
    'set-cookie': cookies,
  });
  response.end();
}

/**
 * An address of its own for each person `/__checks/person` made: the console takes so many sign-ins from
 * one address, and every walk starts with one.
 */
function addressOf(person: string): string {
  const [a, b, c] = createHash('sha256').update(person).digest();
  return `10.${a}.${b}.${c}`;
}

const front = createServer((request, response) => {
  const url = new URL(request.url ?? '/', FRONT);
  if (request.method === 'GET' && url.pathname === PERSON_PATH) {
    request.resume();
    openAsNewPerson(url, response).catch(() => response.writeHead(500).end());
    return;
  }
  if (request.method === 'GET' && url.pathname === REVIEW_NOTICES_PATH) {
    request.resume();
    response
      .writeHead(200, { 'content-type': 'application/json' })
      .end(JSON.stringify(realm.reviewNotices()));
    return;
  }
  if (request.method === 'GET' && url.pathname === PAGE_SETTINGS_PATH) {
    request.resume();
    response
      .writeHead(200, { 'content-type': 'application/json' })
      .end(
        JSON.stringify(
          realm.pageSettingsOf(url.searchParams.get('realm') ?? '')
        )
      );
    return;
  }
  if (request.method === 'POST' && url.pathname === FRESH_SIGN_IN_PATH) {
    request.resume();
    const subject =
      url.searchParams.get('as') ??
      sessionOf(request)?.subject ??
      ADMIN_SUBJECT;
    if (!ADMINS.has(subject)) {
      response.writeHead(400).end();
      return;
    }
    signIn(subject).then(
      (session) => {
        const key = randomBytes(16).toString('base64url');
        browserSessions.set(key, session);
        response
          .writeHead(204, {
            'set-cookie': [
              `${SESSION_KEY_COOKIE}=${key}; Path=/; HttpOnly; SameSite=Strict`,
              `${ADMIN_COOKIE}=${subject}; Path=/; HttpOnly; SameSite=Strict`,
            ],
          })
          .end();
      },
      () => response.writeHead(502).end()
    );
    return;
  }
  const sessionCookie = sessionOf(request)?.cookie;
  if (sessionCookie === undefined) {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The admin console is not signed in yet.\n');
    request.resume();
    return;
  }
  // The browser of a person `/__checks/person` made keeps the console's own cookies, as any browser.
  const person = cookieOf(request.headers.cookie ?? null, PERSON_COOKIE);
  const own = person !== undefined && personRealms.has(person);
  // A browser reports no address of its own: the front is the proxy the
  // console trusts, so it drops any X-Forwarded-* the browser sent.
  const headers = {
    ...Object.fromEntries(
      Object.entries(request.headers).filter(
        ([name]) => !name.startsWith('x-forwarded-')
      )
    ),
    ...(own
      ? { 'x-forwarded-for': addressOf(person) }
      : { cookie: sessionCookie }),
  };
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
    response.end('The admin console did not answer.\n');
  });
  request.pipe(upstream);
});

// A replay's engine may be far away and keeps its connections between walks. Node
// closes an idle one after some seconds, and a request sent before the engine
// hears of it is lost, so these stay open for longer than a walk takes.
const IDLE_LIMIT = 10 * 60_000;
for (const server of [realmServer, front]) server.keepAliveTimeout = IDLE_LIMIT;

realmServer.listen(REALM_PORT, HOST);
front.listen(FRONT_PORT, HOST);

const app = spawn(
  process.execPath,
  ['../../dist/apps/admin-console/server/index.mjs'],
  {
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
      ADMIN_CONSOLE_TRUST_PROXY: HOST,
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
