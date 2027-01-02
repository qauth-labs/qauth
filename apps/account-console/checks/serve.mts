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
 *   the shared person's pages meanwhile see them unchanged. A replay of the
 *   UI graphs, which can only open an address, gets such a person at
 *   `/checks/person` ({@link openAsNewPerson}), and reads the codes sent to
 *   them at `/checks/codes`.
 * - `127.0.0.1:4442`, the fake realm (`src/testing/fake-account-realm.ts`):
 *   its OpenID endpoints and its account API, which check the console's
 *   client key and token as QAuth does. A browser signs in as the person its
 *   cookie `fake-realm-person` names, and its passkey set-up is a page on
 *   `localhost:4442`, where the browser's authenticator creates the passkey.
 *   It offers three mock providers and wallet sign-in, whose links are a page of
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
  createClientKeyPair,
  createFakeAccountRealm,
  DEFAULT_SIGN_IN_METHODS,
  FAKE_CONTACT_ADDRESS,
  FAKE_LINK_LABEL,
  FAKE_LINKED_AT,
  FAKE_REALM_ASKS_COOKIE,
  FAKE_REALM_PERSON_COOKIE,
  fakeTotpCode,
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
  providers: [
    { provider: 'oidc_work', providerName: 'Example Work' },
    { provider: 'oidc_school', providerName: 'Example School' },
    { provider: 'oidc_club', providerName: 'Example Club' },
  ],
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

/** The cookie that names the path a browser asks for and stays on its page (`stay` of {@link openAsNewPerson}). */
const STAY_COOKIE = 'qauth-checks-stay';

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

// ── A person of a walk's own ────────────────────────────────────────

/** Links accounts at these providers to a person, one at a provider the realm has turned off, and a wallet. */
function link(subject: string, providers: readonly string[]): void {
  realm.setLinkedAccounts(subject, [
    ...providers.map((provider) => ({
      id: randomUUID(),
      provider,
      label: FAKE_LINK_LABEL,
      createdAt: FAKE_LINKED_AT,
    })),
    {
      id: randomUUID(),
      provider: 'oidc_former',
      label: 'ada@former.example',
      createdAt: '2026-10-02T09:30:00Z',
    },
  ]);
  realm.setWallets(subject, [
    {
      id: randomUUID(),
      credentialType: 'Example ID',
      issuer: 'https://issuer.example',
      linkedAt: FAKE_LINKED_AT,
    },
  ]);
}

/** What a new person may have, by the `with` parameter of `/checks/person`. */
const HAVING: Readonly<Record<string, (subject: string) => void>> = {
  apps: (subject) =>
    realm.setConsents(subject, [
      ...realm.consentsOf(subject),
      // One more than a page of the list holds.
      ...Array.from({ length: 47 }, (_, n) => ({
        id: randomUUID(),
        client_id: `dcr-walk-${n}`,
        client_name: `App ${n}`,
        client: {
          kind: 'unverified' as const,
          declaredName: `App ${n}`,
          newClient: false,
        },
        scopes: ['openid'],
        grantedAt: '2026-09-01T10:00:00Z',
      })),
    ]),
  // One of each thing a deletion takes with it.
  developer: (subject) => {
    realm.setDeveloperOwned(subject, { clients: 1, apiKeys: 1 });
    realm.setAgentsOwned(subject, { inactive: 1, active: 0 });
    realm.setConsents(subject, realm.consentsOf(subject).slice(0, 1));
  },
  authenticator: (subject) =>
    realm.setSignInMethods(subject, {
      ...DEFAULT_SIGN_IN_METHODS,
      totp: { enabled: true },
      recoveryCodes: { remaining: 10 },
      freshAuthenticationFactor: 'otp',
    }),
  passkey: (subject) =>
    realm.setPasskeys(
      subject,
      // Both are called as the set-up calls a new one, so whichever is the first has the same name.
      [
        ['Firefox on Linux', '2026-12-20T10:00:00Z'],
        ['Firefox on Linux', '2026-12-01T10:00:00Z'],
      ].map(([nickname = '', createdAt = '']) => ({
        id: randomUUID(),
        nickname,
        provider: 'Example Passkey Manager',
        backedUp: true,
        createdAt,
        lastUsedAt: null,
      }))
    ),
  // Signed in on a phone and a laptop too, with a log of all that happened.
  history: (subject) => realm.giveHistory(subject),
  // Two recovery codes of the ten are left.
  codes: (subject) =>
    realm.setSignInMethods(subject, {
      ...DEFAULT_SIGN_IN_METHODS,
      totp: { enabled: true },
      recoveryCodes: { remaining: 2 },
      freshAuthenticationFactor: 'otp',
    }),
  // Two passkeys and two recovery codes, and no password.
  passwordless: (subject) =>
    realm.setSignInMethods(subject, {
      ...DEFAULT_SIGN_IN_METHODS,
      password: {
        ...DEFAULT_SIGN_IN_METHODS.password,
        set: false,
        changedAt: null,
      },
      passkeys: { count: 2, available: true },
      recoveryCodes: { remaining: 2 },
      freshAuthenticationFactor: 'pop',
    }),
  link: (subject) => link(subject, ['oidc_school']),
  links: (subject) => link(subject, ['oidc_school', 'oidc_work', 'oidc_club']),
  contact: (subject) => {
    realm.setSignInMethods(subject, {
      ...DEFAULT_SIGN_IN_METHODS,
      password: {
        ...DEFAULT_SIGN_IN_METHODS.password,
        set: false,
        changedAt: null,
      },
      passkeys: { count: 1, available: true },
      freshAuthenticationFactor: 'pop',
    });
    realm.setAddresses(subject, {
      signInAddress: null,
      contactAddress: FAKE_CONTACT_ADDRESS,
    });
  },
};
/** {@link HAVING} by the name an address gives, so a name every object has, such as `__proto__`, finds nothing. */
const GIVEN = new Map(Object.entries(HAVING));

/** The person `/checks/person` made last for each page: a replay walks a page with one at a time. */
const newest = new Map<string, string>();

/**
 * `GET /checks/person?to=<path>[&with=<what they have>][&signIn=false][&stay=<path>]`: signs a new person
 * in on this browser, through the console and the fake realm, and opens the
 * path. A walk that changes the account so changes nobody else's. With
 * `signIn=false` nobody is signed in: the path opens as it is, and the realm
 * asks the person on a page of its own once they do sign in. With
 * `stay=<path>`, that path answers `204` once the console has answered, which
 * keeps the browser on its page, so a walk can read the page that was left for
 * it: a browser says nothing of a page while it waits for the next one.
 */
function openAsNewPerson(url: URL, response: ServerResponse): void {
  const having = url.searchParams.get('with');
  const give = having === null ? () => undefined : GIVEN.get(having);
  if (typeof give !== 'function') {
    response.writeHead(400).end();
    return;
  }
  const person = randomUUID();
  give(person);
  const to = url.searchParams.get('to') ?? '/';
  newest.set(to, person);
  const signsIn = url.searchParams.get('signIn') !== 'false';
  const stay = url.searchParams.get('stay');
  response.writeHead(302, {
    // `/.` begins the path, so nothing in `to` can change the host. A browser drops it.
    location: signsIn
      ? `/auth/login?returnTo=${encodeURIComponent(to)}`
      : `${FRONT}/.${to}`,
    'set-cookie': [
      `${OWN_BROWSER_COOKIE}=1; Path=/`,
      `${FAKE_REALM_PERSON_COOKIE}=${person}; Path=/`,
      ...(signsIn ? [] : [`${FAKE_REALM_ASKS_COOKIE}=1; Path=/`]),
      ...(stay === null
        ? []
        : [`${STAY_COOKIE}=${encodeURIComponent(stay)}; Path=/`]),
    ],
  });
  response.end();
}

/**
 * `GET /checks/stale-page`: what is left on a browser's screen of a page of
 * the console once its session ended: the button that signs out, which posts
 * as the console's own does, with the check value of a session that is gone.
 */
function sendStalePage(response: ServerResponse): void {
  response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  response.end(
    '<!doctype html><html lang="en"><title>Account</title><main>' +
      '<form method="post" action="/auth/logout">' +
      '<input type="hidden" name="csrf" value="of-a-session-that-ended">' +
      '<button>Sign out</button></form></main></html>'
  );
}

/**
 * `GET /checks/codes`: the code mailed to the new address of the person who
 * changes theirs, and the one the authenticator app shows for the set-up that
 * waits.
 */
function sendCodes(response: ServerResponse): void {
  const changing = newest.get('/profile/address');
  const settingUp = newest.get('/security/authenticator-app');
  const secret =
    settingUp === undefined ? undefined : realm.totpEnrolmentOf(settingUp);
  response.writeHead(200, { 'content-type': 'application/json' });
  response.end(
    JSON.stringify({
      address:
        changing === undefined ? undefined : realm.addressCodeOf(changing),
      totp: secret === undefined ? undefined : fakeTotpCode(secret),
    })
  );
}

/**
 * An address of its own for each person `/checks/person` made. The console
 * takes a number of sign-ins from one address, and every walk of a replay
 * starts with one, all of them from this machine.
 */
function addressOf(cookies: string): string {
  const [, person = ''] =
    new RegExp(`(?:^|; )${FAKE_REALM_PERSON_COOKIE}=([^;]*)`).exec(cookies) ??
    [];
  const [a, b, c] = createHash('sha256').update(person).digest();
  return `10.${a}.${b}.${c}`;
}

const front = createServer((request, response) => {
  if (sessionCookie === undefined) {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The account console is not signed in yet.\n');
    request.resume();
    return;
  }
  const url = new URL(request.url ?? '/', FRONT);
  if (url.pathname === '/checks/person') {
    openAsNewPerson(url, response);
    return;
  }
  if (url.pathname === '/checks/stale-page') {
    sendStalePage(response);
    return;
  }
  if (url.pathname === '/checks/codes') {
    sendCodes(response);
    return;
  }
  const ownBrowser = (request.headers.cookie ?? '')
    .split(';')
    .some((pair) => pair.trim().startsWith(`${OWN_BROWSER_COOKIE}=`));
  const headers = ownBrowser
    ? {
        ...request.headers,
        'x-forwarded-for': addressOf(request.headers.cookie ?? ''),
      }
    : { ...request.headers, cookie: sessionCookie };
  const stays = (request.headers.cookie ?? '')
    .split(';')
    .some(
      (pair) =>
        pair.trim() === `${STAY_COOKIE}=${encodeURIComponent(url.pathname)}`
    );
  const upstream = httpRequest(
    {
      host: HOST,
      port: CONSOLE_PORT,
      method: request.method,
      path: request.url,
      headers,
    },
    (answer) => {
      if (stays) {
        answer.resume();
        response.writeHead(204).end();
        return;
      }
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

// A replay's engine is far away and keeps its connections between walks. Node
// closes an idle one after some seconds, and a request sent before the engine
// hears of it is lost, so these stay open for longer than a walk takes.
const IDLE_LIMIT = 10 * 60_000;
for (const server of [realmServer, front]) server.keepAliveTimeout = IDLE_LIMIT;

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
      // The front, which says whose request it is (`addressOf`).
      ACCOUNT_CONSOLE_TRUST_PROXY: HOST,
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
