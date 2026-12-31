/**
 * Serves the built developer portal for the browser checks of apps/ui-checks
 * (`pages.json`), signed in to a fake realm through the portal's own redirect
 * sign-in (#625, #710), reading a stub developer API:
 *
 * - `127.0.0.1:4460`, the front: every request goes to the portal with the
 *   session cookie of a developer this script signed in, as that developer's
 *   browser sends it, and the portal's answer comes back as it is. The checks
 *   open a URL and nothing more, so they cannot sign in themselves; the
 *   portal's own pages, headers and server functions are what they read. It
 *   answers `502` until the sign-in is done, and Playwright waits for it.
 *   Every answer is inspected on its way: one that carries a token the realm
 *   issued the portal, in a header or its body, stops the run (but the ID
 *   token a sign-out hands the realm in its redirect), and so does
 *   a test client's token anywhere but in the answer to a POST (the flow test
 *   console's exchange, #715). A request with the cookie
 *   `ui_checks_session=flow-test` goes with a second developer session, so
 *   the check that runs a flow keeps its run apart from every other check.
 *   One with `ui_checks_session=signed-out` goes with the browser's own
 *   cookies, so it reads the sign-in page and signs up as a new browser does
 *   (#711); with `ui_checks_session=sign-up-off` it goes so to the second
 *   portal below.
 *   A replay of the UI graphs, which can only open an address, gets a
 *   session of its own at `/checks/person` ({@link openAsNewPerson}).
 * - `127.0.0.1:4463`, the fake realm (`src/testing/fake-realm.ts`): its
 *   OpenID endpoints, which check the system client's key, PKCE and the code
 *   as QAuth does. It offers sign-up. It sends a browser straight back, but
 *   asks one of `/checks/person` on a page of its own.
 * - `127.0.0.1:4465`, a second fake realm, which offers no sign-up, and
 *   `127.0.0.1:4464`, a second process of the same portal build that signs in
 *   there: the portal keeps a realm's discovery document for minutes, so one
 *   portal cannot show both.
 * - `127.0.0.1:4462`, the stub developer API the portal reads
 *   (`AUTH_SERVER_URL`): it answers only a live access token of the realm,
 *   which the portal's server sends from the session. A developer with two
 *   public clients of theirs. `demo` has two users signed
 *   in and three refresh tokens, one of the users with no name on their
 *   profile; `empty` has neither. A revocation answers as the API does and
 *   changes nothing, so every check, in any order, reads the same page. A
 *   create (the add-app wizard's, #603) answers the client it asks for and
 *   stores nothing either. A CIMD validation (#604) answers by the URL's
 *   host: a document refused, one that cannot be read now, or one accepted.
 *   Two resource servers of the developer's (#605), `notes` pending an
 *   administrator's approval and `files` approved; a registration answers a
 *   pending one and is kept for this run, answered by its id and never
 *   listed, so the list every check reads stays the same. A search (#607)
 *   answers as the API does, by the query: part of a client's name or
 *   `client_id` finds that client, the sid of `demo`'s first session finds
 *   that session, the jti `revoked-jti-1` finds a revoked token issued to
 *   `demo`, and anything else finds nothing; a query that is a token is
 *   refused (400). A token inspection answers by what the token ends with:
 *   `.not-issued` is the one 404, `.limited` a 429, any other an inspection
 *   of an expired access token of `demo`. The answer never holds the token.
 *   The realm (#715) is a live realm paired with a sandbox, whose console runs
 *   development and staging clients: `flowtest`, a development public client
 *   the fake realm runs the code + PKCE flow for, and `backend`, a staging
 *   client with a secret, both listing the console's redirect URI; `demo` and
 *   `empty` are production clients, which the console refuses.
 * - `127.0.0.1:4461`, the portal: `dist/apps/developer-portal/server/index.mjs`,
 *   which the command in `pages.json` builds first, with a client key made
 *   for this run alone. Its public URL is the front's. Before it starts, the
 *   browser's code (`dist/apps/developer-portal/public/assets/`) is read: the
 *   sign-in's code, which holds the client key and the tokens, must not be in
 *   it.
 *
 * Node built-ins and jose (through the fake realm), run with Node's type
 * stripping: `node checks/serve.mts` from apps/developer-portal. It stops the
 * portal and its servers on SIGTERM or SIGINT, removes the key file, and
 * exits when the portal does.
 */
import { spawn } from 'node:child_process';
import {
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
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
  createFakeRealm,
} from '../src/testing/fake-realm.ts';

const HOST = '127.0.0.1';
const FRONT_PORT = 4460;
const PORTAL_PORT = 4461;
const API_PORT = 4462;
const REALM_PORT = 4463;
const CLOSED_PORTAL_PORT = 4464;
const CLOSED_REALM_PORT = 4465;
const FRONT = `http://${HOST}:${FRONT_PORT}`;
const PORTAL = `http://${HOST}:${PORTAL_PORT}`;
const REALM = `http://${HOST}:${REALM_PORT}`;
/** The realm that offers no sign-up (#711). */
const CLOSED_REALM = `http://${HOST}:${CLOSED_REALM_PORT}`;
const DEVELOPER = '/developer/v1-rc.1';
/** The session cookie on a plain-http loopback origin (`src/server/portal-auth.ts`). */
const SESSION_COOKIE = 'qauth_portal_session';
/** The flow test console's redirect URI (#715): the portal's public URL is the front's. */
const FLOW_TEST_CALLBACK = `${FRONT}/flow-test/callback`;
/**
 * The cookie a check sets to be the second developer session (#715): the flow
 * test console keeps one run per session, so a check that runs a flow does it
 * in a session of its own, and every other check reads the console with no
 * run in it.
 */
const FLOW_SESSION_MARKER = 'ui_checks_session=flow-test';
/** The cookie of a check that reads the portal with no session of this script's (#711). */
const SIGNED_OUT_MARKER = 'ui_checks_session=signed-out';
/** The same, on the portal whose realm offers no sign-up (#711). */
const SIGN_UP_OFF_MARKER = 'ui_checks_session=sign-up-off';
/**
 * The cookie that makes the fake realm ask on a page of its own, where a walk
 * stops: `all` for every sign-in, `apps` for a client the flow test console
 * runs alone. Without it the realm sends the browser straight back.
 */
const REALM_ASKS_COOKIE = 'ui_checks_realm';
/** The cookie that names what a person of `/checks/person` has ({@link PERSONS}). */
const PERSON_COOKIE = 'ui_checks_person';
/** What the stub developer API answers a person who is not the shared one. */
const PERSONS = new Set([
  'noClients', // a developer with no client yet
  'clients', // the shared developer's clients
]);
const DIST = join(import.meta.dirname, '../../../dist/apps/developer-portal');

/**
 * What only the sign-in's code holds: the client assertion, the PKCE
 * verifier, the end-session hint, the session cookie's name and the key
 * file's setting. None of it may be in the browser's code.
 */
const SERVER_ONLY_MARKERS = [
  'client_assertion',
  'code_verifier',
  'id_token_hint',
  SESSION_COOKIE,
  'PORTAL_CLIENT_KEY_FILE',
];

const assetsDirectory = join(DIST, 'public/assets');
for (const file of readdirSync(assetsDirectory).filter((name) =>
  name.endsWith('.js')
)) {
  const code = readFileSync(join(assetsDirectory, file), 'utf8');
  const found = SERVER_ONLY_MARKERS.filter((marker) => code.includes(marker));
  if (found.length > 0) {
    process.stderr.write(
      `The browser's code holds the sign-in's (${file}: ${found.join(', ')}).\n`
    );
    process.exit(1);
  }
}

const { privateJwk, publicJwk } = await createClientKeyPair();

// The portal reads its client key from a file, as a deployment's secret
// mount gives it; this one lives as long as the run.
const keyDirectory = mkdtempSync(join(tmpdir(), 'developer-portal-checks-'));
const keyFile = join(keyDirectory, 'client-key.json');
writeFileSync(keyFile, JSON.stringify(privateJwk), { mode: 0o600 });

// ── The stub developer API ──────────────────────────────────────────────────

const ADA = {
  id: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a11',
  displayName: 'Ada Lovelace',
};
const GRACE = {
  id: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a12',
  displayName: 'Grace Hopper',
};
const NAMELESS = {
  id: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a13',
  displayName: null,
};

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

/** A client of the developer's that the flow test console runs (#715). */
function flowTestClient(
  id: string,
  name: string,
  environment: string,
  method: 'none' | 'client_secret_basic'
) {
  return {
    ...client(id, name, null),
    // Neither matches the search page's `app`, so its states read as before.
    client_id: `${id}-3f9a1c`,
    redirect_uris: [`https://${id}.example.com/callback`, FLOW_TEST_CALLBACK],
    scopes: ['openid', 'profile'],
    token_endpoint_auth_method: method,
    environment,
  };
}

const CLIENTS = {
  demo: {
    client: client(
      'demo',
      'Reports dashboard',
      'Monthly reports for the finance team.'
    ),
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
  // #715: a development public client the console runs to its tokens, and a
  // staging client that authenticates with a secret.
  flowtest: {
    client: flowTestClient(
      'flowtest',
      'Flow test client',
      'development',
      'none'
    ),
    families: [],
    sessions: [],
  },
  backend: {
    client: flowTestClient(
      'backend',
      'Billing backend',
      'staging',
      'client_secret_basic'
    ),
    families: [],
    sessions: [],
  },
} as const;

/**
 * The realm the developer works in (#715), as the developer API reads it: a
 * live realm whose clients may be development clients, paired with a
 * sandbox. The console runs development and staging clients here.
 */
const REALM_INFO = {
  name: 'ui-checks',
  issuer: REALM,
  environmentCeiling: 'development',
  sandbox: false,
  pairedRealm: {
    name: 'ui-checks-sandbox',
    issuer: 'https://sandbox.example.com',
  },
  flowTestEnvironments: ['development', 'staging'],
};

const realm = await createFakeRealm({
  issuer: REALM,
  clientKey: publicJwk,
  testClients: [CLIENTS.flowtest.client.client_id],
  signUp: true,
});
const closedRealm = await createFakeRealm({
  issuer: CLOSED_REALM,
  clientKey: publicJwk,
});

/** What the person has whom a code, a refresh token or an access token of the realm is for. */
const personOf = new Map<string, string>();

type StubClient = (typeof CLIENTS)[keyof typeof CLIENTS];

interface StubScope {
  scope: string;
  text: Record<string, string>;
  sensitive: boolean;
}

/** A resource server of the developer's (#605), as the developer API shows it. */
function resourceServer(
  id: string,
  resource: string,
  name: string,
  status: 'pending' | 'approved',
  scopes: StubScope[]
) {
  return {
    id,
    resource,
    name,
    scopes,
    status,
    createdAt: '2026-12-15T09:00:00.000Z',
    updatedAt: '2026-12-15T09:00:00.000Z',
  };
}

type StubResourceServer = ReturnType<typeof resourceServer>;

const RESOURCE_SERVERS: Readonly<Record<string, StubResourceServer>> = {
  notes: resourceServer(
    'notes',
    'https://mcp.example.com/notes',
    'Notes MCP server',
    'pending',
    [
      {
        scope: 'notes:read',
        text: { en: 'Read your notes' },
        sensitive: false,
      },
      {
        scope: 'notes:write',
        text: { en: 'Change and delete your notes' },
        sensitive: true,
      },
    ]
  ),
  files: resourceServer(
    'files',
    'https://files.example.com/api',
    'Files API',
    'approved',
    [{ scope: 'files:read', text: { en: 'Read your files' }, sensitive: false }]
  ),
};

/**
 * The resource servers registered in this run, by id: a check that registers
 * one opens its page. They are never listed, so every check reads the same
 * list, and at most {@link CREATED_RESOURCE_SERVERS_MAX} are kept.
 */
const createdResourceServers = new Map<string, StubResourceServer>();
const CREATED_RESOURCE_SERVERS_MAX = 100;

/** The developer API's answer to a registration (#605): pending, as a realm that asks for an approval answers. */
function createdResourceServer(
  input: Record<string, unknown>
): StubResourceServer {
  const scopes = (
    Array.isArray(input['scopes']) ? input['scopes'] : []
  ).flatMap((entry: unknown): StubScope[] => {
    if (typeof entry !== 'object' || entry === null) return [];
    const { scope, text, sensitive } = entry as Record<string, unknown>;
    if (typeof scope !== 'string' || typeof text !== 'object' || text === null)
      return [];
    return [
      {
        scope,
        text: { ...(text as Record<string, string>) },
        sensitive: sensitive === true,
      },
    ];
  });
  const id = `created-${createdResourceServers.size + 1}`;
  const created = resourceServer(
    id,
    typeof input['resource'] === 'string' ? input['resource'] : '',
    typeof input['name'] === 'string' ? input['name'] : '',
    'pending',
    scopes
  );
  if (createdResourceServers.size < CREATED_RESOURCE_SERVERS_MAX) {
    createdResourceServers.set(id, created);
  }
  return created;
}

/**
 * The developer API's answers to a CIMD validation (#604), by the URL's host,
 * in the words the API's findings use: `bad.example.com` holds a document
 * authorization refuses, with a finding of each severity; `down.example.com`
 * cannot be read now; any other host holds a document it accepts.
 */
function cimdValidation(url: unknown) {
  const host =
    typeof url === 'string' && URL.canParse(url) ? new URL(url).hostname : '';
  if (host === 'bad.example.com') {
    return {
      verdict: 'refused',
      findings: [
        {
          code: 'redirect_uri_http_not_loopback',
          severity: 'error',
          field: 'redirect_uris[0]',
          message:
            'The redirect URI uses plain http to a host that is not a loopback address.',
          hint: 'Use https, or plain http only to 127.0.0.1, [::1] or localhost (RFC 8252 §7.3).',
        },
        {
          code: 'private_key_jwt_without_keys',
          severity: 'error',
          field: 'jwks',
          message:
            'The document offers private_key_jwt but publishes no jwks and no https jwks_uri.',
          hint: "Publish the client's public keys in jwks or at an https jwks_uri, or stop offering private_key_jwt.",
        },
        {
          code: 'post_logout_redirect_uris_ignored',
          severity: 'warning',
          field: 'post_logout_redirect_uris[0]',
          message:
            'This post-logout redirect URI uses plain http to a host that is not a loopback address. So QAuth ignores every post_logout_redirect_uris entry, and never redirects after a logout.',
          hint: 'Make every entry a URI that could be a redirect URI.',
        },
        {
          code: 'grant_type_ignored',
          severity: 'info',
          field: 'grant_types[1]',
          message:
            'QAuth does not support this grant type for a CIMD client, and ignores it.',
          hint: 'Nothing to fix when another authorization server uses it.',
        },
      ],
    };
  }
  if (host === 'down.example.com') {
    return {
      verdict: 'unavailable',
      findings: [
        {
          code: 'fetch_timeout',
          severity: 'error',
          field: null,
          message: 'QAuth could not read the document in time.',
          hint: 'Make sure the host answers quickly, then try again.',
        },
      ],
    };
  }
  return { verdict: 'accepted', findings: [] };
}

/** The jti of the revoked token the stub developer API's search finds (#607). */
const REVOKED_JTI = 'revoked-jti-1';

/**
 * The developer API's search (#607), as its helper answers it: the developer's
 * clients by part of a `client_id` or name, the live session whose sid the
 * query is, and the revoked token whose jti it is.
 */
function searchResults(query: string) {
  const needle = query.toLowerCase();
  const sessions = CLIENTS.demo.sessions.filter(
    (session) => session.sessionId === query
  );
  return {
    clients: Object.values(CLIENTS)
      .map((stub) => stub.client)
      .filter(
        (found) =>
          found.client_id.toLowerCase().includes(needle) ||
          found.client_name.toLowerCase().includes(needle)
      )
      .map((found) => ({
        id: found.id,
        client_id: found.client_id,
        name: found.client_name,
        enabled: found.enabled,
      })),
    sessions: sessions.map((session) => ({
      sid: session.sessionId,
      state: 'live',
      expiresAt: session.expiresAt,
      clientIds: [CLIENTS.demo.client.client_id],
    })),
    tokens:
      query === REVOKED_JTI
        ? [
            {
              jti: REVOKED_JTI,
              client_id: CLIENTS.demo.client.client_id,
              revoked: true,
            },
          ]
        : [],
  };
}

/** Whether a query reads as a JWT, or the start of one: a JOSE header, then a dot. The API refuses it (400). */
const looksLikeJwt = (query: string): boolean =>
  /^\s*eyJ[A-Za-z0-9_-]*\./.test(query);

/** The developer API's reading of a token (#607): an access token of `demo`, expired and not revoked. */
const INSPECTION = {
  issuedByRealm: true,
  tokenType: 'access_token',
  key: {
    kid: 'ui-checks-key-1',
    algorithm: 'ECDSA P-384 + ML-DSA-87 + SLH-DSA-SHA2-128f',
    purpose: 'token_signing',
    state: 'active',
  },
  subject: ADA.id,
  client_id: CLIENTS.demo.client.client_id,
  audience: ['https://files.example.com/api'],
  scopes: ['openid', 'files:read'],
  jti: 'inspected-jti-1',
  sid: CLIENTS.demo.sessions[0].sessionId,
  treeId: null,
  issuedAt: '2026-12-14T07:30:00.000Z',
  expiresAt: '2026-12-14T07:45:00.000Z',
  expired: true,
  revocation: { token: false, session: false, key: false },
};

/** A string array member of a create's body, empty when it is not one. */
function strings(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string')
    : [];
}

/**
 * The developer API's answer to a create (#603): the client the body asks for,
 * with a secret when it authenticates with one, as the API shows it once. It
 * stores nothing, so every check, in any order, reads the same list.
 */
function createdClient(input: Record<string, unknown>) {
  const method =
    typeof input['token_endpoint_auth_method'] === 'string'
      ? input['token_endpoint_auth_method']
      : 'client_secret_basic';
  return {
    ...client(
      'created',
      typeof input['client_name'] === 'string'
        ? input['client_name']
        : 'New client',
      typeof input['description'] === 'string' ? input['description'] : null
    ),
    redirect_uris: strings(input['redirect_uris']),
    scopes: strings(input['scopes']),
    grant_types: strings(input['grant_types']),
    response_types: strings(input['response_types']),
    token_endpoint_auth_method: method,
    lastUsedAt: null,
    // As the developer API answers: a secret only for a method that authenticates with one.
    ...(method === 'client_secret_basic' || method === 'client_secret_post'
      ? { client_secret: 'qs_ui_checks_secret_shown_once_0000' }
      : {}),
  };
}

function json(
  response: ServerResponse,
  status: number,
  body: unknown,
  headers = {}
): void {
  response.writeHead(status, {
    'content-type': 'application/json',
    ...headers,
  });
  response.end(JSON.stringify(body));
}

function problem(
  response: ServerResponse,
  status: number,
  code: string,
  title: string
): void {
  response.writeHead(status, { 'content-type': 'application/problem+json' });
  response.end(JSON.stringify({ type: 'about:blank', title, status, code }));
}

function page(items: readonly unknown[]) {
  return { items, nextCursor: null };
}

/** Reads a JSON body, `{}` when it is not one. */
async function body(
  request: IncomingMessage
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  try {
    const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    return typeof parsed === 'object' && parsed !== null
      ? (parsed as Record<string, unknown>)
      : {};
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
  } else if (
    collection === 'api-keys' &&
    member === undefined &&
    method === 'GET'
  ) {
    json(response, 200, page([]));
  } else if (
    collection === 'secrets' &&
    member === undefined &&
    method === 'GET'
  ) {
    json(response, 200, page([]));
  } else if (
    collection === 'refresh-families' &&
    member === undefined &&
    method === 'GET'
  ) {
    json(response, 200, page(stub.families));
  } else if (
    collection === 'sessions' &&
    member === undefined &&
    method === 'GET'
  ) {
    json(response, 200, page(stub.sessions));
  } else if (
    collection === 'refresh-families' &&
    member !== undefined &&
    method === 'DELETE'
  ) {
    const known = stub.families.some((family) => family.familyId === member);
    if (known) response.writeHead(204).end();
    else problem(response, 404, 'not_found', 'Not Found');
  } else if (
    collection === 'sessions' &&
    member === 'revoke-all' &&
    method === 'POST'
  ) {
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
  // The portal's server calls with the session's access token, as the
  // developer API takes it: anything else is refused.
  const [scheme, token] = (request.headers.authorization ?? '').split(' ');
  if (scheme !== 'Bearer' || realm.liveAccessToken(token ?? '') === undefined) {
    problem(response, 401, 'invalid_token', 'Unauthorized');
    return;
  }
  const person = personOf.get(token ?? '');
  if (path === '/oauth/userinfo' && request.method === 'GET') {
    json(response, 200, {
      sub: '0190b9f2-6a1e-7c3d-9a40-2b7d5e1f0a01',
      email: 'developer@example.com',
      email_verified: true,
    });
    return;
  }
  if (path === `${DEVELOPER}/realm` && request.method === 'GET') {
    // A person of a replay works in a realm with no sandbox, as the flow's main story does.
    const info =
      person === undefined ? REALM_INFO : { ...REALM_INFO, pairedRealm: null };
    json(response, 200, info, { 'cache-control': 'no-store' });
    return;
  }
  if (path === `${DEVELOPER}/cimd/validate` && request.method === 'POST') {
    body(request)
      .then((input) =>
        json(response, 200, cimdValidation(input['url']), {
          'cache-control': 'no-store',
        })
      )
      .catch(() => {
        response.destroy();
      });
    return;
  }
  if (path === `${DEVELOPER}/search` && request.method === 'GET') {
    const query =
      new URL(request.url ?? '/', `http://${HOST}`).searchParams
        .get('q')
        ?.trim() ?? '';
    if (query === '' || looksLikeJwt(query)) {
      problem(response, 400, 'bad_request', 'Bad Request');
    } else {
      json(response, 200, searchResults(query), {
        'cache-control': 'no-store',
      });
    }
    return;
  }
  if (path === `${DEVELOPER}/tokens/inspect` && request.method === 'POST') {
    body(request)
      .then((input) => {
        const token = typeof input['token'] === 'string' ? input['token'] : '';
        if (token.endsWith('.not-issued'))
          problem(response, 404, 'not_found', 'Not Found');
        else if (token.endsWith('.limited')) {
          response.writeHead(429, {
            'content-type': 'application/problem+json',
            'retry-after': '60',
          });
          response.end(
            JSON.stringify({
              type: 'about:blank',
              title: 'Too Many Requests',
              status: 429,
              code: 'too_many_requests',
            })
          );
        } else json(response, 200, INSPECTION, { 'cache-control': 'no-store' });
      })
      .catch(() => {
        response.destroy();
      });
    return;
  }
  if (path === `${DEVELOPER}/clients` && request.method === 'POST') {
    body(request)
      .then((input) => json(response, 201, createdClient(input)))
      .catch(() => {
        response.destroy();
      });
    return;
  }
  if (path === `${DEVELOPER}/resource-servers` && request.method === 'GET') {
    json(response, 200, page(Object.values(RESOURCE_SERVERS)));
    return;
  }
  if (path === `${DEVELOPER}/resource-servers` && request.method === 'POST') {
    body(request)
      .then((input) => json(response, 201, createdResourceServer(input)))
      .catch(() => {
        response.destroy();
      });
    return;
  }
  if (
    path.startsWith(`${DEVELOPER}/resource-servers/`) &&
    request.method === 'GET'
  ) {
    const id = decodeURIComponent(
      path.slice(`${DEVELOPER}/resource-servers/`.length)
    );
    const stub = Object.hasOwn(RESOURCE_SERVERS, id)
      ? RESOURCE_SERVERS[id]
      : createdResourceServers.get(id);
    if (stub !== undefined) {
      json(response, 200, stub, { etag: '"ui-checks-1"' });
      return;
    }
  }
  if (path === `${DEVELOPER}/clients` && request.method === 'GET') {
    json(
      response,
      200,
      page(
        person === 'noClients'
          ? []
          : Object.values(CLIENTS).map((stub) => stub.client)
      )
    );
    return;
  }
  if (path.startsWith(`${DEVELOPER}/clients/`)) {
    const [id, ...rest] = path.slice(`${DEVELOPER}/clients/`.length).split('/');
    const stub = (CLIENTS as Record<string, StubClient | undefined>)[
      decodeURIComponent(id ?? '')
    ];
    if (stub !== undefined) {
      answerClient(request, response, stub, rest).catch(() => {
        response.destroy();
      });
      return;
    }
  }
  problem(response, 404, 'not_found', 'Not Found');
});

// ── The fake realm, over HTTP ───────────────────────────────────────────────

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

/** The value of a request's cookie. */
const cookieOf = (header: string | null | undefined, name: string) =>
  (header ?? '')
    .split(/;\s*/)
    .find((pair) => pair.startsWith(`${name}=`))
    ?.slice(name.length + 1);

/** The fake realm's own page, for a browser whose cookie asks for one: the person goes on, or gives the sign-in up. */
function askPage(served: typeof realm, request: Request): Response {
  const goOn = new URL(served.authorize(request.url));
  const giveUp = new URL(goOn);
  giveUp.searchParams.delete('code');
  giveUp.searchParams.set('error', 'access_denied');
  const href = (url: URL) => url.href.replaceAll('&', '&amp;');
  return new Response(
    '<!doctype html><html lang="en"><title>Fake realm</title><main>' +
      '<h1>Sign in to the fake realm</h1>' +
      `<p><a href="${href(goOn)}">Continue</a></p>` +
      `<p><a href="${href(giveUp)}">Cancel</a></p></main></html>`,
    { headers: { 'content-type': 'text/html; charset=utf-8' } }
  );
}

/** The realm's answer; what a person has goes with the code they sign in with to the tokens it gets. */
async function realmAnswer(
  served: typeof realm,
  request: Request
): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === '/oauth/authorize') {
    const cookies = request.headers.get('cookie');
    const asks = cookieOf(cookies, REALM_ASKS_COOKIE);
    const runsApp =
      url.searchParams.get('client_id') === CLIENTS.flowtest.client.client_id;
    if (asks === 'all' || (asks === 'apps' && runsApp))
      return askPage(served, request);
    const answer = await served.handle(request);
    const code = new URL(
      answer.headers.get('location') ?? request.url
    ).searchParams.get('code');
    const person = cookieOf(cookies, PERSON_COOKIE);
    if (code !== null && person !== undefined) personOf.set(code, person);
    return answer;
  }
  if (url.pathname !== '/oauth/token') return served.handle(request);
  const sent = new URLSearchParams(await request.clone().text());
  const person = personOf.get(
    sent.get('code') ?? sent.get('refresh_token') ?? ''
  );
  const answer = await served.handle(request);
  if (person !== undefined && answer.ok) {
    const tokens = (await answer.clone().json()) as Record<string, unknown>;
    for (const name of ['access_token', 'refresh_token']) {
      const token = tokens[name];
      if (typeof token === 'string') personOf.set(token, person);
    }
  }
  return answer;
}

const realmServerOf = (served: typeof realm, origin: string) =>
  createServer((incoming, response) => {
    requestOf(incoming, origin)
      .then((request) => realmAnswer(served, request))
      .then(async (answer) => {
        response.writeHead(answer.status, Object.fromEntries(answer.headers));
        response.end(Buffer.from(await answer.arrayBuffer()));
      })
      .catch(() => {
        response.writeHead(500).end();
      });
  });
const realmServer = realmServerOf(realm, REALM);
const closedRealmServer = realmServerOf(closedRealm, CLOSED_REALM);

// ── The sign-in this script does, and the front ─────────────────────────────

let sessionCookie: string | undefined;
/** The second developer session, for the check that runs a flow (#715). */
let flowSessionCookie: string | undefined;

/** One request to the portal, with the cookies given. */
async function portalFetch(path: string, cookie?: string): Promise<Response> {
  return fetch(`${PORTAL}${path}`, {
    redirect: 'manual',
    headers: cookie === undefined ? {} : { cookie },
  });
}

/** The `name=value` pairs of a response's cookies. */
const pairsOf = (response: Response): string[] =>
  response.headers.getSetCookie().map((cookie) => cookie.split(';')[0] ?? '');

/** Sign the developer in through the portal's own routes, as a browser would: the session cookie. */
async function signIn(): Promise<string> {
  const start = await portalFetch('/auth/login?returnTo=%2Fclients');
  const location = start.headers.get('location');
  if (start.status !== 302 || location === null)
    throw new Error(`sign-in: ${start.status}`);
  const login = pairsOf(start).join('; ');
  const callback = new URL(realm.authorize(location));
  const done = await portalFetch(
    `${callback.pathname}${callback.search}`,
    login
  );
  const session = pairsOf(done).find((pair) =>
    pair.startsWith(`${SESSION_COOKIE}=`)
  );
  if (done.status !== 303 || session === undefined)
    throw new Error(`callback: ${done.status}`);
  return session;
}

async function signInOnceUp(): Promise<void> {
  for (let attempt = 0; attempt < 600; attempt += 1) {
    try {
      // The second portal answers before a check may ask for it (#711).
      await fetch(`http://${HOST}:${CLOSED_PORTAL_PORT}/login`);
      flowSessionCookie = await signIn();
      sessionCookie = await signIn();
      return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }
  process.stderr.write(
    'The checks could not sign in to the developer portal.\n'
  );
  stop();
}

/** The tokens of `issued` an answer carries, in a header or its body. */
function tokensIn(
  issued: readonly string[],
  headers: IncomingMessage['headers'],
  body: Buffer
): string[] {
  const text = `${JSON.stringify(headers)}\n${body.toString('latin1')}`;
  return issued.filter((token) => text.includes(token));
}

/**
 * The headers of a sign-out's answer without the ID token its redirect hands
 * the realm as `id_token_hint`: the one token of the portal's own a browser
 * carries, to the realm that made it.
 */
function withoutHint(
  request: IncomingMessage,
  headers: IncomingMessage['headers']
): IncomingMessage['headers'] {
  const { location } = headers;
  if (
    request.method !== 'POST' ||
    request.url !== '/auth/logout' ||
    location === undefined ||
    !URL.canParse(location) ||
    ![REALM, CLOSED_REALM].includes(new URL(location).origin)
  )
    return headers;
  const to = new URL(location);
  to.searchParams.delete('id_token_hint');
  return { ...headers, location: to.href };
}

/** The test client's tokens the browser was given, each once (#715). */
const shownTestTokens = new Set<string>();

/**
 * `GET /checks/person?to=<path>[&with=<one of PERSONS>][&signIn=false][&signUp=false]`:
 * gives this browser a session of its own, signed in through the portal and
 * the fake realm, and opens the path: a replay of the UI graphs can only open
 * an address. With `signIn=false` nobody is signed in, and the realm asks on
 * a page of its own once they do; with `signUp=false` the portal is the one
 * whose realm offers no sign-up.
 */
function openAsNewPerson(url: URL, response: ServerResponse): void {
  const person = url.searchParams.get('with') ?? 'clients';
  if (!PERSONS.has(person)) {
    response.writeHead(400).end();
    return;
  }
  const to = url.searchParams.get('to') ?? '/';
  const signsIn = url.searchParams.get('signIn') !== 'false';
  const marker =
    url.searchParams.get('signUp') === 'false'
      ? SIGN_UP_OFF_MARKER
      : SIGNED_OUT_MARKER;
  response.writeHead(302, {
    // `/.` begins the path, so nothing in `to` can change the host. A browser drops it.
    location: signsIn
      ? `/auth/login?returnTo=${encodeURIComponent(to)}`
      : `${FRONT}/.${to}`,
    'set-cookie': [
      `${marker}; Path=/`,
      `${REALM_ASKS_COOKIE}=${signsIn ? 'apps' : 'all'}; Path=/`,
      `${PERSON_COOKIE}=${person}; Path=/`,
    ],
  });
  response.end();
}

/**
 * `GET /checks/stale-page`: what is left on a browser's screen of a page of
 * the portal once its session ended: the button that signs out, which posts
 * as the portal's own does.
 */
function sendStalePage(response: ServerResponse): void {
  response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  response.end(
    '<!doctype html><html lang="en"><title>Developer portal</title><main>' +
      '<form method="post" action="/auth/logout">' +
      '<button>Log out</button></form></main></html>'
  );
}

const front = createServer((request, response) => {
  if (sessionCookie === undefined) {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The developer portal is not signed in yet.\n');
    request.resume();
    return;
  }
  const asked = new URL(request.url ?? '/', FRONT);
  if (request.method === 'GET' && asked.pathname === '/checks/person') {
    openAsNewPerson(asked, response);
    return;
  }
  if (request.method === 'GET' && asked.pathname === '/checks/stale-page') {
    sendStalePage(response);
    return;
  }
  const markers = (request.headers.cookie ?? '').split(/;\s*/);
  const flowCheck = markers.includes(FLOW_SESSION_MARKER);
  const signUpOff = markers.includes(SIGN_UP_OFF_MARKER);
  const ownCookies = signUpOff || markers.includes(SIGNED_OUT_MARKER);
  const headers = ownCookies
    ? request.headers
    : {
        ...request.headers,
        cookie:
          flowCheck && flowSessionCookie !== undefined
            ? flowSessionCookie
            : sessionCookie,
      };
  const upstream = httpRequest(
    {
      host: HOST,
      port: signUpOff ? CLOSED_PORTAL_PORT : PORTAL_PORT,
      method: request.method,
      path: request.url,
      headers,
    },
    (answer) => {
      const chunks: Buffer[] = [];
      answer.on('data', (chunk: Buffer) => chunks.push(chunk));
      answer.on('end', () => {
        const body = Buffer.concat(chunks);
        // #710: no token the realm issued the portal reaches the browser.
        // #715: a test client's tokens reach it only in the answer to the
        // flow test console's exchange, a server function's POST, and once:
        // any other answer that carries one fails the check.
        const testTokens = tokensIn(
          realm.issuedTestTokens(),
          answer.headers,
          body
        );
        const testTokensRefused =
          testTokens.length > 0 &&
          (request.method !== 'POST' ||
            testTokens.some((token) => shownTestTokens.has(token)));
        for (const token of testTokens) shownTestTokens.add(token);
        const issued = [...realm.issuedTokens(), ...closedRealm.issuedTokens()];
        if (
          tokensIn(issued, withoutHint(request, answer.headers), body).length >
            0 ||
          testTokensRefused
        ) {
          process.stderr.write(
            `The portal's answer to ${request.url} carries a token.\n`
          );
          response.writeHead(500).end();
          process.exitCode = 1;
          stop();
          return;
        }
        response.writeHead(answer.statusCode ?? 502, answer.headers);
        response.end(body);
      });
    }
  );
  upstream.on('error', () => {
    response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('The developer portal did not answer.\n');
  });
  request.pipe(upstream);
});

// A replay's engine is far away and keeps its connections between walks. Node
// closes an idle one after some seconds, and a request sent before the engine
// hears of it is lost, so these stay open for longer than a walk takes.
const IDLE_LIMIT = 10 * 60_000;
for (const server of [realmServer, closedRealmServer, api, front])
  server.keepAliveTimeout = IDLE_LIMIT;

realmServer.listen(REALM_PORT, HOST);
closedRealmServer.listen(CLOSED_REALM_PORT, HOST);
api.listen(API_PORT, HOST);
front.listen(FRONT_PORT, HOST);

const startPortal = (port: number, issuer: string) =>
  spawn(
    process.execPath,
    ['../../dist/apps/developer-portal/server/index.mjs'],
    {
      cwd: join(import.meta.dirname, '..'),
      env: {
        ...process.env,
        PORT: String(port),
        HOST,
        AUTH_SERVER_URL: `http://${HOST}:${API_PORT}`,
        PORTAL_ISSUER: issuer,
        PORTAL_CLIENT_KEY_FILE: keyFile,
        PORTAL_URL: FRONT,
      },
      stdio: ['ignore', 'inherit', 'inherit'],
    }
  );
const portal = startPortal(PORTAL_PORT, REALM);
const closedPortal = startPortal(CLOSED_PORTAL_PORT, CLOSED_REALM);

function stop(): void {
  portal.kill('SIGTERM');
}
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
portal.on('exit', (code, signal) => {
  closedPortal.kill('SIGTERM');
  rmSync(keyDirectory, { recursive: true, force: true });
  realmServer.close();
  closedRealmServer.close();
  api.close();
  front.close();
  process.exitCode ||= code ?? (signal === 'SIGTERM' ? 0 : 1);
});
// The second portal ends with the first; on its own it takes the run with it.
closedPortal.on('exit', () => {
  if (portal.exitCode === null && portal.signalCode === null) {
    process.exitCode = 1;
    stop();
  }
});

void signInOnceUp();
