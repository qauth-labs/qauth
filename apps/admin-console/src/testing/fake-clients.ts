/**
 * TEST SUPPORT: a realm's clients (#701) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers them,
 * for the console's client screens and the scope catalog's client picker:
 * `clients.*` with the update's preview, a client's secrets, sessions and
 * refresh families. The operator realm and Acme hold a few clients of every
 * kind, with fixed dates, so a screen reads the same on every run.
 *
 * The rules are the admin API's, kept to what a screen shows. A change names
 * the client's version (`If-Match`: 428 without it, 412 for an old one), and
 * one of a client registered from a Client ID Metadata Document is 409, as
 * its deletion is; it can still be suspended and enabled. A client holds at
 * most two secrets (409 for a third) and never none (409 for the last one). A
 * token lifetime longer than the realm's is 422. Ending one session or
 * revoking one refresh family only takes access away, so each is a write;
 * suspending a client and retiring a secret are too, unless the client holds
 * an admin scope. Another realm's client is 404, as one that does not exist.
 * Erasable TypeScript only, for Node's type stripping. Never shipped.
 */

import type { AdministrationRoute } from './fake-administration.ts';
import { CIMD_CLIENT_ID } from './fake-scopes.ts';

export { CIMD_CLIENT_ID };

/** The operator realm's clients, by their id in the admin API. */
export const DOCS_APP_ID = 'c1000000-0000-4000-8000-000000000001';
export const BILLING_PORTAL_ID = 'c1000000-0000-4000-8000-000000000002';
export const ADMIN_CONSOLE_CLIENT_ID = 'c1000000-0000-4000-8000-000000000003';
export const CIMD_CLIENT_UUID = 'c1000000-0000-4000-8000-000000000004';
export const REPORT_AGENT_ID = 'c1000000-0000-4000-8000-000000000005';
export const NIGHTLY_EXPORT_ID = 'c1000000-0000-4000-8000-000000000006';
/** Acme's clients, which the end-to-end checks change: no registered page shows them. */
export const ACME_PORTAL_ID = 'c1000000-0000-4000-8000-000000000011';
export const ACME_MOBILE_ID = 'c1000000-0000-4000-8000-000000000012';

/** The grants the deployment's discovery lists: no ID-JAG, which is off. */
export const ADVERTISED_GRANT_TYPES: readonly string[] = [
  'authorization_code',
  'refresh_token',
  'client_credentials',
  'urn:ietf:params:oauth:grant-type:token-exchange',
  'urn:ietf:params:oauth:grant-type:device_code',
];

interface FakeSecret {
  readonly id: string;
  readonly label: string;
  readonly createdAt: string;
  readonly lastUsedAt: string | null;
}

interface FakeUser {
  readonly id: string;
  readonly displayName: string | null;
}

interface FakeSession {
  readonly sessionId: string;
  readonly user: FakeUser;
  readonly signedInAt: string;
  readonly firstSeenAt: string;
  readonly expiresAt: string;
}

interface FakeFamily {
  readonly familyId: string;
  readonly user: FakeUser;
  readonly scopes: readonly string[];
  readonly createdAt: string;
  readonly lastUsedAt: string | null;
  readonly expiresAt: string;
}

/** A client as the admin API stores it: every member it answers, and what the fake keeps beside. */
interface FakeClient {
  readonly id: string;
  readonly realmId: string;
  /** The members the admin API answers, which a change replaces. */
  fields: Record<string, unknown>;
  /** Raised by one with every change: its ETag names it. */
  version: number;
  secrets: FakeSecret[];
  sessions: FakeSession[];
  families: FakeFamily[];
}

export interface FakeClients {
  /** The client request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
  /** Register a client from `clients.create`'s body: its representation, with its secret once. */
  create(realmId: string, body: unknown): Record<string, unknown>;
}

export interface FakeClientsOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** The realm's token lifetimes and ceiling, as `realms.get` answers them. */
  readonly policiesOf: (realmId: string) => Record<string, unknown>;
}

const SECURITY_TITLES: Readonly<Record<string, string>> = {
  'clients.update': 'Change a client',
  'clients.delete': 'Delete a client',
  'clients.enable': 'Enable a client',
  'clients.disable': 'Suspend a client',
  'clients.secrets.create': 'Add a client secret',
  'clients.secrets.delete': 'Retire a client secret',
  'clients.sessions.revokeAll': 'Revoke all of a client’s access',
};

/** The approval page's title of a client operation, or `undefined`. */
export function clientsTitleOf(operation: string): string | undefined {
  return Object.hasOwn(SECURITY_TITLES, operation) ? SECURITY_TITLES[operation] : undefined;
}

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({ type: `https://docs.qauth.dev/problems/${code}`, title, status, code }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );
const json = (status: number, body: unknown, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
const missing = () => problem(404, 'not_found', 'Not Found');
const badRequest = () => problem(400, 'invalid_request', 'Bad Request');
const conflict = () => problem(409, 'conflict', 'Conflict');
const unprocessable = () => problem(422, 'unprocessable_content', 'Unprocessable Content');
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** The members a client update takes, which its preview reads too. */
const PATCHABLE = new Set([
  'name',
  'description',
  'redirectUris',
  'postLogoutRedirectUris',
  'backchannelLogoutUri',
  'backchannelLogoutSessionRequired',
  'scopes',
  'clientCredentialsScopes',
  'grantTypes',
  'responseTypes',
  'tokenEndpointAuthMethod',
  'jwks',
  'jwksUri',
  'requirePkce',
  'dpopBoundAccessTokens',
  'environment',
  'isAgent',
  'maxAgentMode',
  'verifiedDomain',
  'firstPartyProfile',
  'firstPartyPolicy',
  'firstPartyReason',
  'accessTokenLifespanSeconds',
  'refreshTokenLifespanSeconds',
  'introspectionRateLimit',
  'idTokenSignedResponseAlg',
]);

/** What `null` gives each member that has a default; a member without one refuses `null`. */
const DEFAULTS: Readonly<Record<string, unknown>> = {
  description: null,
  redirectUris: [],
  postLogoutRedirectUris: [],
  backchannelLogoutUri: null,
  backchannelLogoutSessionRequired: false,
  scopes: [],
  clientCredentialsScopes: null,
  responseTypes: [],
  jwks: null,
  jwksUri: null,
  requirePkce: true,
  dpopBoundAccessTokens: false,
  environment: 'production',
  isAgent: false,
  maxAgentMode: null,
  verifiedDomain: null,
  firstPartyProfile: null,
  firstPartyPolicy: null,
  firstPartyReason: null,
  accessTokenLifespanSeconds: null,
  refreshTokenLifespanSeconds: null,
  introspectionRateLimit: null,
  idTokenSignedResponseAlg: null,
};

/** The members a change of which is an ordinary write; any other is a security change. */
const WRITE_MEMBERS = new Set(['name', 'description']);

/** The order of the environments, laxest first. */
const ENVIRONMENTS = ['development', 'staging', 'production'];

/** Whether `after` gives the client more than `before`: a list that gains, a switch turned off. */
function loosens(path: string, before: unknown, after: unknown): boolean {
  if (Array.isArray(before) && Array.isArray(after)) {
    return after.some((entry) => !before.some((held) => same(held, entry)));
  }
  if (path === 'requirePkce' || path === 'dpopBoundAccessTokens') return before === true;
  if (path === 'environment') {
    return ENVIRONMENTS.indexOf(after as string) < ENVIRONMENTS.indexOf(before as string);
  }
  if (path === 'accessTokenLifespanSeconds' || path === 'refreshTokenLifespanSeconds') {
    return after === null || (typeof before === 'number' && (after as number) > before);
  }
  return after !== null;
}

function fieldsOf(
  overrides: Record<string, unknown> & {
    readonly id: string;
    readonly client_id: string;
    readonly name: string;
  }
): Record<string, unknown> {
  return {
    description: null,
    developerId: null,
    provisionedByOperator: true,
    dynamicallyRegistered: false,
    metadataDocument: null,
    enabled: true,
    suspended: false,
    suspendedAt: null,
    redirectUris: [],
    postLogoutRedirectUris: [],
    backchannelLogoutUri: null,
    backchannelLogoutUriSource: null,
    backchannelLogoutSessionRequired: false,
    scopes: ['openid', 'profile', 'email'],
    clientCredentialsScopes: null,
    grantTypes: ['authorization_code', 'refresh_token'],
    responseTypes: ['code'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    jwks: null,
    jwksUri: null,
    requirePkce: true,
    dpopBoundAccessTokens: false,
    environment: 'production',
    isAgent: false,
    maxAgentMode: null,
    verifiedDomain: null,
    firstPartyProfile: null,
    firstPartyPolicy: null,
    firstPartyReason: null,
    accessTokenLifespanSeconds: null,
    refreshTokenLifespanSeconds: null,
    introspectionRateLimit: null,
    idTokenSignedResponseAlg: null,
    createdAt: '2026-11-01T08:00:00.000Z',
    updatedAt: '2026-11-01T08:00:00.000Z',
    lastUsedAt: null,
    ...overrides,
  };
}

const ADA: FakeUser = { id: 'b2000000-0000-4000-8000-000000000001', displayName: 'Ada Lovelace' };
const GRACE: FakeUser = { id: 'b2000000-0000-4000-8000-000000000002', displayName: 'Grace Hopper' };
const UNNAMED: FakeUser = { id: 'b2000000-0000-4000-8000-000000000003', displayName: null };

/** A client's two sessions and two refresh families, with fixed dates. */
function accessOf(prefix: string): Pick<FakeClient, 'sessions' | 'families'> {
  return {
    sessions: [
      {
        sessionId: `${prefix}-0000-4000-8000-000000000001`,
        user: ADA,
        signedInAt: '2026-11-20T09:00:00.000Z',
        firstSeenAt: '2026-11-20T09:01:00.000Z',
        expiresAt: '2026-11-21T09:00:00.000Z',
      },
      {
        sessionId: `${prefix}-0000-4000-8000-000000000002`,
        user: UNNAMED,
        signedInAt: '2026-11-19T15:30:00.000Z',
        firstSeenAt: '2026-11-19T15:31:00.000Z',
        expiresAt: '2026-11-20T15:30:00.000Z',
      },
    ],
    families: [
      {
        familyId: `${prefix}-0000-4000-8000-000000000011`,
        user: ADA,
        scopes: ['openid', 'profile', 'offline_access'],
        createdAt: '2026-11-18T10:00:00.000Z',
        lastUsedAt: '2026-11-20T10:00:00.000Z',
        expiresAt: '2026-12-18T10:00:00.000Z',
      },
      {
        familyId: `${prefix}-0000-4000-8000-000000000012`,
        user: GRACE,
        scopes: ['openid', 'email'],
        createdAt: '2026-11-17T11:00:00.000Z',
        lastUsedAt: null,
        expiresAt: '2026-12-17T11:00:00.000Z',
      },
    ],
  };
}

const secret = (id: string, label: string, createdAt: string, lastUsedAt: string | null) => ({
  id,
  label,
  createdAt,
  lastUsedAt,
});

export function createFakeClients(options: FakeClientsOptions): FakeClients {
  const { operatorRealmId, tenantRealmId } = options;
  const op = operatorRealmId;
  const acme = tenantRealmId;
  const clients: FakeClient[] = [
    {
      id: DOCS_APP_ID,
      realmId: op,
      fields: fieldsOf({
        id: DOCS_APP_ID,
        client_id: 'docs-app',
        name: 'Documentation',
        description: 'The documentation site’s sign-in.',
        redirectUris: ['https://docs.example.com/callback'],
        postLogoutRedirectUris: ['https://docs.example.com/'],
        backchannelLogoutUri: 'https://docs.example.com/logout',
        backchannelLogoutUriSource: 'admin',
        scopes: ['openid', 'profile', 'email', 'invoices:read'],
        verifiedDomain: 'docs.example.com',
        environment: 'production',
        accessTokenLifespanSeconds: 600,
        createdAt: '2026-11-05T08:00:00.000Z',
        updatedAt: '2026-11-12T08:00:00.000Z',
        lastUsedAt: '2026-11-20T09:01:00.000Z',
      }),
      version: 3,
      secrets: [
        secret(
          'd3000000-0000-4000-8000-000000000001',
          'Production',
          '2026-11-05T08:00:00.000Z',
          '2026-11-20T09:00:00.000Z'
        ),
      ],
      ...accessOf('e1000000'),
    },
    {
      id: BILLING_PORTAL_ID,
      realmId: op,
      fields: fieldsOf({
        id: BILLING_PORTAL_ID,
        client_id: 'billing-portal',
        name: 'Billing portal',
        developerId: 'a7000000-0000-4000-8000-000000000001',
        provisionedByOperator: false,
        enabled: false,
        redirectUris: ['https://billing.example.com/callback'],
        scopes: ['openid', 'profile', 'email'],
        environment: 'staging',
        createdAt: '2026-11-04T08:00:00.000Z',
        updatedAt: '2026-11-04T08:00:00.000Z',
      }),
      version: 1,
      secrets: [
        secret(
          'd3000000-0000-4000-8000-000000000002',
          'Old',
          '2026-11-04T08:00:00.000Z',
          '2026-11-10T08:00:00.000Z'
        ),
        secret('d3000000-0000-4000-8000-000000000003', 'New', '2026-11-15T08:00:00.000Z', null),
      ],
      sessions: [],
      families: [],
    },
    {
      id: ADMIN_CONSOLE_CLIENT_ID,
      realmId: op,
      fields: fieldsOf({
        id: ADMIN_CONSOLE_CLIENT_ID,
        client_id: 'admin-console',
        name: 'Admin console',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwksUri: 'https://console.example.com/.well-known/jwks.json',
        redirectUris: ['https://console.example.com/auth/callback'],
        scopes: ['openid', 'qauth:admin:read', 'qauth:admin:security'],
        dpopBoundAccessTokens: true,
        idTokenSignedResponseAlg: 'ES384',
        createdAt: '2026-11-01T08:00:00.000Z',
        updatedAt: '2026-11-01T08:00:00.000Z',
        lastUsedAt: '2026-11-20T08:00:00.000Z',
      }),
      version: 1,
      secrets: [],
      sessions: [],
      families: [],
    },
    {
      id: CIMD_CLIENT_UUID,
      realmId: op,
      fields: fieldsOf({
        id: CIMD_CLIENT_UUID,
        client_id: CIMD_CLIENT_ID,
        name: 'Travel agent',
        provisionedByOperator: false,
        metadataDocument: CIMD_CLIENT_ID,
        tokenEndpointAuthMethod: 'none',
        redirectUris: ['https://agent.example.com/callback'],
        scopes: ['openid', 'invoices:read'],
        environment: 'production',
        createdAt: '2026-11-06T08:00:00.000Z',
        updatedAt: '2026-11-06T08:00:00.000Z',
      }),
      version: 1,
      secrets: [],
      sessions: [],
      families: [],
    },
    {
      id: REPORT_AGENT_ID,
      realmId: op,
      fields: fieldsOf({
        id: REPORT_AGENT_ID,
        client_id: 'report-agent',
        name: 'Report agent',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwks: {
          keys: [
            {
              kty: 'OKP',
              crv: 'Ed25519',
              kid: 'report-agent-1',
              x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
            },
          ],
        },
        grantTypes: ['urn:ietf:params:oauth:grant-type:token-exchange'],
        responseTypes: [],
        redirectUris: [],
        scopes: ['openid', 'agent:readonly'],
        isAgent: true,
        maxAgentMode: 'readonly',
        dpopBoundAccessTokens: true,
        createdAt: '2026-11-07T08:00:00.000Z',
        updatedAt: '2026-11-07T08:00:00.000Z',
      }),
      version: 1,
      secrets: [],
      sessions: [],
      families: [],
    },
    {
      id: NIGHTLY_EXPORT_ID,
      realmId: op,
      fields: fieldsOf({
        id: NIGHTLY_EXPORT_ID,
        client_id: 'nightly-export',
        name: 'Nightly export',
        grantTypes: ['client_credentials'],
        responseTypes: [],
        redirectUris: [],
        scopes: ['reports:read'],
        clientCredentialsScopes: ['reports:read'],
        suspended: true,
        suspendedAt: '2026-11-15T08:00:00.000Z',
        environment: 'development',
        createdAt: '2026-11-03T08:00:00.000Z',
        updatedAt: '2026-11-15T08:00:00.000Z',
      }),
      version: 2,
      secrets: [
        secret('d3000000-0000-4000-8000-000000000004', 'Job', '2026-11-03T08:00:00.000Z', null),
      ],
      sessions: [],
      families: [],
    },
    {
      id: ACME_PORTAL_ID,
      realmId: acme,
      fields: fieldsOf({
        id: ACME_PORTAL_ID,
        client_id: 'acme-portal',
        name: 'Acme portal',
        redirectUris: ['https://portal.acme.example/callback'],
        scopes: ['openid', 'profile', 'email', 'reports:read'],
        environment: 'staging',
        createdAt: '2026-11-09T08:00:00.000Z',
        updatedAt: '2026-11-09T08:00:00.000Z',
      }),
      version: 1,
      secrets: [
        secret('d3000000-0000-4000-8000-000000000011', 'Portal', '2026-11-09T08:00:00.000Z', null),
      ],
      ...accessOf('e2000000'),
    },
    {
      id: ACME_MOBILE_ID,
      realmId: acme,
      fields: fieldsOf({
        id: ACME_MOBILE_ID,
        client_id: 'acme-mobile',
        name: 'Acme mobile app',
        tokenEndpointAuthMethod: 'none',
        redirectUris: ['com.acme.mobile:/callback'],
        scopes: ['openid', 'profile'],
        createdAt: '2026-11-08T08:00:00.000Z',
        updatedAt: '2026-11-08T08:00:00.000Z',
      }),
      version: 1,
      secrets: [],
      sessions: [],
      families: [],
    },
  ];

  const etagOf = (held: FakeClient) => `"client-${held.id}-${held.version}"`;
  const viewOf = (held: FakeClient): Record<string, unknown> => structuredClone(held.fields);
  const touch = (held: FakeClient) => {
    held.version += 1;
    held.fields['updatedAt'] = new Date().toISOString();
  };

  /** What `If-Match` names of a client: a refusal, or `undefined` when it is its ETag. */
  function versionRefusal(headers: Headers, held: FakeClient): Response | undefined {
    const value = headers.get('if-match');
    if (value === null) return problem(428, 'precondition_required', 'Precondition Required');
    if (value !== etagOf(held)) return problem(412, 'precondition_failed', 'Precondition Failed');
    return undefined;
  }

  /** Whether the client holds an admin scope: then taking its access away needs an approval too. */
  const holdsAdminScope = (held: FakeClient) =>
    (held.fields['scopes'] as string[]).some((scope) => scope.startsWith('qauth:admin:'));

  /** The realm's limits a client's lifetimes are held to. */
  function lifetimeRefusal(realmId: string, after: Record<string, unknown>): Response | undefined {
    const policies = options.policiesOf(realmId);
    const tokens = (policies['tokens'] ?? {}) as Record<string, number>;
    const posture = (policies['posture'] ?? {}) as Record<string, string>;
    const ceiling = posture['maxEnvironmentLaxity'] ?? 'production';
    const declared = (after['environment'] as string | undefined) ?? 'production';
    const effective =
      ENVIRONMENTS.indexOf(declared) > ENVIRONMENTS.indexOf(ceiling) ? declared : ceiling;
    const realmAccess =
      effective === 'development'
        ? tokens['developmentAccessTokenLifespanSeconds']
        : tokens['accessTokenLifespanSeconds'];
    const access = after['accessTokenLifespanSeconds'];
    const refresh = after['refreshTokenLifespanSeconds'];
    if (typeof access === 'number' && typeof realmAccess === 'number' && access > realmAccess) {
      return unprocessable();
    }
    const realmRefresh = tokens['refreshTokenLifespanSeconds'];
    if (typeof refresh === 'number' && typeof realmRefresh === 'number' && refresh > realmRefresh) {
      return unprocessable();
    }
    return undefined;
  }

  /** What a patch would store, or a refusal: the handler's rules, which the preview applies too. */
  function patched(held: FakeClient, body: unknown): Record<string, unknown> | Response {
    if (typeof body !== 'object' || body === null || Array.isArray(body)) return badRequest();
    const patch = body as Record<string, unknown>;
    if (Object.keys(patch).some((member) => !PATCHABLE.has(member))) return badRequest();
    const after: Record<string, unknown> = { ...held.fields };
    for (const [member, value] of Object.entries(patch)) {
      if (value === null) {
        if (!Object.hasOwn(DEFAULTS, member)) return unprocessable();
        after[member] = DEFAULTS[member];
      } else {
        after[member] = structuredClone(value);
      }
    }
    if (typeof after['name'] !== 'string' || (after['name'] as string).trim() === '') {
      return unprocessable();
    }
    if (!Array.isArray(after['grantTypes']) || (after['grantTypes'] as unknown[]).length === 0) {
      return unprocessable();
    }
    return lifetimeRefusal(held.realmId, after) ?? after;
  }

  /** The admin API's preview of a patch: each member it changes, before and after. */
  function previewOf(held: FakeClient, after: Record<string, unknown>): Record<string, unknown> {
    const changes = [...PATCHABLE]
      .filter((member) => !same(held.fields[member], after[member]))
      .map((member) => {
        const security = !WRITE_MEMBERS.has(member);
        return {
          path: member,
          before: structuredClone(held.fields[member]),
          after: structuredClone(after[member]),
          direction: security
            ? loosens(member, held.fields[member], after[member])
              ? 'loosening'
              : 'tightening'
            : 'neutral',
          class: security ? 'security' : 'write',
          effects: security ? ['credential-path'] : [],
          permissions: security ? ['clients.security'] : ['clients.write'],
          scopes: security ? ['qauth:admin:security'] : ['qauth:admin:write'],
          secret: false,
          environmentBound: member === 'environment',
        };
      });
    const security = changes.some((change) => change.class === 'security');
    return {
      etag: etagOf(held),
      class: security ? 'security' : 'write',
      effects: [...new Set(changes.flatMap((change) => change.effects))],
      permissions: ['clients.read', ...new Set(changes.flatMap((change) => change.permissions))],
      scopes: [...new Set(changes.flatMap((change) => change.scopes))],
      approvalRequired: security,
      twoAdmin: security ? 'recommended' : null,
      eligibleApprovers: security ? 1 : null,
      changes,
    };
  }

  /** A page of `items` from the query's cursor: the cursor is the offset, as text. */
  function pageOf<Item>(items: readonly Item[], query: URLSearchParams) {
    const limit = Math.min(Math.max(Number(query.get('limit') ?? '50') || 50, 1), 200);
    const offset = Number(query.get('cursor') ?? '0') || 0;
    const next = offset + limit;
    return {
      items: items.slice(offset, next),
      nextCursor: next < items.length ? String(next) : null,
    };
  }

  function create(realmId: string, body: unknown): Record<string, unknown> {
    const request = (typeof body === 'object' && body !== null ? body : {}) as Record<
      string,
      unknown
    >;
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const known = Object.fromEntries(
      Object.entries(request).filter(([member]) => PATCHABLE.has(member))
    );
    const created: FakeClient = {
      id,
      realmId,
      fields: fieldsOf({
        ...known,
        id,
        client_id: `client-${id.slice(0, 8)}`,
        name: typeof request['name'] === 'string' ? request['name'] : 'Client',
        createdAt: now,
        updatedAt: now,
      }),
      version: 1,
      secrets: [],
      sessions: [],
      families: [],
    };
    const method = created.fields['tokenEndpointAuthMethod'];
    const takesSecret = method === 'client_secret_basic' || method === 'client_secret_post';
    if (takesSecret) created.secrets.push(secret(crypto.randomUUID(), 'Initial', now, null));
    clients.push(created);
    return {
      ...viewOf(created),
      ...(takesSecret ? { clientSecret: `qcs_${crypto.randomUUID().replaceAll('-', '')}` } : {}),
    };
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined {
    const [resource, id, sub, subId] = rest;
    if (resource !== 'clients') return undefined;
    const read = (operation: string, run: () => Response): AdministrationRoute => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    /** A security operation: `check` refuses before the approval, and again before `run`. */
    const security = (
      operation: string,
      params: Record<string, string>,
      check: () => Response | undefined,
      run: () => Response,
      approval = true
    ): AdministrationRoute => ({
      operation,
      security: approval,
      params,
      title: SECURITY_TITLES[operation] ?? operation,
      check,
      run: () => check() ?? run(),
    });

    if (id === undefined && method === 'GET') {
      return read('clients.list', () => {
        const q = query.get('q')?.toLowerCase() ?? '';
        const listed = clients
          .filter((held) => held.realmId === realmId)
          .filter(
            (held) =>
              q === '' ||
              (held.fields['client_id'] as string).toLowerCase().includes(q) ||
              (held.fields['name'] as string).toLowerCase().includes(q)
          )
          .sort(
            (a, b) =>
              Date.parse(b.fields['createdAt'] as string) -
              Date.parse(a.fields['createdAt'] as string)
          )
          .map(viewOf);
        return json(200, pageOf(listed, query));
      });
    }
    if (id === undefined) return undefined;
    const held = clients.find((entry) => entry.id === id && entry.realmId === realmId);
    const cimd = held !== undefined && held.fields['metadataDocument'] !== null;
    const params = { clientId: id };

    if (sub === undefined && method === 'GET') {
      return read('clients.get', () =>
        held === undefined ? missing() : json(200, viewOf(held), { etag: etagOf(held) })
      );
    }
    if (sub === 'preview' && method === 'POST') {
      return read('clients.preview', () => {
        if (held === undefined) return missing();
        if (cimd) return conflict();
        const after = patched(held, body);
        return after instanceof Response ? after : json(200, previewOf(held, after));
      });
    }
    if (sub === undefined && method === 'PATCH') {
      const check = () => {
        if (held === undefined) return missing();
        if (cimd) return conflict();
        const refused = versionRefusal(headers, held);
        if (refused !== undefined) return refused;
        const after = patched(held, body);
        return after instanceof Response ? after : undefined;
      };
      return security('clients.update', params, check, () => {
        const client = held as FakeClient;
        const after = patched(client, body) as Record<string, unknown>;
        if (!same(after, client.fields)) {
          client.fields = after;
          touch(client);
        }
        return json(200, viewOf(client), { etag: etagOf(client) });
      });
    }
    if (sub === undefined && method === 'DELETE') {
      const check = () => {
        if (held === undefined) return missing();
        if (cimd) return conflict();
        return versionRefusal(headers, held);
      };
      return security('clients.delete', params, check, () => {
        clients.splice(clients.indexOf(held as FakeClient), 1);
        return new Response(null, { status: 204 });
      });
    }
    if ((sub === 'enable' || sub === 'disable') && method === 'POST' && subId === undefined) {
      const check = () => (held === undefined ? missing() : versionRefusal(headers, held));
      const suspend = sub === 'disable';
      return security(
        suspend ? 'clients.disable' : 'clients.enable',
        params,
        check,
        () => {
          const client = held as FakeClient;
          client.fields['suspended'] = suspend;
          client.fields['suspendedAt'] = suspend ? new Date().toISOString() : null;
          if (suspend) client.families = [];
          if (!suspend && client.fields['developerId'] === null) client.fields['enabled'] = true;
          touch(client);
          return json(200, viewOf(client), { etag: etagOf(client) });
        },
        // Taking a client's access away needs no approval, unless it obtains admin tokens.
        !suspend || (held !== undefined && holdsAdminScope(held))
      );
    }
    if (sub === 'secrets' && subId === undefined && method === 'GET') {
      return read('clients.secrets.list', () =>
        held === undefined
          ? missing()
          : json(200, { items: held.secrets.map((entry) => ({ ...entry })), nextCursor: null })
      );
    }
    if (sub === 'secrets' && subId === undefined && method === 'POST') {
      const check = () => {
        if (held === undefined) return missing();
        const methodOf = held.fields['tokenEndpointAuthMethod'];
        if (methodOf !== 'client_secret_basic' && methodOf !== 'client_secret_post') {
          return conflict();
        }
        const label = (body as { label?: unknown } | undefined)?.label;
        if (label !== undefined && (typeof label !== 'string' || label.length > 64)) {
          return badRequest();
        }
        return versionRefusal(headers, held);
      };
      return security('clients.secrets.create', params, check, () => {
        const client = held as FakeClient;
        if (client.secrets.length >= 2) return conflict();
        const label = (body as { label?: string } | undefined)?.label;
        const added = secret(
          crypto.randomUUID(),
          label ?? `Secret ${client.secrets.length + 1}`,
          new Date().toISOString(),
          null
        );
        client.secrets.push(added);
        touch(client);
        return json(201, {
          ...added,
          clientSecret: `qcs_${crypto.randomUUID().replaceAll('-', '')}`,
        });
      });
    }
    if (sub === 'secrets' && subId !== undefined && method === 'DELETE') {
      const check = () => {
        if (held === undefined) return missing();
        if (!held.secrets.some((entry) => entry.id === subId)) return missing();
        return versionRefusal(headers, held);
      };
      return security(
        'clients.secrets.delete',
        { ...params, secretId: subId },
        check,
        () => {
          const client = held as FakeClient;
          if (client.secrets.length === 1) return conflict();
          client.secrets = client.secrets.filter((entry) => entry.id !== subId);
          touch(client);
          return new Response(null, { status: 204 });
        },
        held !== undefined && holdsAdminScope(held)
      );
    }
    if (sub === 'sessions' && subId === undefined && method === 'GET') {
      return read('clients.sessions.list', () =>
        held === undefined ? missing() : json(200, pageOf(held.sessions, query))
      );
    }
    if (sub === 'sessions' && subId === 'revoke-all' && method === 'POST') {
      const check = () => (held === undefined ? missing() : versionRefusal(headers, held));
      return security('clients.sessions.revokeAll', params, check, () => {
        const client = held as FakeClient;
        const answer = {
          revokedRefreshTokens: client.families.length,
          endedSessions: client.sessions.length,
        };
        client.sessions = [];
        client.families = [];
        return json(200, answer);
      });
    }
    if (sub === 'sessions' && subId !== undefined && method === 'DELETE') {
      return read('clients.sessions.delete', () => {
        if (held === undefined) return missing();
        const index = held.sessions.findIndex((entry) => entry.sessionId === subId);
        if (index === -1) return missing();
        held.sessions.splice(index, 1);
        return new Response(null, { status: 204 });
      });
    }
    if (sub === 'refresh-families' && subId === undefined && method === 'GET') {
      return read('clients.refreshFamilies.list', () =>
        held === undefined ? missing() : json(200, pageOf(held.families, query))
      );
    }
    if (sub === 'refresh-families' && subId !== undefined && method === 'DELETE') {
      return read('clients.refreshFamilies.delete', () => {
        if (held === undefined) return missing();
        const index = held.families.findIndex((entry) => entry.familyId === subId);
        if (index === -1) return missing();
        held.families.splice(index, 1);
        return new Response(null, { status: 204 });
      });
    }
    return undefined;
  }

  return { route, create };
}
