/**
 * TEST SUPPORT: a realm's resource servers (#705) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers them,
 * for the console's resource server screens: `resourceServers.*` with the
 * update's preview. The operator realm holds one in each state, and Acme two
 * that wait for an admin, with fixed dates, so a screen reads the same on
 * every run; the end-to-end check approves one of Acme's, which no
 * registered page lists.
 *
 * The rules are the admin API's, kept to what a screen shows: every write is
 * a security operation. As the admin API does, it refuses what the request's
 * shape and its classification read before it asks an approval (a body it
 * does not take, a change of the indicator, a resource server the realm does
 * not hold, If-Match missing or naming an old version), and again once
 * approved. The preview refuses as the save does, and says what the save
 * would change and need, each change rated as the admin API rates it. When an
 * approval or a rejection of a developer's resource server runs, the fake
 * records the mail the admin API sends its developer: to whom and which
 * outcome, never more. Another realm's resource server is 404, as one that
 * does not exist. Erasable TypeScript only, for Node's type stripping. Never
 * shipped.
 */

import type { AdministrationRoute } from './fake-administration.ts';

type FakeStatus = 'pending' | 'approved' | 'rejected' | 'disabled';

interface FakeScope {
  readonly scope: string;
  readonly text: Record<string, string>;
  readonly sensitive: boolean;
}

interface FakeResourceServer {
  readonly id: string;
  readonly realmId: string;
  readonly resource: string;
  scopes: FakeScope[];
  clients: 'any_client' | string[];
  accessTokenSigningAlg: string | null;
  name: string | null;
  readonly owner: string | null;
  status: FakeStatus;
  /** Raised by one with every change: its ETag names it. */
  version: number;
  readonly createdAt: string;
  updatedAt: string;
}

/** The mail the admin API sends a developer once an admin approves or rejects theirs. */
export interface FakeReviewNotice {
  readonly realmId: string;
  readonly resourceServerId: string;
  /** The developer's account. */
  readonly owner: string;
  readonly outcome: 'approved' | 'rejected';
}

export interface FakeResourceServers {
  /** The resource server request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
  /** The mails sent to developers on an approval or a rejection, oldest first. */
  notices(): readonly FakeReviewNotice[];
  /** The resource indicators the realm registered and approved: an audience mapper's (#704). */
  approved(realmId: string): readonly string[];
}

export interface FakeResourceServersOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** The operator realm's developer accounts that registered resource servers. */
  readonly operatorDevelopers: readonly [string, string];
  /** Acme's developer account that registered its two waiting resource servers. */
  readonly tenantDeveloper: string;
}

/** The operator realm's Notes MCP server: a developer's, waiting for an admin, with a German text. */
export const NOTES_SERVER_ID = 'f5000000-0000-4000-8000-000000000001';
/** The operator realm's Calendar API: an operator's, in force, open to `docs-app`. */
export const CALENDAR_SERVER_ID = 'f5000000-0000-4000-8000-000000000002';
/** The operator realm's files server: a developer's, rejected, with no name. */
export const FILES_SERVER_ID = 'f5000000-0000-4000-8000-000000000003';
/** The operator realm's Tasks server: a developer's, disabled. */
export const TASKS_SERVER_ID = 'f5000000-0000-4000-8000-000000000004';
/** Acme's Reports MCP server, waiting for an admin: the end-to-end check approves it. */
export const REPORTS_SERVER_ID = 'f5000000-0000-4000-8000-000000000011';
/** Acme's Invoices MCP server, waiting for an admin. */
export const INVOICES_SERVER_ID = 'f5000000-0000-4000-8000-000000000012';

/** The admin API's rules on a resource server (`@qauth-labs/shared-validation`). */
const SCOPE_VALUE = /^[!#$%&'()*+,\-./0-9:;=?@A-Z[\]^_`a-z{|}~]{1,128}$/;
const LOCALE = /^[a-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$/;
const DISPLAY_TEXT =
  /^[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0](?:[^<>\p{C}\p{Zl}\p{Zp}\u115F\u1160\u3164\uFFA0]*[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0])?$/u;
const STATUSES: readonly string[] = [
  'pending',
  'approved',
  'rejected',
  'disabled',
];
const ALGORITHMS: readonly string[] = [
  'RS256',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
];
const MAX_SCOPES = 64;
const MAX_LOCALES = 16;
const MAX_TEXT = 280;
const MAX_CLIENTS = 100;
const MAX_CLIENT_ID = 255;
const MAX_NAME = 200;

/** What the approval page calls each security operation of the resource servers. */
const SECURITY_TITLES: Readonly<Record<string, string>> = {
  'resourceServers.update': 'Change a resource server',
  'resourceServers.delete': 'Delete a resource server',
};

/** The approval page's title of a resource server operation, or `undefined`. */
export function resourceServersTitleOf(operation: string): string | undefined {
  return Object.hasOwn(SECURITY_TITLES, operation)
    ? SECURITY_TITLES[operation]
    : undefined;
}

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0007',
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...headers,
    },
  });

const missing = () => problem(404, 'not_found', 'Not Found');
const badRequest = () => problem(400, 'invalid_request', 'Bad Request');
const unprocessable = () =>
  problem(422, 'unprocessable_content', 'Unprocessable Content');

/** Whether `scope` is one of QAuth's own, in any case. */
function ownScope(scope: string): boolean {
  const folded = scope.toLowerCase();
  return (
    ['openid', 'profile', 'email', 'offline_access'].includes(folded) ||
    folded.startsWith('agent:') ||
    folded.startsWith('qauth:')
  );
}

/** A consent text by locale, as the admin API takes one: English among them. */
function textOk(value: unknown): boolean {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return false;
  const entries = Object.entries(value as Record<string, unknown>);
  return (
    Object.hasOwn(value, 'en') &&
    entries.length <= MAX_LOCALES &&
    entries.every(
      ([locale, text]) =>
        locale.length <= 35 &&
        LOCALE.test(locale) &&
        typeof text === 'string' &&
        text.length <= MAX_TEXT &&
        DISPLAY_TEXT.test(text)
    )
  );
}

/** The scopes, as the admin API takes them: one at least, each a scope it takes, each once. */
function scopesOk(value: unknown): boolean {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_SCOPES)
    return false;
  const seen = new Set<string>();
  return value.every((entry) => {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry))
      return false;
    const { scope, text, sensitive, ...rest } = entry as Record<
      string,
      unknown
    >;
    if (Object.keys(rest).length > 0) return false;
    if (
      typeof scope !== 'string' ||
      !SCOPE_VALUE.test(scope) ||
      ownScope(scope)
    )
      return false;
    if (seen.has(scope)) return false;
    seen.add(scope);
    return (
      textOk(text) &&
      (sensitive === undefined || typeof sensitive === 'boolean')
    );
  });
}

/** Who may ask, as the admin API takes it: `any_client`, or client_ids, each once. */
function clientsOk(value: unknown): boolean {
  if (value === 'any_client') return true;
  return (
    Array.isArray(value) &&
    value.length >= 1 &&
    value.length <= MAX_CLIENTS &&
    new Set(value).size === value.length &&
    value.every(
      (entry) =>
        typeof entry === 'string' &&
        entry.length >= 1 &&
        entry.length <= MAX_CLIENT_ID
    )
  );
}

/** The scopes as JSON with each text's locales in order, so two lists compare by what they hold. */
const canonicalScopes = (scopes: readonly FakeScope[]) =>
  JSON.stringify(
    scopes.map((entry) => ({
      scope: entry.scope,
      text: Object.entries(entry.text).sort(([a], [b]) =>
        a < b ? -1 : a > b ? 1 : 0
      ),
      sensitive: entry.sensitive,
    }))
  );

/** Whether two consent texts hold the same text in the same locales. */
const sameText = (
  a: Readonly<Record<string, string>>,
  b: Readonly<Record<string, string>>
) =>
  Object.keys(a).length === Object.keys(b).length &&
  Object.entries(a).every(([locale, text]) => b[locale] === text);

/** Which way a change of the scopes moves, as the admin API's `scopesDirection` rates it. */
function scopesDirection(
  before: readonly FakeScope[],
  after: readonly FakeScope[]
): string {
  const was = new Map(before.map((entry) => [entry.scope, entry]));
  const now = new Set(after.map((entry) => entry.scope));
  let tightened = false;
  for (const entry of after) {
    const old = was.get(entry.scope);
    if (old === undefined) return 'loosening';
    if (old.sensitive && !entry.sensitive) return 'loosening';
    if (!sameText(old.text, entry.text)) return 'loosening';
    if (!old.sensitive && entry.sensitive) tightened = true;
  }
  if (before.some((entry) => !now.has(entry.scope))) tightened = true;
  return tightened ? 'tightening' : 'neutral';
}

/** Which way a change of who may ask moves, as the admin API's `clientsDirection` rates it. */
function clientsDirection(
  before: FakeResourceServer['clients'],
  after: FakeResourceServer['clients']
): string {
  if (before === 'any_client')
    return after === 'any_client' ? 'neutral' : 'tightening';
  if (after === 'any_client') return 'loosening';
  if (after.some((clientId) => !before.includes(clientId))) return 'loosening';
  return before.some((clientId) => !after.includes(clientId))
    ? 'tightening'
    : 'neutral';
}

/** Which way a change of the status moves, as the admin API's `statusDirection` rates it. */
function statusDirection(before: FakeStatus, after: FakeStatus): string {
  if (before === after) return 'neutral';
  if (after === 'approved') return 'loosening';
  return before === 'approved' ? 'tightening' : 'neutral';
}

/** The resource servers, seeded with fixed dates. */
export function createFakeResourceServers(
  options: FakeResourceServersOptions
): FakeResourceServers {
  const {
    operatorRealmId,
    tenantRealmId,
    operatorDevelopers,
    tenantDeveloper,
  } = options;
  const [firstDeveloper, secondDeveloper] = operatorDevelopers;
  const servers: FakeResourceServer[] = [
    {
      id: NOTES_SERVER_ID,
      realmId: operatorRealmId,
      resource: 'https://notes.example.com/mcp',
      scopes: [
        {
          scope: 'notes:read',
          text: { en: 'Read your notes', de: 'Ihre Notizen lesen' },
          sensitive: false,
        },
        {
          scope: 'notes:delete',
          text: { en: 'Delete your notes' },
          sensitive: true,
        },
      ],
      clients: 'any_client',
      accessTokenSigningAlg: null,
      name: 'Notes MCP',
      owner: firstDeveloper,
      status: 'pending',
      version: 1,
      createdAt: '2026-11-14T08:00:00.000Z',
      updatedAt: '2026-11-14T08:00:00.000Z',
    },
    {
      id: CALENDAR_SERVER_ID,
      realmId: operatorRealmId,
      resource: 'https://calendar.example.com/api',
      scopes: [
        {
          scope: 'calendar:read',
          text: { en: 'See your calendar' },
          sensitive: false,
        },
      ],
      clients: ['docs-app'],
      accessTokenSigningAlg: 'RS256',
      name: 'Calendar API',
      owner: null,
      status: 'approved',
      version: 3,
      createdAt: '2026-11-02T08:00:00.000Z',
      updatedAt: '2026-11-06T08:00:00.000Z',
    },
    {
      id: FILES_SERVER_ID,
      realmId: operatorRealmId,
      resource: 'https://files.example.com/mcp',
      scopes: [
        {
          scope: 'files:read',
          text: { en: 'Read your files' },
          sensitive: false,
        },
      ],
      clients: 'any_client',
      accessTokenSigningAlg: null,
      name: null,
      owner: secondDeveloper,
      status: 'rejected',
      version: 2,
      createdAt: '2026-11-10T08:00:00.000Z',
      updatedAt: '2026-11-11T08:00:00.000Z',
    },
    {
      id: TASKS_SERVER_ID,
      realmId: operatorRealmId,
      resource: 'https://tasks.example.com/mcp',
      scopes: [
        {
          scope: 'tasks:write',
          text: { en: 'Change your tasks' },
          sensitive: true,
        },
      ],
      clients: ['docs-app'],
      accessTokenSigningAlg: null,
      name: 'Tasks',
      owner: firstDeveloper,
      status: 'disabled',
      version: 4,
      createdAt: '2026-11-04T08:00:00.000Z',
      updatedAt: '2026-11-09T08:00:00.000Z',
    },
    {
      id: REPORTS_SERVER_ID,
      realmId: tenantRealmId,
      resource: 'https://reports.acme.example/mcp',
      scopes: [
        {
          scope: 'reports:export',
          text: { en: 'Export your reports' },
          sensitive: true,
        },
      ],
      clients: ['acme-portal'],
      accessTokenSigningAlg: null,
      name: 'Reports MCP',
      owner: tenantDeveloper,
      status: 'pending',
      version: 1,
      createdAt: '2026-11-15T08:00:00.000Z',
      updatedAt: '2026-11-15T08:00:00.000Z',
    },
    {
      id: INVOICES_SERVER_ID,
      realmId: tenantRealmId,
      resource: 'https://invoices.acme.example/mcp',
      scopes: [
        {
          scope: 'invoices:list',
          text: { en: 'List your invoices' },
          sensitive: false,
        },
      ],
      clients: 'any_client',
      accessTokenSigningAlg: null,
      name: 'Invoices MCP',
      owner: tenantDeveloper,
      status: 'pending',
      version: 1,
      createdAt: '2026-11-13T08:00:00.000Z',
      updatedAt: '2026-11-13T08:00:00.000Z',
    },
  ];
  const sent: FakeReviewNotice[] = [];

  const serverEtag = (held: FakeResourceServer) =>
    `"resource-server-${held.id}-${held.version}"`;
  function serverView(held: FakeResourceServer): Record<string, unknown> {
    return {
      id: held.id,
      resource: held.resource,
      scopes: held.scopes.map((entry) => ({
        ...entry,
        text: { ...entry.text },
      })),
      clients: held.clients === 'any_client' ? 'any_client' : [...held.clients],
      accessTokenSigningAlg: held.accessTokenSigningAlg,
      name: held.name,
      owner: held.owner,
      status: held.status,
      version: held.version,
      createdAt: held.createdAt,
      updatedAt: held.updatedAt,
    };
  }

  /** What `If-Match` names of a resource server: a refusal, or `undefined` when it is its ETag. */
  function versionRefusal(
    headers: Headers,
    held: FakeResourceServer
  ): Response | undefined {
    const value = headers.get('if-match');
    if (value === null)
      return problem(428, 'precondition_required', 'Precondition Required');
    if (value !== serverEtag(held))
      return problem(412, 'precondition_failed', 'Precondition Failed');
    return undefined;
  }

  /**
   * Whether `body` is a merge patch the admin API takes: its members, each of its type, and never
   * the indicator, which never changes (422).
   */
  function patchRefusal(body: unknown): Response | undefined {
    if (typeof body !== 'object' || body === null || Array.isArray(body))
      return badRequest();
    const patch = body as Record<string, unknown>;
    const known = new Set([
      'resource',
      'scopes',
      'clients',
      'accessTokenSigningAlg',
      'name',
      'status',
    ]);
    if (Object.keys(patch).some((member) => !known.has(member)))
      return badRequest();
    const shapeOk =
      (patch['scopes'] === undefined || scopesOk(patch['scopes'])) &&
      (patch['clients'] === undefined || clientsOk(patch['clients'])) &&
      (patch['accessTokenSigningAlg'] === undefined ||
        patch['accessTokenSigningAlg'] === null ||
        ALGORITHMS.includes(patch['accessTokenSigningAlg'] as string)) &&
      (patch['name'] === undefined ||
        patch['name'] === null ||
        (typeof patch['name'] === 'string' &&
          patch['name'].length <= MAX_NAME &&
          DISPLAY_TEXT.test(patch['name']))) &&
      (patch['status'] === undefined ||
        STATUSES.includes(patch['status'] as string));
    if (!shapeOk) return badRequest();
    return patch['resource'] === undefined ? undefined : unprocessable();
  }

  /** What a patch would store. */
  function patched(held: FakeResourceServer, patch: Record<string, unknown>) {
    const scopes = (patch['scopes'] as FakeScope[] | undefined)?.map(
      (entry) => ({
        scope: entry.scope,
        text: { ...entry.text },
        sensitive: entry.sensitive === true,
      })
    );
    const clients = patch['clients'] as
      | FakeResourceServer['clients']
      | undefined;
    return {
      scopes: scopes ?? held.scopes,
      clients:
        clients === undefined
          ? held.clients
          : clients === 'any_client'
            ? clients
            : [...clients],
      accessTokenSigningAlg:
        patch['accessTokenSigningAlg'] === undefined
          ? held.accessTokenSigningAlg
          : (patch['accessTokenSigningAlg'] as string | null),
      name:
        patch['name'] === undefined
          ? held.name
          : (patch['name'] as string | null),
      status: (patch['status'] as FakeStatus | undefined) ?? held.status,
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
    const [resource, id, sub] = rest;
    if (resource !== 'resource-servers') return undefined;
    const read = (
      operation: string,
      run: () => Response
    ): AdministrationRoute => ({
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
      run: () => Response
    ): AdministrationRoute => ({
      operation,
      security: true,
      params,
      title: SECURITY_TITLES[operation] ?? operation,
      check,
      run: () => check() ?? run(),
    });

    if (id === undefined && method === 'GET') {
      return read('resourceServers.list', () => {
        const status = query.get('status');
        if (status !== null && !STATUSES.includes(status)) return badRequest();
        return json(200, {
          items: servers
            .filter(
              (entry) =>
                entry.realmId === realmId &&
                (status === null || entry.status === status)
            )
            .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
            .map(serverView),
          nextCursor: null,
        });
      });
    }
    if (id === undefined) return undefined;
    const held = servers.find(
      (entry) => entry.id === id && entry.realmId === realmId
    );
    if (sub === undefined && method === 'GET') {
      return read('resourceServers.get', () =>
        held === undefined
          ? missing()
          : json(200, serverView(held), { etag: serverEtag(held) })
      );
    }
    if (sub === 'preview' && method === 'POST') {
      return read('resourceServers.preview', () => {
        if (held === undefined) return missing();
        const refused = patchRefusal(body);
        if (refused !== undefined) return refused;
        const after = patched(held, body as Record<string, unknown>);
        const change = (
          path: string,
          before: unknown,
          value: unknown,
          direction: string
        ) => ({
          path,
          before,
          after: value,
          direction,
          class: 'security',
          effects: ['token-content'],
          permissions: ['resourceServers.security'],
          scopes: ['qauth:admin:security'],
          secret: false,
          environmentBound: false,
        });
        const changes: Record<string, unknown>[] = [];
        if (held.status !== after.status) {
          changes.push(
            change(
              'status',
              held.status,
              after.status,
              statusDirection(held.status, after.status)
            )
          );
        }
        if (canonicalScopes(held.scopes) !== canonicalScopes(after.scopes)) {
          changes.push(
            change(
              'scopes',
              held.scopes,
              after.scopes,
              scopesDirection(held.scopes, after.scopes)
            )
          );
        }
        if (JSON.stringify(held.clients) !== JSON.stringify(after.clients)) {
          changes.push(
            change(
              'clients',
              held.clients,
              after.clients,
              clientsDirection(held.clients, after.clients)
            )
          );
        }
        if (held.accessTokenSigningAlg !== after.accessTokenSigningAlg) {
          changes.push(
            change(
              'accessTokenSigningAlg',
              held.accessTokenSigningAlg,
              after.accessTokenSigningAlg,
              'neutral'
            )
          );
        }
        if (held.name !== after.name)
          changes.push(change('name', held.name, after.name, 'neutral'));
        return json(200, {
          etag: serverEtag(held),
          class: 'security',
          effects: ['token-content'],
          permissions: ['resourceServers.read', 'resourceServers.security'],
          scopes: ['qauth:admin:security'],
          approvalRequired: true,
          twoAdmin: 'recommended',
          eligibleApprovers: 1,
          changes,
        });
      });
    }
    if (sub === undefined && method === 'PATCH') {
      const check = () => {
        if (held === undefined) return missing();
        const refused = versionRefusal(headers, held);
        if (refused !== undefined) return refused;
        return patchRefusal(body);
      };
      return security(
        'resourceServers.update',
        { resourceServerId: id },
        check,
        () => {
          const server = held as FakeResourceServer;
          const after = patched(server, body as Record<string, unknown>);
          const before = server.status;
          const changed =
            before !== after.status ||
            canonicalScopes(server.scopes) !== canonicalScopes(after.scopes) ||
            JSON.stringify(server.clients) !== JSON.stringify(after.clients) ||
            server.accessTokenSigningAlg !== after.accessTokenSigningAlg ||
            server.name !== after.name;
          if (changed) {
            server.scopes = after.scopes;
            server.clients = after.clients;
            server.accessTokenSigningAlg = after.accessTokenSigningAlg;
            server.name = after.name;
            server.status = after.status;
            server.version += 1;
            server.updatedAt = new Date().toISOString();
          }
          // The admin API tells the developer once an admin approves or rejects theirs.
          if (
            server.owner !== null &&
            before !== server.status &&
            (server.status === 'approved' || server.status === 'rejected')
          ) {
            sent.push({
              realmId,
              resourceServerId: server.id,
              owner: server.owner,
              outcome: server.status,
            });
          }
          return json(200, serverView(server), { etag: serverEtag(server) });
        }
      );
    }
    if (sub === undefined && method === 'DELETE') {
      const check = () =>
        held === undefined ? missing() : versionRefusal(headers, held);
      return security(
        'resourceServers.delete',
        { resourceServerId: id },
        check,
        () => {
          servers.splice(servers.indexOf(held as FakeResourceServer), 1);
          return new Response(null, { status: 204 });
        }
      );
    }
    return undefined;
  }

  return {
    route,
    notices: () => [...sent],
    approved: (realmId) =>
      servers
        .filter(
          (server) => server.realmId === realmId && server.status === 'approved'
        )
        .map((server) => server.resource),
  };
}
