/**
 * TEST SUPPORT: a realm's scope catalog (#702) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers it, for
 * the console's scope catalog screens: `scopes.*` with the update's preview,
 * and the realm's clients the client picker lists (`clients.list`). Every
 * realm's catalog holds the seven system scopes; the operator realm and Acme
 * hold a few more, with fixed dates, so a screen reads the same on every run.
 *
 * The rules are the admin API's, kept to what a screen shows: every write is
 * a security operation. As the admin API does, it refuses what the request's
 * shape and its classification read before it asks an approval (a body it
 * does not take, a scope the realm does not hold, If-Match missing or naming
 * an old version), and again once approved; what only its handler reads (a
 * value the catalog holds already, a system scope's meaning, the scope value
 * named another) only once approved. The preview refuses as the save does,
 * and says what the save would change and need. Another realm's scope is 404,
 * as one that does not exist. Erasable TypeScript only, for Node's type
 * stripping. Never shipped.
 */

import type { AdministrationRoute } from './fake-administration.ts';

interface FakeScope {
  readonly id: string;
  readonly realmId: string;
  readonly scope: string;
  text: Record<string, string>;
  sensitive: boolean;
  clients: 'any_client' | string[];
  readonly system: boolean;
  /** Raised by one with every change: its ETag names it. */
  version: number;
  readonly createdAt: string;
  updatedAt: string;
}

interface FakeClient {
  readonly id: string;
  readonly client_id: string;
  readonly name: string;
}

export interface FakeScopes {
  /** The scope catalog or client list request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
}

export interface FakeScopesOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
}

/** The system scopes, in the catalog's order, with the English text every realm starts with. */
const SYSTEM_SCOPES: readonly { readonly scope: string; readonly text: string }[] = [
  { scope: 'openid', text: 'Verify your identity' },
  { scope: 'profile', text: 'View your basic profile information' },
  { scope: 'email', text: 'View your email address' },
  { scope: 'offline_access', text: 'Keep you signed in when you are not using the app' },
  { scope: 'agent:readonly', text: 'Read your data, without changing it' },
  { scope: 'agent:admin', text: 'Change your settings and data' },
  { scope: 'agent:exec', text: 'Take actions on your behalf' },
];

/** The operator realm's system scope `openid`; the others follow it, 02 to 07, in the catalog's order. */
export const OPENID_SCOPE_ID = 'f4000000-0000-4000-8000-000000000001';
/** The operator realm's system scopes' ids, in the catalog's order. */
export const OPERATOR_SYSTEM_SCOPE_IDS: readonly string[] = SYSTEM_SCOPES.map(
  (_, index) => `f4000000-0000-4000-8000-00000000000${index + 1}`
);
/**
 * The operator realm's `invoices:read`: sensitive, with an English and a German text, and open to
 * two clients: `docs-app`, and a client registered from a Client ID Metadata Document.
 */
export const INVOICES_SCOPE_ID = 'f4000000-0000-4000-8000-000000000011';
/** The operator realm's `calendar:read`: not sensitive, open to any client. */
export const CALENDAR_SCOPE_ID = 'f4000000-0000-4000-8000-000000000012';
/** Acme's `reports:read`, open to `acme-portal`: no registered page lists Acme's catalog. */
export const REPORTS_SCOPE_ID = 'f4000000-0000-4000-8000-000000000111';
/** The client registered from a Client ID Metadata Document that `invoices:read` is open to. */
export const CIMD_CLIENT_ID = 'https://agent.example.com/client.json';

/** The clients of each realm `clients.list` answers, by the realm's place. */
const CLIENTS: {
  readonly operator: readonly FakeClient[];
  readonly tenant: readonly FakeClient[];
} = {
  operator: [
    { id: 'c1000000-0000-4000-8000-000000000001', client_id: 'docs-app', name: 'Documentation' },
    {
      id: 'c1000000-0000-4000-8000-000000000002',
      client_id: 'billing-portal',
      name: 'Billing portal',
    },
    {
      id: 'c1000000-0000-4000-8000-000000000003',
      client_id: 'admin-console',
      name: 'Admin console',
    },
  ],
  tenant: [
    { id: 'c1000000-0000-4000-8000-000000000011', client_id: 'acme-portal', name: 'Acme portal' },
    {
      id: 'c1000000-0000-4000-8000-000000000012',
      client_id: 'acme-mobile',
      name: 'Acme mobile app',
    },
  ],
};

/** The admin API's rules on a catalog entry (`@qauth-labs/shared-validation`). */
const SCOPE_VALUE = /^[!#$%&'()+,\-./0-9:;=?@A-Z[\]^_`a-z|~]{1,128}$/;
const LOCALE = /^[a-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$/;
const CONSENT_TEXT =
  /^[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0](?:[^<>\p{C}\p{Zl}\p{Zp}\u115F\u1160\u3164\uFFA0]*[^<>\p{C}\p{Z}\u115F\u1160\u3164\uFFA0])?$/u;
const MAX_LOCALES = 16;
const MAX_TEXT = 280;
const MAX_CLIENTS = 100;
const MAX_CLIENT_ID = 255;

/** What the approval page calls each security operation of the catalog. */
const SECURITY_TITLES: Readonly<Record<string, string>> = {
  'scopes.create': 'Add a scope to the catalog',
  'scopes.update': 'Change a scope of the catalog',
  'scopes.delete': 'Remove a scope from the catalog',
};

/** The approval page's title of a scope catalog operation, or `undefined`. */
export function scopesTitleOf(operation: string): string | undefined {
  return Object.hasOwn(SECURITY_TITLES, operation) ? SECURITY_TITLES[operation] : undefined;
}

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({ type: 'about:blank', title, status, code, traceId: 'fake-trace-0005' }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (status: number, body: unknown, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers },
  });

const missing = () => problem(404, 'not_found', 'Not Found');
const badRequest = () => problem(400, 'invalid_request', 'Bad Request');
const unprocessable = () => problem(422, 'unprocessable_content', 'Unprocessable Content');

/** Whether `scope` is one of QAuth's own, in any case. */
function ownScope(scope: string): boolean {
  const folded = scope.toLowerCase();
  return (
    SYSTEM_SCOPES.some((entry) => entry.scope === folded) ||
    folded.startsWith('agent:') ||
    folded.startsWith('qauth:')
  );
}

/** A consent text by locale, as the admin API takes one: English among them. */
function textOk(value: unknown): boolean {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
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
        CONSENT_TEXT.test(text)
    )
  );
}

/** Who a scope is open to, as the admin API takes it: `any_client`, or client_ids, each once. */
function clientsOk(value: unknown): boolean {
  if (value === 'any_client') return true;
  return (
    Array.isArray(value) &&
    value.length >= 1 &&
    value.length <= MAX_CLIENTS &&
    new Set(value).size === value.length &&
    value.every(
      (entry) => typeof entry === 'string' && entry.length >= 1 && entry.length <= MAX_CLIENT_ID
    )
  );
}

/** Whether two values of `text` or `clients` hold the same. */
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** The sorted copy of a text, so two texts compare by what they hold. */
const sortedText = (text: Readonly<Record<string, string>>) =>
  Object.fromEntries(Object.entries(text).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));

/** The scope catalogs and the clients, seeded with fixed dates. */
export function createFakeScopes(options: FakeScopesOptions): FakeScopes {
  const { operatorRealmId, tenantRealmId } = options;
  const SEEDED = '2026-11-01T00:00:00.000Z';
  const scopes: FakeScope[] = [
    {
      id: INVOICES_SCOPE_ID,
      realmId: operatorRealmId,
      scope: 'invoices:read',
      text: { en: 'Read your invoices', de: 'Ihre Rechnungen lesen' },
      sensitive: true,
      clients: ['docs-app', CIMD_CLIENT_ID],
      system: false,
      version: 2,
      createdAt: '2026-11-10T08:00:00.000Z',
      updatedAt: '2026-11-12T08:00:00.000Z',
    },
    {
      id: CALENDAR_SCOPE_ID,
      realmId: operatorRealmId,
      scope: 'calendar:read',
      text: { en: 'See your calendar' },
      sensitive: false,
      clients: 'any_client',
      system: false,
      version: 1,
      createdAt: '2026-11-08T08:00:00.000Z',
      updatedAt: '2026-11-08T08:00:00.000Z',
    },
    {
      id: REPORTS_SCOPE_ID,
      realmId: tenantRealmId,
      scope: 'reports:read',
      text: { en: 'Read your reports' },
      sensitive: false,
      clients: ['acme-portal'],
      system: false,
      version: 1,
      createdAt: '2026-11-09T08:00:00.000Z',
      updatedAt: '2026-11-09T08:00:00.000Z',
    },
  ];
  /** The realms whose system scopes are seeded: every realm's are, on its first read. */
  const seeded = new Set<string>();
  const seedSystemScopes = (realmId: string) => {
    if (seeded.has(realmId)) return;
    seeded.add(realmId);
    SYSTEM_SCOPES.forEach((entry, index) => {
      scopes.push({
        id:
          realmId === operatorRealmId
            ? (OPERATOR_SYSTEM_SCOPE_IDS[index] as string)
            : realmId === tenantRealmId
              ? `f4000000-0000-4000-8000-00000000010${index + 1}`
              : crypto.randomUUID(),
        realmId,
        scope: entry.scope,
        text: { en: entry.text },
        sensitive: false,
        clients: 'any_client',
        system: true,
        version: 1,
        createdAt: SEEDED,
        updatedAt: SEEDED,
      });
    });
  };

  const scopeEtag = (held: FakeScope) => `"scope-${held.id}-${held.version}"`;
  const clientsOf = (realmId: string): readonly FakeClient[] =>
    realmId === operatorRealmId
      ? CLIENTS.operator
      : realmId === tenantRealmId
        ? CLIENTS.tenant
        : [];

  function scopeView(held: FakeScope): Record<string, unknown> {
    return {
      id: held.id,
      scope: held.scope,
      text: { ...held.text },
      sensitive: held.sensitive,
      clients: held.clients === 'any_client' ? 'any_client' : [...held.clients],
      system: held.system,
      version: held.version,
      createdAt: held.createdAt,
      updatedAt: held.updatedAt,
    };
  }

  /** What `If-Match` names of a scope: a refusal, or `undefined` when it is its ETag. */
  function versionRefusal(headers: Headers, held: FakeScope): Response | undefined {
    const value = headers.get('if-match');
    if (value === null) return problem(428, 'precondition_required', 'Precondition Required');
    if (value !== scopeEtag(held))
      return problem(412, 'precondition_failed', 'Precondition Failed');
    return undefined;
  }

  /** Whether `body` is a merge patch the admin API takes: its members, each of its type. */
  function patchShapeOk(body: unknown): boolean {
    if (typeof body !== 'object' || body === null || Array.isArray(body)) return false;
    const patch = body as Record<string, unknown>;
    const known = new Set(['scope', 'text', 'sensitive', 'clients']);
    return (
      Object.keys(patch).every((member) => known.has(member)) &&
      (patch['scope'] === undefined ||
        patch['scope'] === null ||
        typeof patch['scope'] === 'string') &&
      (patch['text'] === undefined || patch['text'] === null || textOk(patch['text'])) &&
      (patch['sensitive'] === undefined ||
        patch['sensitive'] === null ||
        typeof patch['sensitive'] === 'boolean') &&
      (patch['clients'] === undefined || patch['clients'] === null || clientsOk(patch['clients']))
    );
  }

  /** What a patch would store, or a refusal: the handler's rules, which the preview applies too. */
  function patched(
    held: FakeScope,
    body: Record<string, unknown>
  ):
    | {
        readonly text: Record<string, string>;
        readonly sensitive: boolean;
        readonly clients: 'any_client' | string[];
      }
    | Response {
    if (body['text'] === null || body['clients'] === null) return unprocessable();
    if (body['scope'] !== undefined && body['scope'] !== held.scope) return unprocessable();
    const text = (body['text'] as Record<string, string> | undefined) ?? held.text;
    const sensitive = body['sensitive'] === undefined ? held.sensitive : body['sensitive'] === true;
    const clients = (body['clients'] as FakeScope['clients'] | undefined) ?? held.clients;
    // A system scope keeps its meaning: never sensitive, open to any client.
    if (held.system && (sensitive || clients !== 'any_client')) return unprocessable();
    return {
      text: { ...text },
      sensitive,
      clients: clients === 'any_client' ? 'any_client' : [...clients],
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
      run: () => Response
    ): AdministrationRoute => ({
      operation,
      security: true,
      params,
      title: SECURITY_TITLES[operation] ?? operation,
      check,
      run: () => check() ?? run(),
    });

    if (resource === 'clients' && id === undefined && method === 'GET') {
      return read('clients.list', () => {
        const q = query.get('q')?.toLowerCase() ?? '';
        return json(200, {
          items: clientsOf(realmId)
            .filter(
              (client) =>
                q === '' ||
                client.client_id.toLowerCase().includes(q) ||
                client.name.toLowerCase().includes(q)
            )
            .map((client) => ({ ...client })),
          nextCursor: null,
        });
      });
    }

    if (resource !== 'scopes') return undefined;
    seedSystemScopes(realmId);
    if (id === undefined && method === 'GET') {
      return read('scopes.list', () =>
        json(200, {
          items: scopes
            .filter((entry) => entry.realmId === realmId)
            .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
            .map(scopeView),
          nextCursor: null,
        })
      );
    }
    if (id === undefined && method === 'POST') {
      const request = (body ?? {}) as Record<string, unknown>;
      const check = () => {
        const known = new Set(['scope', 'text', 'sensitive', 'clients']);
        const { scope } = request;
        return typeof body !== 'object' ||
          body === null ||
          Object.keys(request).some((member) => !known.has(member)) ||
          typeof scope !== 'string' ||
          !SCOPE_VALUE.test(scope) ||
          ownScope(scope) ||
          !textOk(request['text']) ||
          (request['sensitive'] !== undefined && typeof request['sensitive'] !== 'boolean') ||
          !clientsOk(request['clients'])
          ? badRequest()
          : undefined;
      };
      return security('scopes.create', {}, check, () => {
        const value = request['scope'] as string;
        // Only its handler reads the value taken: a creation has no state to classify.
        if (scopes.some((entry) => entry.realmId === realmId && entry.scope === value)) {
          return problem(409, 'already_exists', 'Conflict');
        }
        const now = new Date().toISOString();
        const clients = request['clients'] as FakeScope['clients'];
        const created: FakeScope = {
          id: crypto.randomUUID(),
          realmId,
          scope: value,
          text: { ...(request['text'] as Record<string, string>) },
          sensitive: request['sensitive'] === true,
          clients: clients === 'any_client' ? 'any_client' : [...clients],
          system: false,
          version: 1,
          createdAt: now,
          updatedAt: now,
        };
        scopes.push(created);
        return json(201, scopeView(created), { etag: scopeEtag(created) });
      });
    }
    if (id === undefined) return undefined;
    const held = scopes.find((entry) => entry.id === id && entry.realmId === realmId);
    if (sub === undefined && method === 'GET') {
      return read('scopes.get', () =>
        held === undefined ? missing() : json(200, scopeView(held), { etag: scopeEtag(held) })
      );
    }
    if (sub === 'preview' && method === 'POST') {
      return read('scopes.preview', () => {
        if (held === undefined) return missing();
        if (!patchShapeOk(body)) return badRequest();
        const after = patched(held, body as Record<string, unknown>);
        if (after instanceof Response) return after;
        const change = (path: string, before: unknown, value: unknown, direction: string) => ({
          path,
          before,
          after: value,
          direction,
          class: 'security',
          effects: ['token-content'],
          permissions: ['scopes.security'],
          scopes: ['qauth:admin:security'],
          secret: false,
          environmentBound: false,
        });
        const changes: Record<string, unknown>[] = [];
        if (!same(sortedText(held.text), sortedText(after.text))) {
          changes.push(change('text', { ...held.text }, after.text, 'loosening'));
        }
        if (held.sensitive !== after.sensitive) {
          changes.push(
            change(
              'sensitive',
              held.sensitive,
              after.sensitive,
              after.sensitive ? 'tightening' : 'loosening'
            )
          );
        }
        if (!same(held.clients, after.clients)) {
          const before = held.clients;
          const opens =
            after.clients === 'any_client' ||
            (before !== 'any_client' && after.clients.some((entry) => !before.includes(entry)));
          changes.push(
            change('clients', before, after.clients, opens ? 'loosening' : 'tightening')
          );
        }
        return json(200, {
          etag: scopeEtag(held),
          class: 'security',
          effects: ['token-content'],
          permissions: ['scopes.read', 'scopes.security'],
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
        return patchShapeOk(body) ? undefined : badRequest();
      };
      return security('scopes.update', { scopeId: id }, check, () => {
        const scope = held as FakeScope;
        const after = patched(scope, body as Record<string, unknown>);
        if (after instanceof Response) return after;
        if (
          !same(sortedText(scope.text), sortedText(after.text)) ||
          scope.sensitive !== after.sensitive ||
          !same(scope.clients, after.clients)
        ) {
          scope.text = after.text;
          scope.sensitive = after.sensitive;
          scope.clients = after.clients;
          scope.version += 1;
          scope.updatedAt = new Date().toISOString();
        }
        return json(200, scopeView(scope), { etag: scopeEtag(scope) });
      });
    }
    if (sub === undefined && method === 'DELETE') {
      const check = () => (held === undefined ? missing() : versionRefusal(headers, held));
      return security('scopes.delete', { scopeId: id }, check, () => {
        const scope = held as FakeScope;
        // Every catalog holds QAuth's own scopes: only its handler refuses one.
        if (scope.system) return unprocessable();
        scopes.splice(scopes.indexOf(scope), 1);
        return new Response(null, { status: 204 });
      });
    }
    return undefined;
  }

  return { route };
}
