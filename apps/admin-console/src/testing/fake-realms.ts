/**
 * TEST SUPPORT: the deployment's realms (#1505) as the fake operator realm
 * (`fake-operator-realm.ts`) answers them, for the console's realm screens:
 * `realms.list`, `realms.create`, `realms.disable`, `realms.enable`,
 * `realms.delete`, `realms.hosts.*` and `realms.sandbox.*`. The seeded realms
 * have fixed dates, so a screen reads the same on every run: the operator
 * realm, Acme (which has an endpoint host) and Globex, each with its paired
 * sandbox (#707), and Umbrella, disabled and with no sandbox; or, in simple
 * mode, the operator realm alone. `unpaired` leaves the sandboxes out, for a
 * walk that creates one.
 *
 * The rules are the admin API's, kept to what a screen shows. A deletion is
 * refused before it asks an approval (the operator realm, a live realm whose
 * sandbox exists, the last realm beside the operator realm, If-Match missing
 * or naming an old version). A creation is refused only once approved: simple
 * mode, an issuer or a host that cannot be one (422, with the member at fault
 * and the admin API's own words), a name, issuer or host a realm has (409,
 * which names none).
 *
 * With `privateToSession`, a realm created in one sign-in is seen by that
 * sign-in alone, and only it can change it. The browser checks share one fake
 * realm and run in parallel, and every page lists the realms: a realm one
 * check creates must not appear on a page another one measures. QAuth has no
 * such rule. Erasable TypeScript only, for Node's type stripping. Never
 * shipped.
 */
import type { AdministrationRoute } from './fake-administration.ts';
import {
  ACME_SANDBOX_REALM_ID,
  GLOBEX_SANDBOX_REALM_ID,
} from './fake-realm-files.ts';

/** A disabled realm with no sandbox (#1505): what its page offers is on no other seeded one. */
export const DISABLED_REALM_ID = '5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8e';

interface FakeRealmHost {
  readonly host: string;
  readonly kind: 'primary' | 'endpoint';
}

/** A realm, as `realms.get` answers it, but for its policies. */
export interface FakeRealm {
  readonly id: string;
  readonly name: string;
  readonly operator: boolean;
  readonly enabled: boolean;
  readonly issuer: string;
  readonly hosts: readonly FakeRealmHost[];
  readonly sandboxOf: string | null;
  readonly sandbox: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  /** Read-only facts the sign-in screens show (#696): the RP ID is the issuer's host, which no passkey has locked yet. */
  readonly passkeyRelyingParty: {
    readonly domain: string;
    readonly lockedAt: null;
    readonly userVerification: 'required';
  };
  readonly botChallenge: {
    readonly provider: 'pow';
    readonly hostedName: null;
  };
  readonly policySchemaVersion: '1';
}

export interface FakeRealms {
  /** The realms the sign-in `session` sees, newest first. */
  seenBy(session: string): readonly FakeRealm[];
  /**
   * The realm lifecycle request `method` `rest` is, on `realmId`, or `undefined`. The realm is one
   * the caller reaches: the fake operator realm answers `404` for any other before it asks.
   */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    session: string
  ): AdministrationRoute | undefined;
}

export interface FakeRealmsOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  readonly emptyRealmId: string;
  /** The issuer of the realm the console signs in to. */
  readonly issuer: string;
  /** Whether that realm is the operator realm; `false` makes it Acme, and lists no other tenant. */
  readonly operator: boolean;
  /** Simple mode: the operator realm is the deployment's only realm. */
  readonly simpleMode: boolean;
  /** No live realm has its sandbox yet. */
  readonly unpaired: boolean;
  readonly privateToSession: boolean;
  /** The realm's version, as its ETag names it, and a change of it. */
  readonly etagOf: (realmId: string) => string;
  readonly raiseVersion: (realmId: string) => void;
}

/** What the approval page calls each security operation on a realm. */
const TITLES: Readonly<Record<string, string>> = {
  'realms.create': 'Create a realm',
  'realms.sandbox.create': "Create a live realm's sandbox realm",
  'realms.delete': 'Delete a realm',
};

/** The approval page's title of a realm lifecycle operation, or `undefined`. */
export function realmsTitleOf(operation: string): string | undefined {
  return Object.hasOwn(TITLES, operation) ? TITLES[operation] : undefined;
}

/** When a seeded realm was created: on `day` of November. */
const seededOn = (day: number) => `2026-11-0${day}T00:00:00.000Z`;

const problem = (
  status: number,
  code: string,
  title: string,
  more: Record<string, unknown> = {}
): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-1505',
      ...more,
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
const conflict = (detail: string) =>
  problem(409, 'conflict', 'Conflict', { detail });
/** A taken name, issuer or host: the admin API names none of the three. */
const taken = () => problem(409, 'already_exists', 'Already exists');
const unprocessable = (pointer: string, message: string) =>
  problem(422, 'unprocessable_content', 'Unprocessable Content', {
    errors: [{ pointer, message }],
  });

/** `value` as a realm's host: lower case and without its port, or why it is none, in the admin API's words. */
function hostOf(
  value: string
): { readonly host: string } | { readonly fault: string } {
  if (value.includes('*')) {
    return { fault: 'Realm host is a wildcard; a realm owns exact hosts only' };
  }
  if (/[\s/\\?#@]/.test(value) || !URL.canParse(`https://${value}`)) {
    return { fault: 'Realm host is not a bare host' };
  }
  return { host: new URL(`https://${value}`).hostname };
}

/** The issuer host of `issuer`, or why it is no issuer, in the admin API's words. */
function issuerHostOf(
  issuer: string
): { readonly host: string } | { readonly fault: string } {
  if (!URL.canParse(issuer)) return { fault: 'is not a URL' };
  const host = hostOf(
    issuer.replace(/^[a-z]+:\/\//i, '').replace(/[/?#].*$/, '')
  );
  if ('fault' in host) return host;
  const url = new URL(issuer);
  if (url.pathname !== '/')
    return { fault: 'has a path: a realm issuer is an origin' };
  if (issuer.endsWith('/'))
    return { fault: 'Realm issuer must not end with a slash' };
  if (url.protocol !== 'https:') {
    return {
      fault: 'Realm issuer must use https; plain http is for localhost only',
    };
  }
  return host;
}

/** Create the deployment's realms. */
export function createFakeRealms(options: FakeRealmsOptions): FakeRealms {
  const { operatorRealmId, tenantRealmId, emptyRealmId, issuer, operator } =
    options;

  function realm(
    id: string,
    name: string,
    realmIssuer: string,
    createdAt: string,
    more: Partial<FakeRealm> = {}
  ): FakeRealm {
    const { hostname } = new URL(realmIssuer);
    return {
      id,
      name,
      operator: id === operatorRealmId,
      enabled: true,
      issuer: realmIssuer,
      sandboxOf: null,
      sandbox: null,
      createdAt,
      updatedAt: createdAt,
      passkeyRelyingParty: {
        domain: hostname,
        lockedAt: null,
        userVerification: 'required',
      },
      botChallenge: { provider: 'pow', hostedName: null },
      policySchemaVersion: '1',
      ...more,
      hosts: [{ host: hostname, kind: 'primary' }, ...(more.hosts ?? [])],
    };
  }

  const seeded: FakeRealm[] = [
    realm(
      operatorRealmId,
      'Operator',
      operator ? issuer : 'https://operator.example',
      seededOn(6)
    ),
    ...(options.simpleMode
      ? []
      : [
          realm(
            tenantRealmId,
            'Acme',
            operator ? 'https://acme.example' : issuer,
            seededOn(1),
            {
              sandbox: ACME_SANDBOX_REALM_ID,
              hosts: [{ host: 'auth.acme.internal', kind: 'endpoint' }],
            }
          ),
        ]),
    ...(options.simpleMode || !operator
      ? []
      : [
          // A realm with no account yet (#681): the users page's empty state.
          realm(emptyRealmId, 'Globex', 'https://globex.example', seededOn(2), {
            sandbox: GLOBEX_SANDBOX_REALM_ID,
          }),
          // The paired sandboxes of Acme and Globex (#707): the Sandbox/Live switch and the
          // promotion read them.
          realm(
            ACME_SANDBOX_REALM_ID,
            'Acme sandbox',
            'https://acme-sandbox.example',
            seededOn(3),
            {
              sandboxOf: tenantRealmId,
            }
          ),
          realm(
            GLOBEX_SANDBOX_REALM_ID,
            'Globex sandbox',
            'https://globex-sandbox.example',
            seededOn(4),
            {
              sandboxOf: emptyRealmId,
            }
          ),
          realm(
            DISABLED_REALM_ID,
            'Umbrella',
            'https://umbrella.example',
            seededOn(5),
            {
              enabled: false,
            }
          ),
        ]),
  ];
  const realms = new Map<string, FakeRealm>(
    (options.unpaired
      ? seeded
          .filter((entry) => entry.sandboxOf === null)
          .map((entry) => ({ ...entry, sandbox: null }))
      : seeded
    ).map((entry) => [entry.id, entry])
  );
  /** The sign-in that created each realm, when a realm is its creator's alone. */
  const creators = new Map<string, string>();

  const seen = (realmId: string, session: string): boolean => {
    const creator = creators.get(realmId);
    return creator === undefined || creator === session;
  };
  // Newest first, as `realms.list` answers.
  const seenBy = (session: string): readonly FakeRealm[] =>
    [...realms.values()]
      .filter((entry) => seen(entry.id, session))
      .sort(
        (a, b) =>
          b.createdAt.localeCompare(a.createdAt) || b.id.localeCompare(a.id)
      );

  function change(realmId: string, fields: Partial<FakeRealm>): void {
    const held = realms.get(realmId);
    if (held === undefined) return;
    realms.set(realmId, {
      ...held,
      ...fields,
      updatedAt: new Date().toISOString(),
    });
    options.raiseVersion(realmId);
  }

  const answer = (
    realmId: string,
    status = 200,
    more: Record<string, unknown> = {}
  ): Response =>
    json(
      status,
      { ...realms.get(realmId), ...more },
      { etag: options.etagOf(realmId) }
    );

  /** The name and the issuer a creation's body holds, or `undefined`. */
  function creationOf(
    body: unknown
  ): { readonly name: string; readonly issuer: string } | undefined {
    if (typeof body !== 'object' || body === null) return undefined;
    const { name, issuer: wanted, ...others } = body as Record<string, unknown>;
    if (Object.keys(others).length > 0) return undefined;
    if (typeof name !== 'string' || name === '' || name.length > 255)
      return undefined;
    if (typeof wanted !== 'string' || wanted === '' || wanted.length > 2048)
      return undefined;
    return { name, issuer: wanted };
  }

  /** Create a realm from a creation's body, the sandbox of `liveId` when it names one. */
  function created(
    body: unknown,
    session: string,
    liveId: string | null
  ): Response {
    const wanted = creationOf(body);
    if (wanted === undefined) return badRequest();
    const host = issuerHostOf(wanted.issuer);
    if ('fault' in host) return unprocessable('/issuer', host.fault);
    if (/^\[|^[\d.]+$/.test(host.host)) {
      return unprocessable(
        '/issuer',
        'Realm host is an IP address; a primary host must be a name, because a passkey RP ID cannot be one'
      );
    }
    const others = seenBy(session);
    if (
      others.some(
        (entry) =>
          entry.name === wanted.name ||
          entry.issuer === wanted.issuer ||
          entry.hosts.some((held) => held.host === host.host)
      )
    ) {
      return taken();
    }
    const now = new Date().toISOString();
    const next = realm(crypto.randomUUID(), wanted.name, wanted.issuer, now, {
      sandboxOf: liveId,
    });
    realms.set(next.id, next);
    if (options.privateToSession) creators.set(next.id, session);
    if (liveId !== null) change(liveId, { sandbox: next.id });
    return answer(next.id, 201, {
      notices: [
        `The issuer host ${host.host} is permanent: it cannot be changed after the realm is created.`,
        `Point the DNS of ${host.host} at this deployment and serve TLS for it: QAuth sets up neither.`,
      ],
    });
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    session: string
  ): AdministrationRoute | undefined {
    const held = realms.get(realmId);
    if (held === undefined) return undefined;
    const [resource, id, ...others] = rest;
    const operation = (
      name: string,
      security: boolean,
      run: () => Response,
      more: {
        params?: Record<string, string>;
        check?: () => Response | undefined;
      } = {}
    ): AdministrationRoute => ({
      operation: name,
      security,
      params: more.params ?? {},
      title: realmsTitleOf(name) ?? name,
      run,
      ...(more.check === undefined ? {} : { check: more.check }),
    });

    if (resource === 'realms' && id === undefined && method === 'POST') {
      return operation(
        'realms.create',
        true,
        () => {
          if (!held.operator) return missing();
          if (options.simpleMode) {
            return conflict(
              'The default realm is still the operator realm: split it first.'
            );
          }
          return created(body, session, null);
        },
        {
          check: () =>
            creationOf(body) === undefined ? badRequest() : undefined,
        }
      );
    }
    if ((resource === undefined || resource === '') && method === 'DELETE') {
      const refusal = () => {
        if (held.operator) return conflict('The realm is the operator realm.');
        if (held.sandbox !== null)
          return conflict('The realm has a sandbox: delete it first.');
        if (seenBy(session).filter((entry) => !entry.operator).length === 1) {
          return conflict(
            'The realm is the only realm beside the operator realm.'
          );
        }
        const ifMatch = headers.get('if-match');
        if (ifMatch === null)
          return problem(428, 'precondition_required', 'Precondition Required');
        return ifMatch === '*' || ifMatch === options.etagOf(realmId)
          ? undefined
          : problem(412, 'precondition_failed', 'Precondition Failed');
      };
      return operation(
        'realms.delete',
        true,
        () => {
          const refused = refusal();
          if (refused !== undefined) return refused;
          realms.delete(realmId);
          creators.delete(realmId);
          if (held.sandboxOf !== null)
            change(held.sandboxOf, { sandbox: null });
          return new Response(null, { status: 204 });
        },
        { check: refusal }
      );
    }
    if (
      (resource === 'disable' || resource === 'enable') &&
      id === undefined &&
      method === 'POST'
    ) {
      return operation(`realms.${resource}`, false, () => {
        if (resource === 'disable' && held.operator) {
          return conflict('The realm is the operator realm.');
        }
        change(realmId, { enabled: resource === 'enable' });
        return answer(realmId);
      });
    }
    if (resource === 'hosts' && id === undefined && method === 'POST') {
      return operation('realms.hosts.add', false, () => {
        const wanted = (body as { readonly host?: unknown } | null | undefined)
          ?.host;
        if (typeof wanted !== 'string' || wanted === '' || wanted.length > 253)
          return badRequest();
        const host = hostOf(wanted);
        if ('fault' in host) return unprocessable('/host', host.fault);
        if (
          seenBy(session).some((entry) =>
            entry.hosts.some((other) => other.host === host.host)
          )
        ) {
          return taken();
        }
        change(realmId, {
          hosts: [...held.hosts, { host: host.host, kind: 'endpoint' }],
        });
        return json(201, {
          host: host.host,
          kind: 'endpoint',
          createdAt: new Date().toISOString(),
        });
      });
    }
    if (
      resource === 'hosts' &&
      id !== undefined &&
      others.length === 0 &&
      method === 'DELETE'
    ) {
      const host = decodeURIComponent(id);
      return operation('realms.hosts.remove', false, () => {
        const entry = held.hosts.find((candidate) => candidate.host === host);
        if (entry === undefined) return missing();
        if (entry.kind === 'primary')
          return conflict('The host is the issuer host.');
        change(realmId, {
          hosts: held.hosts.filter((candidate) => candidate !== entry),
        });
        return new Response(null, { status: 204 });
      });
    }
    if (resource === 'sandbox' && id === undefined && method === 'GET') {
      return operation('realms.sandbox.get', false, () => {
        const live =
          held.sandboxOf === null ? held : realms.get(held.sandboxOf);
        const sandbox =
          live?.sandbox == null ? undefined : realms.get(live.sandbox);
        const paired = (entry: FakeRealm) => ({
          id: entry.id,
          name: entry.name,
          issuer: entry.issuer,
          enabled: entry.enabled,
        });
        return live === undefined
          ? missing()
          : json(200, {
              live: paired(live),
              sandbox: sandbox === undefined ? null : paired(sandbox),
            });
      });
    }
    if (resource === 'sandbox' && id === undefined && method === 'POST') {
      return operation(
        'realms.sandbox.create',
        true,
        () => {
          if (
            held.operator ||
            held.sandboxOf !== null ||
            held.sandbox !== null
          ) {
            return conflict('The realm takes no sandbox.');
          }
          return created(body, session, realmId);
        },
        {
          check: () =>
            creationOf(body) === undefined ? badRequest() : undefined,
        }
      );
    }
    return undefined;
  }

  return { seenBy, route };
}
