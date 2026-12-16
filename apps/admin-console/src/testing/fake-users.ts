/**
 * TEST SUPPORT: a realm's accounts (#1322) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers them,
 * for the console's users screens (#681): `users.list` with its search and
 * filters, `users.get` with the account's ETag, `users.create` (which mails
 * one set-up link to the contact address, and records the mail), and the
 * writes `users.update` and `users.disable`, the security operations
 * `users.enable` and `users.delete`, and `roles.list`, whose realm roles the
 * role filter offers. It holds a few accounts per realm, with fixed dates,
 * so a screen reads the same on every run; the third realm holds none.
 *
 * The rules are the admin API's, kept to what a screen shows: If-Match is
 * required where the admin API requires it (428) and must name the account's
 * version or `*` (412); a service account's account, and an admin's, are
 * refused a switch and a deletion (409); a disablement answers no ETag. A
 * refusal names the code the API answers. Erasable TypeScript only, for
 * Node's type stripping. Never shipped.
 */

import type { AdministrationRoute } from './fake-administration.ts';

interface FakeCredential {
  readonly id: string;
  readonly type: string;
  readonly primary: boolean;
  readonly disabled: boolean;
  readonly identifier: string | null;
  readonly createdAt: string;
}

interface FakeInvitation {
  readonly address: string | null;
  readonly delivery: 'mail' | 'copy';
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly usedAt: string | null;
}

interface FakeUser {
  readonly id: string;
  readonly realmId: string;
  enabled: boolean;
  firstName: string | null;
  lastName: string | null;
  readonly serviceAccount: boolean;
  /** Whether it holds an admin grant: no admin switches or deletes it here. */
  readonly admin: boolean;
  readonly createdAt: string;
  updatedAt: string;
  readonly lastSignInAt: string | null;
  readonly credentials: FakeCredential[];
  readonly invitation: FakeInvitation | null;
  readonly attributes: {
    readonly key: string;
    readonly value: string;
    readonly source: string;
    readonly verified: boolean;
    readonly expiresAt: string | null;
  }[];
  readonly roles: string[];
  readonly recoveryCodes: { readonly issuedAt: string; readonly unused: number } | null;
  /** Raised by one with every change: the account's ETag names it. */
  version: number;
}

interface FakeRealmRole {
  readonly id: string;
  readonly realmId: string;
  readonly name: string;
  readonly client_id: string | null;
}

/** A set-up mail the fake sent: to whom, for which account. The link itself is never kept. */
export interface FakeInvitationMail {
  readonly realmId: string;
  readonly userId: string;
  readonly to: string;
}

export interface FakeUsers {
  /** The account request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
  /** The accounts of a realm, as `users.get` answers them. */
  accounts(realmId: string): readonly Record<string, unknown>[];
  /** The set-up mails sent, oldest first. */
  mails(): readonly FakeInvitationMail[];
}

export interface FakeUsersOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** The signed-in admin's account, in the operator realm: an admin's, refused a switch. */
  readonly adminSubject: string;
}

/** Grace Hopper: the operator realm's account a screen opens, with a password, a passkey and an attribute. */
export const GRACE_USER_ID = 'e1000000-0000-4000-8000-000000000001';
/** Alan Turing, disabled. */
export const ALAN_USER_ID = 'e1000000-0000-4000-8000-000000000002';
/** Katherine Johnson, invited: no credential, a set-up link waiting. */
export const KATHERINE_USER_ID = 'e1000000-0000-4000-8000-000000000003';
/** An account with a passkey alone, and no name or address. */
export const PASSKEY_USER_ID = 'e1000000-0000-4000-8000-000000000004';
/** Ci-deployer's account: a service account's. */
export const SERVICE_ACCOUNT_USER_ID = 'c3000000-0000-4000-8000-0000000000a1';
/** Acme's account. */
export const MARY_USER_ID = 'e1000000-0000-4000-8000-000000000011';
/** The operator realm's realm role `support`. */
export const SUPPORT_ROLE_ID = 'f1000000-0000-4000-8000-000000000001';

/** How long a set-up link lives: 72 hours, as the admin API sets it. */
const INVITATION_MS = 72 * 3600 * 1000;

/** An address as the fake takes one: one `@`, something on each side. */
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({ type: 'about:blank', title, status, code, traceId: 'fake-trace-0003' }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (status: number, body: unknown, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers },
  });

/** The accounts, seeded with fixed dates. */
export function createFakeUsers(options: FakeUsersOptions): FakeUsers {
  const { operatorRealmId, tenantRealmId } = options;
  const SEEDED = '2026-11-01T00:00:00.000Z';
  const person = (fields: Partial<FakeUser> & Pick<FakeUser, 'id' | 'realmId'>): FakeUser => ({
    enabled: true,
    firstName: null,
    lastName: null,
    serviceAccount: false,
    admin: false,
    createdAt: SEEDED,
    updatedAt: SEEDED,
    lastSignInAt: null,
    credentials: [],
    invitation: null,
    attributes: [],
    roles: [],
    recoveryCodes: null,
    version: 1,
    ...fields,
  });
  const users: FakeUser[] = [
    person({
      id: GRACE_USER_ID,
      realmId: operatorRealmId,
      firstName: 'Grace',
      lastName: 'Hopper',
      createdAt: '2026-11-10T08:00:00.000Z',
      updatedAt: '2026-11-10T08:00:00.000Z',
      lastSignInAt: '2026-11-20T09:30:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000001',
          type: 'password',
          primary: true,
          disabled: false,
          identifier: 'grace@example.com',
          createdAt: '2026-11-10T08:00:00.000Z',
        },
        {
          id: 'e2000000-0000-4000-8000-000000000002',
          type: 'webauthn',
          primary: false,
          disabled: false,
          identifier: null,
          createdAt: '2026-11-11T08:00:00.000Z',
        },
      ],
      attributes: [
        {
          key: 'department',
          value: 'Engineering',
          source: 'upstream:acme-sso',
          verified: true,
          expiresAt: null,
        },
      ],
      roles: [SUPPORT_ROLE_ID],
      recoveryCodes: { issuedAt: '2026-11-11T08:05:00.000Z', unused: 8 },
    }),
    person({
      id: ALAN_USER_ID,
      realmId: operatorRealmId,
      enabled: false,
      firstName: 'Alan',
      lastName: 'Turing',
      createdAt: '2026-11-05T08:00:00.000Z',
      updatedAt: '2026-11-15T08:00:00.000Z',
      lastSignInAt: '2026-11-14T17:00:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000003',
          type: 'password',
          primary: true,
          disabled: false,
          identifier: 'alan@example.com',
          createdAt: '2026-11-05T08:00:00.000Z',
        },
      ],
    }),
    person({
      id: KATHERINE_USER_ID,
      realmId: operatorRealmId,
      firstName: 'Katherine',
      lastName: 'Johnson',
      createdAt: '2026-11-12T08:00:00.000Z',
      updatedAt: '2026-11-12T08:00:00.000Z',
      invitation: {
        address: 'katherine@example.com',
        delivery: 'mail',
        createdAt: '2026-11-12T08:00:00.000Z',
        // Far ahead, so the screen says the same on every run.
        expiresAt: '2099-01-01T00:00:00.000Z',
        usedAt: null,
      },
    }),
    person({
      id: PASSKEY_USER_ID,
      realmId: operatorRealmId,
      createdAt: '2026-11-08T08:00:00.000Z',
      updatedAt: '2026-11-08T08:00:00.000Z',
      lastSignInAt: '2026-11-18T12:00:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000004',
          type: 'webauthn',
          primary: true,
          disabled: false,
          identifier: null,
          createdAt: '2026-11-08T08:00:00.000Z',
        },
      ],
    }),
    person({
      id: options.adminSubject,
      realmId: operatorRealmId,
      firstName: 'Ada',
      lastName: 'Operator',
      admin: true,
      lastSignInAt: '2026-11-21T08:00:00.000Z',
      credentials: [
        {
          id: '3f1e2d3c-4b5a-4968-8776-655443322110',
          type: 'webauthn',
          primary: true,
          disabled: false,
          identifier: null,
          createdAt: SEEDED,
        },
      ],
    }),
    person({ id: SERVICE_ACCOUNT_USER_ID, realmId: operatorRealmId, serviceAccount: true }),
    person({
      id: MARY_USER_ID,
      realmId: tenantRealmId,
      firstName: 'Mary',
      lastName: 'Jackson',
      createdAt: '2026-11-09T08:00:00.000Z',
      updatedAt: '2026-11-09T08:00:00.000Z',
      credentials: [
        {
          id: 'e2000000-0000-4000-8000-000000000011',
          type: 'password',
          primary: true,
          disabled: false,
          identifier: 'mary@acme.example',
          createdAt: '2026-11-09T08:00:00.000Z',
        },
      ],
    }),
  ];
  const roles: FakeRealmRole[] = [
    { id: SUPPORT_ROLE_ID, realmId: operatorRealmId, name: 'support', client_id: null },
    {
      id: 'f1000000-0000-4000-8000-000000000002',
      realmId: operatorRealmId,
      name: 'billing',
      client_id: null,
    },
    {
      id: 'f1000000-0000-4000-8000-000000000003',
      realmId: operatorRealmId,
      name: 'editor',
      client_id: 'docs-app',
    },
  ];
  const mails: FakeInvitationMail[] = [];

  const etagOf = (user: FakeUser) => `"user-${user.id}-${user.version}"`;

  /** The account as the list answers it. */
  function summary(user: FakeUser): Record<string, unknown> {
    return {
      id: user.id,
      enabled: user.enabled,
      firstName: user.firstName,
      lastName: user.lastName,
      serviceAccount: user.serviceAccount,
      operatorVerifiedAt: null,
      createdAt: user.createdAt,
      updatedAt: user.updatedAt,
      lastSignInAt: user.lastSignInAt,
      credentials: user.credentials,
      invitation: user.invitation,
    };
  }

  /** The account as `users.get` answers it. */
  function detail(user: FakeUser): Record<string, unknown> {
    return { ...summary(user), recoveryCodes: user.recoveryCodes, attributes: user.attributes };
  }

  /** Whether `user` matches the list's query, as the admin API filters. */
  function matches(user: FakeUser, query: URLSearchParams): boolean {
    const q = query.get('q')?.toLowerCase();
    if (q !== undefined) {
      const texts = [
        user.firstName,
        user.lastName,
        ...user.credentials.map((credential) =>
          credential.type === 'password' ? credential.identifier : null
        ),
        user.invitation?.address ?? null,
      ];
      const found =
        user.id === q || texts.some((text) => text !== null && text.toLowerCase().includes(q));
      if (!found) return false;
    }
    const enabled = query.get('enabled');
    if (enabled !== null && String(user.enabled) !== enabled) return false;
    const type = query.get('credentialType');
    if (type !== null && !user.credentials.some((credential) => credential.type === type)) {
      return false;
    }
    const role = query.get('role');
    if (role !== null && !user.roles.includes(role)) return false;
    const attribute = query.get('attribute');
    const attributeValue = query.get('attributeValue');
    if (
      attribute !== null &&
      !user.attributes.some(
        (held) =>
          held.key === attribute && (attributeValue === null || held.value === attributeValue)
      )
    ) {
      return false;
    }
    const at = (name: string) => {
      const value = query.get(name);
      return value === null ? null : Date.parse(value);
    };
    const created = Date.parse(user.createdAt);
    const createdAfter = at('createdAfter');
    const createdBefore = at('createdBefore');
    if (createdAfter !== null && created < createdAfter) return false;
    if (createdBefore !== null && created >= createdBefore) return false;
    const signedIn = user.lastSignInAt === null ? null : Date.parse(user.lastSignInAt);
    const signedInAfter = at('lastSignInAfter');
    const signedInBefore = at('lastSignInBefore');
    if (signedInAfter !== null && (signedIn === null || signedIn < signedInAfter)) return false;
    if (signedInBefore !== null && (signedIn === null || signedIn >= signedInBefore)) {
      return false;
    }
    return true;
  }

  /** Whether `If-Match` names the account as it stands: its ETag, or `*`. */
  function ifMatch(headers: Headers, user: FakeUser): Response | undefined {
    const value = headers.get('if-match');
    if (value === null) return problem(428, 'precondition_required', 'Precondition Required');
    if (value !== '*' && value !== etagOf(user)) {
      return problem(412, 'precondition_failed', 'Precondition Failed');
    }
    return undefined;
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
    const write = (operation: string, run: () => Response): AdministrationRoute => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    const security = (operation: string, userId: string, run: () => Response) => ({
      operation,
      security: true,
      params: { userId },
      title: operation === 'users.delete' ? 'Delete an account' : 'Enable an account',
      run,
    });

    if (resource === 'roles' && id === undefined && method === 'GET') {
      return write('roles.list', () =>
        json(200, {
          items: roles
            .filter((role) => role.realmId === realmId)
            .map((role) => ({
              id: role.id,
              name: role.name,
              description: null,
              client_id: role.client_id,
              version: 1,
              createdAt: SEEDED,
              updatedAt: SEEDED,
            })),
          nextCursor: null,
        })
      );
    }
    if (resource !== 'users') return undefined;
    if (id === undefined && method === 'GET') {
      return write('users.list', () => {
        const limit = Number(query.get('limit') ?? '50');
        const offset = Number(/^o:(\d+)$/.exec(query.get('cursor') ?? '')?.[1] ?? '0');
        const found = users
          .filter((user) => user.realmId === realmId && matches(user, query))
          .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
        const page = found.slice(offset, offset + limit);
        return json(200, {
          items: page.map(summary),
          nextCursor: offset + limit < found.length ? `o:${offset + limit}` : null,
        });
      });
    }
    if (id === undefined && method === 'POST') {
      return write('users.create', () => {
        const request = (body ?? {}) as Record<string, unknown>;
        const { firstName, lastName, email } = request;
        const name = (value: unknown) =>
          value === undefined || (typeof value === 'string' && value.length <= 255);
        if (!name(firstName) || !name(lastName)) {
          return problem(400, 'invalid_request', 'Bad Request');
        }
        if (email !== undefined && (typeof email !== 'string' || !EMAIL.test(email))) {
          return problem(400, 'invalid_request', 'Bad Request');
        }
        const now = new Date();
        const address = typeof email === 'string' ? email.toLowerCase() : null;
        const user: FakeUser = {
          id: crypto.randomUUID(),
          realmId,
          enabled: true,
          firstName: (firstName as string | undefined) ?? null,
          lastName: (lastName as string | undefined) ?? null,
          serviceAccount: false,
          admin: false,
          createdAt: now.toISOString(),
          updatedAt: now.toISOString(),
          lastSignInAt: null,
          credentials: [],
          invitation:
            address === null
              ? null
              : {
                  address,
                  delivery: 'mail',
                  createdAt: now.toISOString(),
                  expiresAt: new Date(now.getTime() + INVITATION_MS).toISOString(),
                  usedAt: null,
                },
          attributes: [],
          roles: [],
          recoveryCodes: null,
          version: 1,
        };
        users.push(user);
        if (address !== null) mails.push({ realmId, userId: user.id, to: address });
        return json(201, summary(user), { etag: etagOf(user) });
      });
    }
    if (id === undefined) return undefined;
    const user = users.find((candidate) => candidate.id === id && candidate.realmId === realmId);
    const missing = () => problem(404, 'not_found', 'Not Found');
    if (sub === undefined && method === 'GET') {
      return write('users.get', () =>
        user === undefined || !UUID.test(id)
          ? missing()
          : json(200, detail(user), { etag: etagOf(user) })
      );
    }
    if (sub === undefined && method === 'PATCH') {
      return write('users.update', () => {
        if (user === undefined) return missing();
        const refused = ifMatch(headers, user);
        if (refused !== undefined) return refused;
        if (user.serviceAccount) return problem(409, 'service_account', 'Conflict');
        const patch = (body ?? {}) as Record<string, unknown>;
        for (const member of ['firstName', 'lastName'] as const) {
          if (!Object.hasOwn(patch, member)) continue;
          const value = patch[member];
          if (value !== null && (typeof value !== 'string' || value.length > 255)) {
            return problem(400, 'invalid_request', 'Bad Request');
          }
          user[member] = value as string | null;
        }
        user.version += 1;
        user.updatedAt = new Date().toISOString();
        return json(200, summary(user), { etag: etagOf(user) });
      });
    }
    if (sub === 'disable' && method === 'POST') {
      return write('users.disable', () => {
        if (user === undefined) return missing();
        const refused = ifMatch(headers, user);
        if (refused !== undefined) return refused;
        if (user.serviceAccount) return problem(409, 'service_account', 'Conflict');
        if (user.admin) return problem(409, 'admin_account', 'Conflict');
        if (!user.enabled) return json(200, summary(user), { etag: etagOf(user) });
        user.enabled = false;
        user.version += 1;
        user.updatedAt = new Date().toISOString();
        // Its time is stamped when the transaction commits: no ETag, as the admin API answers.
        return json(200, summary(user));
      });
    }
    if (sub === 'enable' && method === 'POST') {
      return security('users.enable', id, () => {
        if (user === undefined) return missing();
        const refused = ifMatch(headers, user);
        if (refused !== undefined) return refused;
        if (user.serviceAccount) return problem(409, 'service_account', 'Conflict');
        if (user.admin) return problem(409, 'admin_account', 'Conflict');
        if (!user.enabled) {
          user.enabled = true;
          user.version += 1;
          user.updatedAt = new Date().toISOString();
        }
        return json(200, summary(user), { etag: etagOf(user) });
      });
    }
    if (sub === undefined && method === 'DELETE') {
      return security('users.delete', id, () => {
        if (user === undefined) return new Response(null, { status: 204 });
        const refused = ifMatch(headers, user);
        if (refused !== undefined) return refused;
        if (user.serviceAccount) return problem(409, 'service_account', 'Conflict');
        if (user.admin) return problem(409, 'admin_account', 'Conflict');
        users.splice(users.indexOf(user), 1);
        return new Response(null, { status: 204 });
      });
    }
    return undefined;
  }

  return {
    route,
    accounts: (realmId) => users.filter((user) => user.realmId === realmId).map(detail),
    mails: () => [...mails],
  };
}
