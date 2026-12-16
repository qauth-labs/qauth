/**
 * TEST SUPPORT: the administration of admins (#1320) as the fake operator
 * realm (`fake-operator-realm.ts`) answers it, for the console's
 * administration screens (#679): `admins.*`, `adminGrants.*`,
 * `adminRoles.*`, `serviceAccounts.*`, and the operator realm's
 * `admin.workloadIssuers` policy with its preview and its update. It holds a
 * few accounts, roles and service accounts per realm, with fixed dates, so a
 * screen reads the same on every run.
 *
 * {@link FakeAdministration.route} names the operation a request is, and
 * whether it is a security operation: the fake realm then runs it only with
 * an approved approval, as it does `clients.create`. The rules are the admin
 * API's, kept to what a screen shows: a refusal names the code the API
 * answers. Erasable TypeScript only, for Node's type stripping. Never shipped.
 */

/** A role, as a grant names it. */
type FakeRoleReference = { readonly builtIn: string } | { readonly customRoleId: string };

interface FakeGrant {
  readonly id: string;
  readonly role: FakeRoleReference;
  readonly targetRealmId: string | null;
  readonly createdAt: string;
}

interface FakeAccount {
  readonly id: string;
  readonly realmId: string;
  readonly kind: 'person' | 'service_account';
  enabled: boolean;
  readonly createdAt: string;
  readonly credentials: { readonly id: string; readonly type: string }[];
  grants: FakeGrant[];
  /** From when it approves, set as the admin API sets it; `null` when it approves nothing. */
  approvesFrom: string | null;
}

interface FakeRole {
  readonly id: string;
  readonly realmId: string;
  readonly name: string;
  permissions: string[];
  disabled: boolean;
  readonly createdAt: string;
  updatedAt: string;
}

interface FakeServiceAccount {
  readonly id: string;
  readonly realmId: string;
  readonly name: string;
  readonly userId: string;
  readonly client_id: string;
  enabled: boolean;
  readonly createdAt: string;
}

/** One request of the administration, as the fake realm runs it. */
export interface AdministrationRoute {
  /** The admin API operation, such as `admins.create`. */
  readonly operation: string;
  /** Whether it runs only with an approved approval. */
  readonly security: boolean;
  /** Its path parameters other than the realm, which an approval of it names. */
  readonly params: Readonly<Record<string, string>>;
  /** What its approval page calls it. */
  readonly title: string;
  /** Run it: the admin API's answer. */
  run(): Response;
}

export interface FakeAdministration {
  /** The administration request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers
  ): AdministrationRoute | undefined;
  /** The realm's policies, as `realms.get` answers them. */
  policiesOf(realmId: string): Record<string, unknown>;
  /** The realm's ETag, which a policy update names in `If-Match`. */
  etagOf(realmId: string): string;
  /** The admin accounts of a realm, as the admin API holds them. */
  accounts(realmId: string): readonly unknown[];
  /** What an approval page calls `operation`, or `undefined` for one of no administration. */
  titleOf(operation: string): string | undefined;
}

export interface FakeAdministrationOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** The signed-in admin's account, in the operator realm. */
  readonly adminSubject: string;
  /** The realm's issuer, which an enrolment link is under. */
  readonly issuer: string;
}

/** The built-in roles, and whether each lets its holder approve (`approvals.approve`). */
const BUILT_IN_ROLES: Readonly<Record<string, boolean>> = {
  viewer: false,
  editor: false,
  'security-admin': true,
  'account-closer': false,
};

/** The permission that lets an admin approve another's request. */
const APPROVE_PERMISSION = 'approvals.approve';

/** The two-admin rule's wait before a new or changed admin approves: 7 days. */
const APPROVAL_WAIT_MS = 7 * 24 * 60 * 60 * 1000;

/** A custom role or service account name, as the admin API takes it. */
const NAME_PATTERN = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;

/** The JWK members a public key never has. */
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv'];

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({ type: 'about:blank', title, status, code, traceId: 'fake-trace-0002' }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (status: number, body: unknown, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

/** The approval page's title of each operation. */
const TITLES: Readonly<Record<string, string>> = {
  'admins.create': 'Add an admin',
  'admins.delete': 'Delete an admin account',
  'adminGrants.create': 'Grant an admin role',
  'adminGrants.delete': 'Remove an admin role',
  'adminRoles.create': 'Create an admin role',
  'adminRoles.update': 'Change an admin role',
  'adminRoles.delete': 'Delete an admin role',
  'serviceAccounts.create': 'Create a service account',
  'serviceAccounts.delete': 'Delete a service account',
  'serviceAccounts.disable': 'Disable a service account',
  'serviceAccounts.enable': 'Enable a service account',
  'realms.policies.update': 'Change the realm policies',
};

/** The administration's state, seeded with fixed dates. */
export function createFakeAdministration(options: FakeAdministrationOptions): FakeAdministration {
  const { operatorRealmId, tenantRealmId, adminSubject, issuer } = options;
  const SEEDED = '2026-11-01T00:00:00.000Z';
  const accounts: FakeAccount[] = [
    {
      id: adminSubject,
      realmId: operatorRealmId,
      kind: 'person',
      enabled: true,
      createdAt: SEEDED,
      credentials: [{ id: '3f1e2d3c-4b5a-4968-8776-655443322110', type: 'passkey' }],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000001',
          role: { builtIn: 'security-admin' },
          targetRealmId: null,
          createdAt: SEEDED,
        },
      ],
      approvesFrom: '2026-11-08T00:00:00.000Z',
    },
    {
      id: '6c7d8e9f-0a1b-4c2d-8e3f-4a5b6c7d8e9f',
      realmId: operatorRealmId,
      kind: 'person',
      enabled: true,
      createdAt: SEEDED,
      credentials: [{ id: '4a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d', type: 'passkey' }],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000002',
          role: { builtIn: 'security-admin' },
          targetRealmId: operatorRealmId,
          createdAt: '2029-12-25T09:00:00.000Z',
        },
      ],
      // Granted a week before: it approves once the week is over.
      approvesFrom: '2030-01-01T09:00:00.000Z',
    },
    {
      id: '8e9f0a1b-2c3d-4e4f-8a5b-6c7d8e9f0a1b',
      realmId: operatorRealmId,
      kind: 'person',
      enabled: true,
      createdAt: SEEDED,
      credentials: [],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000003',
          role: { customRoleId: 'b2000000-0000-4000-8000-000000000001' },
          targetRealmId: operatorRealmId,
          createdAt: SEEDED,
        },
      ],
      approvesFrom: null,
    },
    {
      id: '9f0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c',
      realmId: tenantRealmId,
      kind: 'person',
      enabled: true,
      createdAt: SEEDED,
      credentials: [{ id: '5b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e', type: 'passkey' }],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000004',
          role: { builtIn: 'viewer' },
          targetRealmId: tenantRealmId,
          createdAt: SEEDED,
        },
      ],
      approvesFrom: null,
    },
    {
      id: 'c3000000-0000-4000-8000-0000000000a1',
      realmId: operatorRealmId,
      kind: 'service_account',
      enabled: true,
      createdAt: SEEDED,
      credentials: [],
      grants: [
        {
          id: 'a1000000-0000-4000-8000-000000000005',
          role: { builtIn: 'editor' },
          targetRealmId: tenantRealmId,
          createdAt: SEEDED,
        },
      ],
      approvesFrom: null,
    },
  ];
  const roles: FakeRole[] = [
    {
      id: 'b2000000-0000-4000-8000-000000000001',
      realmId: operatorRealmId,
      name: 'auditor',
      permissions: ['realms.read', 'admins.read', 'events.read', 'approvals.read'],
      disabled: false,
      createdAt: SEEDED,
      updatedAt: SEEDED,
    },
    {
      id: 'b2000000-0000-4000-8000-000000000002',
      realmId: operatorRealmId,
      name: 'user-support',
      permissions: ['users.read', 'users.write'],
      disabled: true,
      createdAt: SEEDED,
      updatedAt: SEEDED,
    },
  ];
  const serviceAccounts: FakeServiceAccount[] = [
    {
      id: 'd4000000-0000-4000-8000-000000000001',
      realmId: operatorRealmId,
      name: 'ci-deployer',
      userId: 'c3000000-0000-4000-8000-0000000000a1',
      client_id: 'ci-deployer',
      enabled: true,
      createdAt: SEEDED,
    },
  ];
  const workloadIssuers = new Map<string, unknown[]>([
    [
      operatorRealmId,
      [
        {
          issuer: 'https://token.actions.githubusercontent.com',
          audience: 'qauth-admin',
          subject: 'repo:acme/infra:ref:refs/heads/main',
          serviceAccount: 'ci-deployer',
        },
      ],
    ],
    [tenantRealmId, []],
  ]);
  const etags = new Map<string, number>();

  const etagOf = (realmId: string): string => `"realm-${realmId}-${etags.get(realmId) ?? 0}"`;

  /** Whether the role a grant names lets its holder approve. */
  function approves(role: FakeRoleReference): boolean {
    if ('builtIn' in role) return BUILT_IN_ROLES[role.builtIn] === true;
    const custom = roles.find((candidate) => candidate.id === role.customRoleId);
    return (
      custom !== undefined && !custom.disabled && custom.permissions.includes(APPROVE_PERMISSION)
    );
  }

  /** A grant's role as the admin API represents it: a custom role with its name and state. */
  function roleRepresentation(role: FakeRoleReference): Record<string, unknown> {
    if ('builtIn' in role) return { builtIn: role.builtIn };
    const custom = roles.find((candidate) => candidate.id === role.customRoleId);
    return {
      customRoleId: role.customRoleId,
      name: custom?.name ?? null,
      disabled: custom?.disabled ?? false,
    };
  }

  /** The account as the admin API represents it. */
  function representation(account: FakeAccount): Record<string, unknown> {
    return {
      id: account.id,
      realmId: account.realmId,
      kind: account.kind,
      enabled: account.enabled,
      createdAt: account.createdAt,
      credentials: account.credentials,
      grants: account.grants.map((grant) => ({
        id: grant.id,
        role: roleRepresentation(grant.role),
        targetRealmId: grant.targetRealmId,
        createdAt: grant.createdAt,
      })),
      approvesFrom: account.approvesFrom,
    };
  }

  /** The role a request names, checked as the admin API does: `undefined` when it is refused. */
  function roleOf(realmId: string, body: Record<string, unknown>): FakeRoleReference | undefined {
    const role = body['role'] as Record<string, unknown> | undefined;
    if (role === undefined || role === null) return undefined;
    if (typeof role['builtIn'] === 'string' && Object.hasOwn(BUILT_IN_ROLES, role['builtIn'])) {
      return { builtIn: role['builtIn'] };
    }
    const custom = roles.find((candidate) => candidate.id === role['customRoleId']);
    if (custom === undefined || custom.realmId !== realmId) return undefined;
    return { customRoleId: custom.id };
  }

  /** The grant a request asks for, or a refusal. */
  function grantOf(realmId: string, body: unknown): FakeGrant | Response {
    if (typeof body !== 'object' || body === null)
      return problem(400, 'invalid_request', 'Bad Request');
    const request = body as Record<string, unknown>;
    const role = roleOf(realmId, request);
    if (role === undefined) return problem(422, 'unknown_role', 'Unprocessable Content');
    const everyRealm = request['everyRealm'] === true;
    const target =
      typeof request['targetRealmId'] === 'string' ? request['targetRealmId'] : realmId;
    if (everyRealm && (realmId !== operatorRealmId || !('builtIn' in role))) {
      return problem(422, 'grant_target_refused', 'Unprocessable Content');
    }
    if (!everyRealm && realmId !== operatorRealmId && target !== realmId) {
      return problem(422, 'grant_target_refused', 'Unprocessable Content');
    }
    return {
      id: crypto.randomUUID(),
      role,
      targetRealmId: everyRealm ? null : target,
      createdAt: new Date().toISOString(),
    };
  }

  function listed<T>(items: readonly T[]): Response {
    return json(200, { items, nextCursor: null });
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers
  ): AdministrationRoute | undefined {
    const [resource, id, sub, subId] = rest;
    const security = (operation: string, params: Record<string, string>, run: () => Response) => ({
      operation,
      security: true,
      params,
      title: TITLES[operation] ?? operation,
      run,
    });
    const read = (operation: string, run: () => Response) => ({
      operation,
      security: false,
      params: {},
      title: operation,
      run,
    });
    const operatorOnly = () => problem(404, 'not_found', 'Not Found');

    if (resource === 'admins' && id === undefined && method === 'GET') {
      return read('admins.list', () =>
        listed(
          accounts
            .filter((account) => account.realmId === realmId && account.grants.length > 0)
            .map(representation)
        )
      );
    }
    if (resource === 'admins' && id === undefined && method === 'POST') {
      return security('admins.create', {}, () => {
        const grant = grantOf(realmId, body);
        if (grant instanceof Response) return grant;
        const minutes = (body as { expiresInMinutes?: number }).expiresInMinutes ?? 60;
        const now = Date.now();
        const account: FakeAccount = {
          id: crypto.randomUUID(),
          realmId,
          kind: 'person',
          enabled: true,
          createdAt: new Date(now).toISOString(),
          credentials: [],
          grants: [grant],
          approvesFrom: approves(grant.role)
            ? new Date(now + APPROVAL_WAIT_MS).toISOString()
            : null,
        };
        accounts.push(account);
        return json(201, {
          admin: representation(account),
          enrolment: {
            url: `${issuer}/enrol#token=fake-enrolment-${account.id}`,
            expiresAt: new Date(now + minutes * 60_000).toISOString(),
          },
        });
      });
    }
    if (resource === 'admins' && id !== undefined && sub === undefined && method === 'DELETE') {
      return security('admins.delete', { accountId: id }, () => {
        const index = accounts.findIndex(
          (account) => account.id === id && account.realmId === realmId
        );
        if (index === -1) return new Response(null, { status: 204 });
        const account = accounts[index] as FakeAccount;
        if (account.grants.length > 0 || account.kind === 'service_account') {
          return problem(409, 'admin_has_grants', 'Conflict');
        }
        accounts.splice(index, 1);
        return new Response(null, { status: 204 });
      });
    }
    if (resource === 'admins' && id !== undefined && sub === 'grants') {
      const account = accounts.find(
        (candidate) => candidate.id === id && candidate.realmId === realmId
      );
      if (subId === undefined && method === 'POST') {
        return security('adminGrants.create', { accountId: id }, () => {
          if (account === undefined) return problem(404, 'not_found', 'Not Found');
          const grant = grantOf(realmId, body);
          if (grant instanceof Response) return grant;
          if (
            account.grants.some(
              (held) =>
                JSON.stringify(held.role) === JSON.stringify(grant.role) &&
                held.targetRealmId === grant.targetRealmId
            )
          ) {
            return problem(409, 'grant_exists', 'Conflict');
          }
          account.grants.push(grant);
          if (account.kind === 'person' && approves(grant.role)) {
            account.approvesFrom = new Date(Date.now() + APPROVAL_WAIT_MS).toISOString();
          }
          return json(201, representation(account));
        });
      }
      if (subId !== undefined && method === 'DELETE') {
        return security('adminGrants.delete', { accountId: id, grantId: subId }, () => {
          if (account !== undefined) {
            account.grants = account.grants.filter((grant) => grant.id !== subId);
            if (!account.grants.some((grant) => approves(grant.role))) account.approvesFrom = null;
          }
          return new Response(null, { status: 204 });
        });
      }
    }
    if (resource === 'admin-roles') {
      if (id === undefined && method === 'GET') {
        return read('adminRoles.list', () =>
          listed(
            roles
              .filter((role) => role.realmId === realmId)
              .map(({ realmId: _realm, ...role }) => role)
          )
        );
      }
      if (id === undefined && method === 'POST') {
        return security('adminRoles.create', {}, () => {
          const { name, permissions } = (body ?? {}) as { name?: unknown; permissions?: unknown };
          if (typeof name !== 'string' || !NAME_PATTERN.test(name) || !Array.isArray(permissions)) {
            return problem(400, 'invalid_request', 'Bad Request');
          }
          if (roles.some((role) => role.realmId === realmId && role.name === name)) {
            return problem(409, 'role_exists', 'Conflict');
          }
          const now = new Date().toISOString();
          const role: FakeRole = {
            id: crypto.randomUUID(),
            realmId,
            name,
            permissions: permissions as string[],
            disabled: false,
            createdAt: now,
            updatedAt: now,
          };
          roles.push(role);
          const { realmId: _realm, ...shown } = role;
          return json(201, shown, { etag: `"role-${role.id}-${role.updatedAt}"` });
        });
      }
      const role = roles.find((candidate) => candidate.id === id && candidate.realmId === realmId);
      if (id !== undefined && method === 'PATCH') {
        return security('adminRoles.update', { roleId: id }, () => {
          if (role === undefined) return problem(404, 'not_found', 'Not Found');
          const patch = (body ?? {}) as { permissions?: string[]; disabled?: boolean };
          if (patch.permissions !== undefined) role.permissions = [...patch.permissions];
          if (patch.disabled !== undefined) role.disabled = patch.disabled;
          role.updatedAt = new Date().toISOString();
          const { realmId: _realm, ...shown } = role;
          return json(200, shown);
        });
      }
      if (id !== undefined && method === 'DELETE') {
        return security('adminRoles.delete', { roleId: id }, () => {
          if (role === undefined) return new Response(null, { status: 204 });
          const granted = accounts.some((account) =>
            account.grants.some(
              (grant) => 'customRoleId' in grant.role && grant.role.customRoleId === role.id
            )
          );
          if (granted) return problem(409, 'role_in_use', 'Conflict');
          roles.splice(roles.indexOf(role), 1);
          return new Response(null, { status: 204 });
        });
      }
    }
    if (resource === 'service-accounts') {
      if (id === undefined && method === 'GET') {
        return read('serviceAccounts.list', () =>
          realmId !== operatorRealmId
            ? operatorOnly()
            : listed(
                serviceAccounts
                  .filter((account) => account.realmId === realmId)
                  .map(({ realmId: _realm, ...account }) => account)
              )
        );
      }
      if (id === undefined && method === 'POST') {
        return security('serviceAccounts.create', {}, () => {
          if (realmId !== operatorRealmId) return operatorOnly();
          const request = (body ?? {}) as Record<string, unknown>;
          const { name, client_id: clientId, jwks, jwksUri } = request;
          if (
            typeof name !== 'string' ||
            !NAME_PATTERN.test(name) ||
            typeof clientId !== 'string'
          ) {
            return problem(400, 'invalid_request', 'Bad Request');
          }
          if ((jwks === undefined) === (jwksUri === undefined)) {
            return problem(400, 'invalid_request', 'Bad Request');
          }
          const keys = (jwks as { keys?: unknown } | undefined)?.keys;
          if (
            jwks !== undefined &&
            (!Array.isArray(keys) ||
              keys.some(
                (key) =>
                  typeof key !== 'object' ||
                  key === null ||
                  PRIVATE_MEMBERS.some((member) => Object.hasOwn(key, member))
              ))
          ) {
            return problem(400, 'invalid_jwks', 'Bad Request');
          }
          if (
            serviceAccounts.some(
              (account) => account.name === name || account.client_id === clientId
            )
          ) {
            return problem(409, 'service_account_exists', 'Conflict');
          }
          const now = new Date().toISOString();
          const account: FakeServiceAccount = {
            id: crypto.randomUUID(),
            realmId,
            name,
            userId: crypto.randomUUID(),
            client_id: clientId,
            enabled: true,
            createdAt: now,
          };
          serviceAccounts.push(account);
          accounts.push({
            id: account.userId,
            realmId,
            kind: 'service_account',
            enabled: true,
            createdAt: now,
            credentials: [],
            grants: [],
            approvesFrom: null,
          });
          const { realmId: _realm, ...shown } = account;
          return json(201, shown);
        });
      }
      const account = serviceAccounts.find(
        (candidate) => candidate.id === id && candidate.realmId === realmId
      );
      if (id !== undefined && sub === undefined && method === 'DELETE') {
        return security('serviceAccounts.delete', { serviceAccountId: id }, () => {
          if (account === undefined) return new Response(null, { status: 204 });
          serviceAccounts.splice(serviceAccounts.indexOf(account), 1);
          const index = accounts.findIndex((candidate) => candidate.id === account.userId);
          if (index !== -1) accounts.splice(index, 1);
          return new Response(null, { status: 204 });
        });
      }
      if (id !== undefined && (sub === 'disable' || sub === 'enable') && method === 'POST') {
        const operation = sub === 'disable' ? 'serviceAccounts.disable' : 'serviceAccounts.enable';
        return security(operation, { serviceAccountId: id }, () => {
          if (account === undefined) return problem(404, 'not_found', 'Not Found');
          account.enabled = sub === 'enable';
          const held = accounts.find((candidate) => candidate.id === account.userId);
          if (held !== undefined) held.enabled = account.enabled;
          const { realmId: _realm, ...shown } = account;
          return json(200, shown);
        });
      }
    }
    if (resource === 'policies') {
      const patch = ((body ?? {}) as { admin?: { workloadIssuers?: unknown[] } }).admin;
      const before = workloadIssuers.get(realmId) ?? [];
      const after = patch?.workloadIssuers;
      if (id === 'preview' && method === 'POST') {
        return read('realms.policies.preview', () => {
          const changed = after !== undefined && JSON.stringify(after) !== JSON.stringify(before);
          return json(200, {
            etag: etagOf(realmId),
            class: changed ? 'security' : 'write',
            effects: changed ? ['administration'] : [],
            permissions: changed ? ['realms.policies.security'] : ['realms.policies.write'],
            scopes: changed ? ['qauth:admin:security'] : ['qauth:admin:write'],
            approvalRequired: changed,
            twoAdmin: changed ? 'recommended' : null,
            eligibleApprovers: changed ? 1 : null,
            changes: changed
              ? [
                  {
                    path: 'admin.workloadIssuers',
                    before,
                    after,
                    direction:
                      (after as unknown[]).length < before.length ? 'tightening' : 'loosening',
                    class: 'security',
                    effects: ['administration'],
                    secret: false,
                  },
                ]
              : [],
          });
        });
      }
      if (id === undefined && method === 'PATCH') {
        return security('realms.policies.update', {}, () => {
          const ifMatch = headers.get('if-match');
          if (ifMatch !== '*' && ifMatch !== etagOf(realmId)) {
            return problem(412, 'precondition_failed', 'Precondition Failed');
          }
          if (after !== undefined) workloadIssuers.set(realmId, [...after]);
          etags.set(realmId, (etags.get(realmId) ?? 0) + 1);
          return json(
            200,
            { id: realmId, policies: policiesOf(realmId) },
            { etag: etagOf(realmId) }
          );
        });
      }
    }
    return undefined;
  }

  function policiesOf(realmId: string): Record<string, unknown> {
    return {
      admin: {
        twoAdminMandatoryOperations: [],
        workloadIssuers: [...(workloadIssuers.get(realmId) ?? [])],
      },
    };
  }

  return {
    route,
    policiesOf,
    etagOf,
    accounts: (realmId) =>
      accounts.filter((account) => account.realmId === realmId).map(representation),
    titleOf: (operation) => (Object.hasOwn(TITLES, operation) ? TITLES[operation] : undefined),
  };
}
