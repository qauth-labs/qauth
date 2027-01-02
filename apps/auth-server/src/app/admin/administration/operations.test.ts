import { ForbiddenError, NotFoundError } from '@qauth-labs/shared-errors';
import { describe, expect, it } from 'vitest';

import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import { BUILT_IN_ROLES } from '../../helpers/admin-roles';
import { AdministrationConflictError } from '../../helpers/administration-errors';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import {
  ADMINISTRATION_OPERATION_DEFINITIONS,
  ADMINISTRATION_OPERATION_IDS,
  administrationStateVersion,
  assertOperatorRealm,
  EVERY_REALM,
  readAdminCreationState,
  readAdminCredentialsState,
  readAdminDeletionState,
  readAdminRoleDeletionState,
  readAdminRoleState,
  readGrantCreationState,
  readGrantDeletionState,
  refuseAdminClientBeyondGranter,
  refuseCredentialsBeyondGranter,
  refuseGrantBeyondGranter,
  refuseRoleBeyondGranter,
  roleDeletionVersion,
} from './operations';

/**
 * The administration of admins (#1320): the registration of each operation
 * against its reserved entry, and the states its approval binds, read from
 * fakes of the repositories. The routes, the database functions and the
 * two-admin rule run against real containers in
 * `admin-administration.integration.test.ts`.
 */

type Realm = Parameters<typeof readAdminCreationState>[1];

/** A realm as the state readers take it: the members they read. */
const realmOf = (
  members: Pick<Realm, 'id' | 'isOperator' | 'issuer' | 'enabled'>
): Realm => members as unknown as Realm;

const OPERATOR = realmOf({
  id: '0199fa20-0000-7000-8000-00000000aaaa',
  isOperator: true,
  issuer: 'https://ops.example.com',
  enabled: true,
});
const TENANT = realmOf({
  id: '0199fa20-0000-7000-8000-00000000bbbb',
  isOperator: false,
  issuer: 'https://alpha.example.com',
  enabled: true,
});
const ACCOUNT = '0199fa20-5e1a-7000-8000-000000000001';
const ROLE = '0199fa20-5e1a-7000-8000-0000000000e1';
const GRANT = '0199fa20-5e1a-7000-8000-0000000000f1';
const CREDENTIAL = '0199fa20-5e1a-7000-8000-0000000000c1';
const CREATED = Date.UTC(2026, 10, 1);

interface Fakes {
  user?:
    | {
        id: string;
        createdAt: number;
        enabled: boolean;
        isServiceAccount: boolean;
      }
    | undefined;
  serviceAccount?: object | undefined;
  grants?: Array<{
    id: string;
    builtInRole: string | null;
    roleId: string | null;
    targetRealmId: string | null;
    createdAt: number;
    revokedAt: number | null;
  }>;
  role?: {
    id: string;
    name: string;
    permissionIds: string[];
    disabledAt: number | null;
  };
  roleGrants?: { live: number; revoked: number };
  /** How many agents the account owns. */
  agents?: number;
  realms?: string[];
  credentials?: Array<{ id: string; providerType: string }>;
  recoveryCodes?: { issuedAt: number; unused: number };
}

/** A server whose repositories answer from `fakes`. */
function serverWith(
  fakes: Fakes = {}
): Parameters<typeof readAdminCreationState>[0] {
  const user =
    'user' in fakes
      ? fakes.user
      : {
          id: ACCOUNT,
          createdAt: CREATED,
          enabled: true,
          isServiceAccount: false,
        };
  return {
    repositories: {
      users: { findById: async () => user },
      serviceAccounts: { findByUser: async () => fakes.serviceAccount },
      adminGrants: {
        listByUser: async () => fakes.grants ?? [],
        countByRole: async () => fakes.roleGrants ?? { live: 0, revoked: 0 },
      },
      agents: { countByOwner: async () => fakes.agents ?? 0 },
      adminRoles: {
        findById: async (_realmId: string, id: string) =>
          fakes.role?.id === id ? fakes.role : undefined,
      },
      realms: {
        findById: async (id: string) =>
          (fakes.realms ?? []).includes(id) ? { id } : undefined,
      },
      userCredentials: {
        findProofsByUserId: async () =>
          (fakes.credentials ?? []).map((credential) => ({
            ...credential,
            identifier: 'admin@example.com',
            isPrimary: true,
            disabledAt: null,
            proofData: { user_verified: true },
          })),
      },
      userRecoveryCodes: { currentSet: async () => fakes.recoveryCodes },
    },
  } as never;
}

function liveGrant(
  overrides: Partial<NonNullable<Fakes['grants']>[number]> = {}
) {
  return {
    id: GRANT,
    builtInRole: 'viewer',
    roleId: null,
    targetRealmId: TENANT.id,
    createdAt: CREATED,
    revokedAt: null,
    ...overrides,
  };
}

/** The refusal `promise` rejects with: its class, and its code or pointers. */
async function refusalOf(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof AdministrationConflictError)
      return { conflict: error.refusal };
    if (error instanceof UnprocessableContentError) {
      return { unprocessable: error.fields.map((field) => field.pointer) };
    }
    if (error instanceof NotFoundError) return { notFound: true };
    throw error;
  }
  throw new Error('expected a refusal');
}

describe('the registration of the administration operations (#1320)', () => {
  const byId = new Map(
    ADMINISTRATION_OPERATION_DEFINITIONS.map((op) => [op.id, op])
  );

  it('registers every operation the issue names, and no other', () => {
    expect([...byId.keys()].sort()).toEqual(
      Object.values(ADMINISTRATION_OPERATION_IDS).sort()
    );
  });

  it('registers each reserved operation with its class, effects and self-protection', () => {
    const reserved = RESERVED_OPERATIONS.filter((entry) => byId.has(entry.id));
    // Every operation that changes something is reserved; the lists are reads.
    expect(reserved.map((entry) => entry.id).sort()).toEqual(
      [...byId.values()]
        .filter((op) => op.class === 'security')
        .map((op) => op.id)
        .sort()
    );
    for (const entry of reserved) {
      const operation = byId.get(entry.id);
      expect(operation?.class, entry.id).toBe('security');
      expect([...(operation?.effects ?? [])].sort(), entry.id).toEqual(
        [...entry.effects].sort()
      );
      expect(operation?.selfProtecting === true, entry.id).toBe(
        entry.selfProtecting === true
      );
      expect(typeof operation?.render, entry.id).toBe('function');
    }
  });

  it('reads with a read permission, and changes with a security permission only', () => {
    for (const operation of byId.values()) {
      for (const permission of operation.permissions) {
        expect(
          permission.endsWith(
            operation.class === 'read' ? '.read' : '.security'
          )
        ).toBe(true);
      }
    }
  });
});

describe('what an approver is shown of a role', () => {
  it('names each permission once, however often the request repeats one', () => {
    const operation = ADMINISTRATION_OPERATION_DEFINITIONS.find(
      ({ id }) => id === ADMINISTRATION_OPERATION_IDS.createRole
    );
    const permissions = [
      ...Array.from({ length: 199 }, () => 'users.security'),
      'admins.security',
    ];
    const fields = operation?.render?.({
      operationId: ADMINISTRATION_OPERATION_IDS.createRole,
      method: 'POST',
      params: {},
      query: {},
      body: { name: 'helpdesk', permissions },
    }).fields;
    expect(fields).toContainEqual({
      label: 'security permissions',
      value: 'users.security, admins.security',
    });
  });
});

describe('what an approver is shown of a new service account', () => {
  const render = (body: unknown) => {
    const operation = ADMINISTRATION_OPERATION_DEFINITIONS.find(
      ({ id }) => id === ADMINISTRATION_OPERATION_IDS.createServiceAccount
    );
    return operation?.render?.({
      operationId: ADMINISTRATION_OPERATION_IDS.createServiceAccount,
      method: 'POST',
      params: {},
      query: {},
      body,
    }).fields;
  };
  const named = { name: 'ci-import', client_id: 'ci-import' };

  it('names each key by its thumbprint, whatever kid it was given', () => {
    // RFC 7638 §3.1.
    const n =
      '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw';
    const rsa = { kty: 'RSA', n, e: 'AQAB', alg: 'RS256', kid: '2011-04-29' };
    const other = { ...rsa, n: `${n.slice(0, -1)}A` };
    const keys = render({ ...named, jwks: { keys: [rsa, other] } })?.filter(
      ({ label }) => label === 'public key'
    );
    expect(keys?.[0]?.value).toBe(
      'thumbprint NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs, RSA, kid 2011-04-29'
    );
    expect(keys).toHaveLength(2);
    expect(keys?.[1]?.value).not.toBe(keys?.[0]?.value);
  });

  it('tells keys of a type it does not know apart too', () => {
    const [first, second] = ['a', 'b'].map((x) =>
      render({ ...named, jwks: { keys: [{ kty: 'NEW', x }] } })?.find(
        ({ label }) => label === 'public key'
      )
    );
    expect(first?.value).toMatch(/^SHA-256 of the key [\w-]{43}, NEW$/);
    expect(first).not.toEqual(second);
  });

  it('shows the whole URL its keys come from', () => {
    const jwksUri = `https://ci.example.com/${'a'.repeat(900)}`;
    expect(render({ ...named, jwksUri })).toContainEqual({
      label: 'public keys at',
      value: jwksUri,
    });
  });
});

describe('what admins.create and adminGrants.create meet (#1320)', () => {
  const builtIn = (name: string) => ({ role: { builtIn: name } });

  it('grants on the realm of the path by default', async () => {
    expect(
      await readAdminCreationState(serverWith(), TENANT, builtIn('viewer'))
    ).toMatchObject({
      realmId: TENANT.id,
      role: { kind: 'built-in', name: 'viewer' },
      targetRealmId: TENANT.id,
    });
  });

  it('refuses a realm that cannot enrol an admin', async () => {
    const server = serverWith();
    expect(
      await refusalOf(
        readAdminCreationState(
          server,
          { ...TENANT, issuer: null },
          builtIn('viewer')
        )
      )
    ).toEqual({ conflict: 'no_issuer' });
    expect(
      await refusalOf(
        readAdminCreationState(
          server,
          { ...TENANT, enabled: false },
          builtIn('viewer')
        )
      )
    ).toEqual({ conflict: 'realm_disabled' });
  });

  it('refuses a role the realm does not hold, and a disabled custom role', async () => {
    expect(
      await refusalOf(
        readAdminCreationState(serverWith(), TENANT, builtIn('owner'))
      )
    ).toEqual({
      unprocessable: ['/role/builtIn'],
    });
    expect(
      await refusalOf(
        readAdminCreationState(serverWith(), TENANT, {
          role: { customRoleId: ROLE },
        })
      )
    ).toEqual({ unprocessable: ['/role/customRoleId'] });
    const disabled = serverWith({
      role: {
        id: ROLE,
        name: 'auditor',
        permissionIds: ['events.read'],
        disabledAt: CREATED,
      },
    });
    expect(
      await refusalOf(
        readAdminCreationState(disabled, TENANT, {
          role: { customRoleId: ROLE },
        })
      )
    ).toEqual({ conflict: 'role_disabled' });
  });

  it('keeps an account of a realm other than the operator realm on its own realm (#510)', async () => {
    const server = serverWith({ realms: [OPERATOR.id] });
    expect(
      await refusalOf(
        readAdminCreationState(server, TENANT, {
          ...builtIn('viewer'),
          targetRealmId: OPERATOR.id,
        })
      )
    ).toEqual({ unprocessable: ['/targetRealmId'] });
    expect(
      await refusalOf(
        readAdminCreationState(server, TENANT, {
          ...builtIn('viewer'),
          everyRealm: true,
        })
      )
    ).toEqual({ unprocessable: ['/everyRealm'] });
  });

  it('lets an operator-realm account hold a built-in role on another realm or on every realm', async () => {
    const server = serverWith({ realms: [TENANT.id] });
    expect(
      await readAdminCreationState(server, OPERATOR, {
        ...builtIn('security-admin'),
        targetRealmId: TENANT.id,
      })
    ).toMatchObject({ targetRealmId: TENANT.id });
    expect(
      await readAdminCreationState(server, OPERATOR, {
        ...builtIn('viewer'),
        everyRealm: true,
      })
    ).toMatchObject({ targetRealmId: EVERY_REALM });
  });

  it('refuses account-closer anywhere, a custom role on another realm or every realm, and an unknown realm', async () => {
    const server = serverWith({
      realms: [TENANT.id],
      role: {
        id: ROLE,
        name: 'auditor',
        permissionIds: ['events.read'],
        disabledAt: null,
      },
    });
    // ADR-019 Decision 7: the operator grants account-closer on the host.
    for (const target of [
      {},
      { targetRealmId: TENANT.id },
      { everyRealm: true as const },
    ]) {
      expect(
        await refusalOf(
          readAdminCreationState(server, OPERATOR, {
            ...builtIn('account-closer'),
            ...target,
          })
        )
      ).toEqual({ unprocessable: ['/role/builtIn'] });
    }
    expect(
      await refusalOf(
        readAdminCreationState(server, OPERATOR, {
          role: { customRoleId: ROLE },
          everyRealm: true,
        })
      )
    ).toEqual({ unprocessable: ['/everyRealm'] });
    expect(
      await refusalOf(
        readAdminCreationState(server, OPERATOR, {
          role: { customRoleId: ROLE },
          targetRealmId: TENANT.id,
        })
      )
    ).toEqual({ unprocessable: ['/targetRealmId'] });
    expect(
      await refusalOf(
        readAdminCreationState(server, OPERATOR, {
          ...builtIn('viewer'),
          targetRealmId: '0199fa20-0000-7000-8000-00000000cccc',
        })
      )
    ).toEqual({ unprocessable: ['/targetRealmId'] });
  });

  it('refuses a grant of an account the realm does not hold, and one the account holds already', async () => {
    expect(
      await refusalOf(
        readGrantCreationState(
          serverWith({ user: undefined }),
          TENANT,
          ACCOUNT,
          builtIn('viewer')
        )
      )
    ).toEqual({ notFound: true });
    const holding = serverWith({ grants: [liveGrant()] });
    expect(
      await refusalOf(
        readGrantCreationState(holding, TENANT, ACCOUNT, builtIn('viewer'))
      )
    ).toEqual({ conflict: 'grant_exists' });
    // A revoked grant of the same role is no obstacle.
    const revoked = serverWith({
      grants: [liveGrant({ revokedAt: CREATED + 1 })],
    });
    expect(
      await readGrantCreationState(revoked, TENANT, ACCOUNT, builtIn('viewer'))
    ).toMatchObject({
      account: { id: ACCOUNT, kind: 'person' },
      targetRealmId: TENANT.id,
    });
  });
});

describe('what adminGrants.delete meets (#1320)', () => {
  it('reads an absent account, an unknown grant and a revoked one alike: nothing to remove', async () => {
    for (const server of [
      serverWith({ user: undefined }),
      serverWith({ grants: [] }),
      serverWith({ grants: [liveGrant({ revokedAt: CREATED + 1 })] }),
    ]) {
      expect(
        await readGrantDeletionState(server, TENANT, ACCOUNT, GRANT)
      ).toEqual({
        accountId: ACCOUNT,
        grantId: GRANT,
        grant: null,
      });
    }
  });

  it('shows a grant on every realm as such', async () => {
    const server = serverWith({ grants: [liveGrant({ targetRealmId: null })] });
    expect(
      await readGrantDeletionState(server, OPERATOR, ACCOUNT, GRANT)
    ).toMatchObject({
      grant: { role: { builtIn: 'viewer' }, targetRealmId: EVERY_REALM },
    });
  });
});

describe('what admins.delete meets (#1320)', () => {
  it('deletes only an account whose every grant is revoked', async () => {
    expect(
      await refusalOf(
        readAdminDeletionState(
          serverWith({ grants: [liveGrant()] }),
          TENANT.id,
          ACCOUNT
        )
      )
    ).toEqual({ conflict: 'holds_grants' });
    expect(
      await refusalOf(
        readAdminDeletionState(serverWith({ grants: [] }), TENANT.id, ACCOUNT)
      )
    ).toEqual({ conflict: 'not_an_admin' });
    expect(
      await refusalOf(
        readAdminDeletionState(
          serverWith({
            serviceAccount: {},
            grants: [liveGrant({ revokedAt: CREATED + 1 })],
          }),
          TENANT.id,
          ACCOUNT
        )
      )
    ).toEqual({ conflict: 'service_account' });
    const state = await readAdminDeletionState(
      serverWith({
        agents: 2,
        grants: [liveGrant({ revokedAt: CREATED + 1 })],
      }),
      TENANT.id,
      ACCOUNT
    );
    expect(state).toMatchObject({
      userId: ACCOUNT,
      // The agents go with it, as with any account (#1715).
      account: { agents: 2, grants: [{ id: GRANT, revokedAt: CREATED + 1 }] },
    });
  });

  it('shows its approver how many agents go with the account (#1715)', async () => {
    const state = await readAdminDeletionState(
      serverWith({
        agents: 2,
        grants: [liveGrant({ revokedAt: CREATED + 1 })],
      }),
      TENANT.id,
      ACCOUNT
    );
    const operation = ADMINISTRATION_OPERATION_DEFINITIONS.find(
      ({ id }) => id === ADMINISTRATION_OPERATION_IDS.deleteAdmin
    );
    const fields = operation?.render?.({
      operationId: ADMINISTRATION_OPERATION_IDS.deleteAdmin,
      method: 'DELETE',
      params: { realmId: TENANT.id, accountId: ACCOUNT },
      query: {},
      body: undefined,
      state,
    }).fields;
    expect(fields).toContainEqual({
      label: 'agents',
      value: expect.stringMatching(/^2, deleted with the account/),
    });
  });

  it('reads an account the realm does not hold as absent', async () => {
    expect(
      await readAdminDeletionState(
        serverWith({ user: undefined }),
        TENANT.id,
        ACCOUNT.toUpperCase()
      )
    ).toEqual({ userId: ACCOUNT, account: null });
  });
});

describe('what admins.credentials.update meets (#1320)', () => {
  const credentials = [{ id: CREDENTIAL, providerType: 'webauthn' }];

  it('changes the credentials of an admin only', async () => {
    expect(
      await refusalOf(
        readAdminCredentialsState(serverWith({ grants: [] }), TENANT, ACCOUNT, {
          remove: [],
        })
      )
    ).toEqual({ conflict: 'not_an_admin' });
    expect(
      await refusalOf(
        readAdminCredentialsState(
          serverWith({ serviceAccount: {} }),
          TENANT,
          ACCOUNT,
          {}
        )
      )
    ).toEqual({ conflict: 'service_account' });
  });

  it('refuses a credential the account does not hold, by its place in the list', async () => {
    const server = serverWith({ grants: [liveGrant()], credentials });
    expect(
      await refusalOf(
        readAdminCredentialsState(server, TENANT, ACCOUNT, {
          remove: [CREDENTIAL, '0199fa20-5e1a-7000-8000-0000000000c9'],
        })
      )
    ).toEqual({ unprocessable: ['/remove/1'] });
    expect(
      await readAdminCredentialsState(server, TENANT, ACCOUNT, {
        remove: [CREDENTIAL],
      })
    ).toMatchObject({
      accountId: ACCOUNT,
      credentials: [{ id: CREDENTIAL }],
      recoveryCodes: false,
    });
    const coded = serverWith({
      grants: [liveGrant()],
      credentials,
      recoveryCodes: { issuedAt: CREATED, unused: 0 },
    });
    expect(
      await readAdminCredentialsState(coded, TENANT, ACCOUNT, {
        remove: [CREDENTIAL],
      })
    ).toMatchObject({ recoveryCodes: true });
  });

  it('issues no enrolment link in a realm that cannot enrol', async () => {
    const server = serverWith({ grants: [liveGrant()], credentials });
    expect(
      await refusalOf(
        readAdminCredentialsState(
          server,
          { ...TENANT, issuer: null },
          ACCOUNT,
          { enrolment: {} }
        )
      )
    ).toEqual({ conflict: 'no_issuer' });
  });

  it('issues no enrolment link for a disabled account, and still removes its passkeys', async () => {
    const server = serverWith({
      user: {
        id: ACCOUNT,
        createdAt: CREATED,
        enabled: false,
        isServiceAccount: false,
      },
      grants: [liveGrant()],
      credentials,
    });
    expect(
      await refusalOf(
        readAdminCredentialsState(server, TENANT, ACCOUNT, { enrolment: {} })
      )
    ).toEqual({ conflict: 'account_disabled' });
    expect(
      await readAdminCredentialsState(server, TENANT, ACCOUNT, {
        remove: [CREDENTIAL],
      })
    ).toMatchObject({ accountId: ACCOUNT });
  });

  it('removes a passkey or an authenticator app, never a password', async () => {
    const PASSWORD = '0199fa20-5e1a-7000-8000-0000000000d1';
    const TOTP = '0199fa20-5e1a-7000-8000-0000000000d2';
    const server = serverWith({
      grants: [liveGrant()],
      credentials: [
        ...credentials,
        { id: PASSWORD, providerType: 'password' },
        { id: TOTP, providerType: 'totp' },
      ],
    });
    expect(
      await refusalOf(
        readAdminCredentialsState(server, TENANT, ACCOUNT, {
          remove: [TOTP, PASSWORD],
        })
      )
    ).toEqual({ unprocessable: ['/remove/1'] });
    expect(
      await readAdminCredentialsState(server, TENANT, ACCOUNT, {
        remove: [CREDENTIAL, TOTP],
      })
    ).toMatchObject({ accountId: ACCOUNT });
  });
});

describe('what adminRoles.delete meets (#1320)', () => {
  const role = {
    id: ROLE,
    name: 'auditor',
    permissionIds: ['events.read'],
    disabledAt: null,
  };

  it('refuses a role a grant names, a revoked grant included', async () => {
    for (const roleGrants of [
      { live: 1, revoked: 0 },
      { live: 0, revoked: 1 },
    ]) {
      expect(
        await refusalOf(
          readAdminRoleDeletionState(
            serverWith({ role, roleGrants }),
            TENANT.id,
            ROLE
          )
        )
      ).toEqual({ conflict: 'role_in_use' });
    }
    expect(
      await readAdminRoleDeletionState(serverWith({ role }), TENANT.id, ROLE)
    ).toMatchObject({
      roleId: ROLE,
      role: { name: 'auditor', liveGrants: 0 },
    });
    expect(
      await readAdminRoleDeletionState(serverWith(), TENANT.id, ROLE)
    ).toEqual({
      roleId: ROLE,
      role: null,
    });
  });

  it("takes the role's ETag, the version adminRoles.update checks, as its If-Match", async () => {
    const server = serverWith({ role });
    const etag = administrationStateVersion(
      await readAdminRoleState(server, TENANT.id, ROLE)
    );
    expect(
      roleDeletionVersion(
        await readAdminRoleDeletionState(server, TENANT.id, ROLE)
      )
    ).toBe(etag);
    const deletion = ADMINISTRATION_OPERATION_DEFINITIONS.find(
      (operation) => operation.id === 'adminRoles.delete'
    );
    expect(
      deletion?.stateVersion?.(
        await readAdminRoleDeletionState(server, TENANT.id, ROLE)
      )
    ).toBe(etag);
    // An id the realm does not hold has a version of its own.
    expect(
      roleDeletionVersion(
        await readAdminRoleDeletionState(serverWith(), TENANT.id, ROLE)
      )
    ).not.toBe(etag);
  });
});

describe('service accounts (#1320)', () => {
  it('live in the operator realm alone: any other realm answers 404', () => {
    expect(() => assertOperatorRealm(TENANT)).toThrow(NotFoundError);
    expect(() => assertOperatorRealm(OPERATOR)).not.toThrow();
  });
});

describe('no admin gives more than it holds (#1320)', () => {
  const GRANTER = '0199fa20-5e1a-7000-8000-000000000002';

  type HeldGrant = { builtInRole: string; targetRealmId: string | null };

  /** A server whose `listLive` answers each account's live grants from `held`. */
  function heldBy(held: Record<string, HeldGrant[]>) {
    return {
      repositories: {
        adminGrants: {
          listLive: async (_realmId: string, userId: string) =>
            (held[userId] ?? []).map((grant) => ({
              grant: {
                id: GRANT,
                roleId: null,
                createdAt: CREATED,
                revokedAt: null,
                ...grant,
              },
              role: null,
            })),
        },
        realms: {
          findById: async (id: string) =>
            [OPERATOR, TENANT].find((realm) => realm.id === id) ?? undefined,
        },
      },
    } as never;
  }

  const localGranter = {
    issuerRealm: TENANT,
    userId: GRANTER,
    operator: false,
  };
  const operatorGranter = {
    issuerRealm: OPERATOR,
    userId: GRANTER,
    operator: true,
  };

  const creation = (role: string, targetRealmId: string) =>
    ({
      realmId: TENANT.id,
      role: {
        kind: 'built-in' as const,
        name: role,
        permissions: [...BUILT_IN_ROLES[role as 'viewer'].permissionIds],
      },
      targetRealmId,
    }) as Parameters<typeof refuseGrantBeyondGranter>[3];

  it('refuses a grant of a role the granter does not hold on its realm', async () => {
    const server = heldBy({
      [GRANTER]: [{ builtInRole: 'viewer', targetRealmId: TENANT.id }],
    });
    await expect(
      refuseGrantBeyondGranter(
        server,
        localGranter,
        TENANT,
        creation('security-admin', TENANT.id)
      )
    ).rejects.toBeInstanceOf(ForbiddenError);
    await expect(
      refuseGrantBeyondGranter(
        server,
        localGranter,
        TENANT,
        creation('viewer', TENANT.id)
      )
    ).resolves.toBeUndefined();
  });

  it("lets a realm-local admin give its own role, without the operator realm's permissions", async () => {
    const server = heldBy({
      [GRANTER]: [{ builtInRole: 'security-admin', targetRealmId: TENANT.id }],
    });
    await expect(
      refuseGrantBeyondGranter(
        server,
        localGranter,
        TENANT,
        creation('security-admin', TENANT.id)
      )
    ).resolves.toBeUndefined();
  });

  it('gives every realm only what the granter holds on every realm', async () => {
    const onOne = heldBy({
      [GRANTER]: [{ builtInRole: 'security-admin', targetRealmId: TENANT.id }],
    });
    const state = { ...creation('viewer', EVERY_REALM), realmId: OPERATOR.id };
    await expect(
      refuseGrantBeyondGranter(onOne, operatorGranter, OPERATOR, state)
    ).rejects.toBeInstanceOf(ForbiddenError);
    const onEvery = heldBy({
      [GRANTER]: [{ builtInRole: 'security-admin', targetRealmId: null }],
    });
    await expect(
      refuseGrantBeyondGranter(onEvery, operatorGranter, OPERATOR, state)
    ).resolves.toBeUndefined();
  });

  it('refuses a change of the credentials of an admin that holds more than the caller', async () => {
    const server = heldBy({
      [GRANTER]: [{ builtInRole: 'viewer', targetRealmId: TENANT.id }],
      [ACCOUNT]: [{ builtInRole: 'security-admin', targetRealmId: TENANT.id }],
    });
    await expect(
      refuseCredentialsBeyondGranter(server, localGranter, TENANT, ACCOUNT)
    ).rejects.toBeInstanceOf(ForbiddenError);
    const peer = heldBy({
      [GRANTER]: [{ builtInRole: 'security-admin', targetRealmId: TENANT.id }],
      [ACCOUNT]: [{ builtInRole: 'security-admin', targetRealmId: TENANT.id }],
    });
    await expect(
      refuseCredentialsBeyondGranter(peer, localGranter, TENANT, ACCOUNT)
    ).resolves.toBeUndefined();
  });

  it("refuses a change of the admins' client by a caller an admin of the realm holds more than", async () => {
    type Held = HeldGrant & { userId: string; isServiceAccount?: boolean };
    const realmOf = (...held: Held[]) => {
      const live = (grants: Held[]) =>
        grants.map(({ userId, isServiceAccount = false, ...grant }) => ({
          grant: {
            id: GRANT,
            userId,
            roleId: null,
            createdAt: CREATED,
            revokedAt: null,
            ...grant,
          },
          role: null,
          account: { isServiceAccount },
        }));
      return {
        repositories: {
          adminGrants: {
            listLive: async (_realmId: string, userId: string) =>
              live(held.filter((grant) => grant.userId === userId)),
            listHeldInRealm: async () => live(held),
          },
          realms: {
            findById: async (id: string) =>
              [OPERATOR, TENANT].find((realm) => realm.id === id),
          },
        },
      } as never;
    };
    const own = {
      userId: GRANTER,
      builtInRole: 'editor',
      targetRealmId: TENANT.id,
    };
    const stronger = {
      userId: ACCOUNT,
      builtInRole: 'security-admin',
      targetRealmId: TENANT.id,
    };
    await expect(
      refuseAdminClientBeyondGranter(
        realmOf(own, stronger),
        localGranter,
        TENANT
      )
    ).rejects.toBeInstanceOf(ForbiddenError);
    // Weaker admins, and a service account, which signs in through its own client only.
    await expect(
      refuseAdminClientBeyondGranter(
        realmOf(
          own,
          { ...stronger, builtInRole: 'viewer' },
          { ...stronger, isServiceAccount: true }
        ),
        localGranter,
        TENANT
      )
    ).resolves.toBeUndefined();
    // A grant on every realm is held to what the caller holds on every realm.
    const everywhere = { ...stronger, targetRealmId: null };
    const onOne = { ...stronger, userId: GRANTER, targetRealmId: OPERATOR.id };
    await expect(
      refuseAdminClientBeyondGranter(
        realmOf(onOne, everywhere),
        operatorGranter,
        OPERATOR
      )
    ).rejects.toBeInstanceOf(ForbiddenError);
    await expect(
      refuseAdminClientBeyondGranter(
        realmOf({ ...onOne, targetRealmId: null }, everywhere),
        operatorGranter,
        OPERATOR
      )
    ).resolves.toBeUndefined();
  });

  it('refuses a custom role that gives what the caller does not hold, and only that', async () => {
    const server = heldBy({
      [GRANTER]: [{ builtInRole: 'viewer', targetRealmId: TENANT.id }],
    });
    const viewer = [...BUILT_IN_ROLES.viewer.permissionIds];
    const wider = {
      permissions: [...viewer, 'admins.security'],
      disabled: false,
    };
    // A new role, and one widened, give admins.security.
    await expect(
      refuseRoleBeyondGranter(server, localGranter, TENANT, null, wider)
    ).rejects.toBeInstanceOf(ForbiddenError);
    await expect(
      refuseRoleBeyondGranter(
        server,
        localGranter,
        TENANT,
        { permissions: viewer, disabled: false },
        wider
      )
    ).rejects.toBeInstanceOf(ForbiddenError);
    // Enabling a disabled role gives what it lists again.
    await expect(
      refuseRoleBeyondGranter(
        server,
        localGranter,
        TENANT,
        { ...wider, disabled: true },
        wider
      )
    ).rejects.toBeInstanceOf(ForbiddenError);
    // Disabling it, and narrowing it, give nothing new.
    await expect(
      refuseRoleBeyondGranter(server, localGranter, TENANT, wider, {
        ...wider,
        disabled: true,
      })
    ).resolves.toBeUndefined();
    await expect(
      refuseRoleBeyondGranter(server, localGranter, TENANT, wider, {
        permissions: ['admins.security'],
        disabled: false,
      })
    ).resolves.toBeUndefined();
    await expect(
      refuseRoleBeyondGranter(server, localGranter, TENANT, null, {
        permissions: viewer,
        disabled: false,
      })
    ).resolves.toBeUndefined();
  });
});
