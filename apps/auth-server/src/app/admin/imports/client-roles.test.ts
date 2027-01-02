import {
  parseRealmFile,
  realmFileClientSchema,
  type RealmFileRole,
  roleKeyOf,
} from '@qauth-labs/realm-file';
import { describe, expect, it } from 'vitest';

import type { OAuthClientRecord } from '../clients/representation';
import { exportRealmFile } from '../exports/realm-file';
import {
  applyPlan,
  type ApplyPlanDependencies,
  type ImportEvent,
  type ImportTransaction,
} from './apply';
import { CLIENTS_SECTION } from './clients-section';
import { PlanChangedError } from './errors';
import { type ImportPlan, planImport } from './plan';
import { ImportPlanError, type ImportState } from './section';
import { normalizedClientOf, realmFileRoleOf } from './state';

/**
 * The roles a client holds as itself, in a realm file (`service_account_roles`,
 * #1511), without a database: what a file plans, what each change needs and
 * what is refused, and an in-memory realm the apply writes that then plans no
 * change against the same file.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const TX = { transaction: true } as unknown as ImportTransaction;
const ACTOR = {
  type: 'user',
  id: '018f2d6e-8a8b-7c3d-9e0f-0000000000aa',
} as const;

const WORKER = {
  client_id: 'worker',
  name: 'Worker',
  grant_types: ['client_credentials'],
  response_types: [],
  scopes: ['notes:read'],
};
const DESK = {
  client_id: 'desk',
  name: 'Desk',
  grant_types: ['authorization_code'],
  redirect_uris: ['https://desk.example.com/callback'],
  scopes: ['openid'],
};

const VIEWER: RealmFileRole = { role: 'viewer' };
const ADMIN: RealmFileRole = { role: 'admin' };
const DESK_EDITOR: RealmFileRole = { role: 'editor', client_id: 'desk' };

/** The row of a client the seed manifest's defaults fill. */
function rowOf(entry: Record<string, unknown>): OAuthClientRecord {
  const client = realmFileClientSchema.parse(entry);
  return {
    id: `${client.client_id}-row`,
    realmId: REALM,
    clientId: client.client_id,
    name: client.name,
    description: null,
    developerId: null,
    provisionedByOperator: true,
    metadata: null,
    redirectUris: client.redirect_uris ?? [],
    postLogoutRedirectUris: [],
    backchannelLogoutUri: null,
    backchannelLogoutSessionRequired: false,
    idTokenSignedResponseAlg: null,
    scopes: client.scopes ?? [],
    clientCredentialsScopes: null,
    audience: null,
    grantTypes: client.grant_types,
    responseTypes: client.response_types ?? ['code'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    jwks: null,
    jwksUri: null,
    requirePkce: true,
    dpopBoundAccessTokens: false,
    environment: 'production',
    isAgent: false,
    maxAgentMode: null,
    idJagTargets: [],
    spawnAllowlist: [],
    registeredRights: {},
    eventAudiences: null,
    webauthnAllowedOrigins: [],
    verifiedDomain: null,
    firstPartyProfile: null,
    firstPartyPolicy: null,
    firstPartyReason: null,
    hostedFlows: null,
    registrationChallenge: null,
    managementApiAccess: null,
    signInPolicy: null,
  } as unknown as OAuthClientRecord;
}

/** A role as the repository answers it, its id its key. */
const roleRow = (role: RealmFileRole) => ({
  id: roleKeyOf(role),
  name: role.role,
  clientId: role.client_id ?? null,
  description: null,
  oauthClientId: role.client_id === undefined ? null : `${role.client_id}-row`,
  version: 1,
});

/** An in-memory realm of clients, roles and the roles each client holds as itself. */
class FakeRealm {
  readonly clients = new Map<string, OAuthClientRecord>();
  readonly roles = new Map<string, ReturnType<typeof roleRow>>();
  readonly held = new Map<string, Set<string>>();
  readonly writes: string[] = [];
  readonly events: ImportEvent[] = [];

  constructor(
    clients: readonly Record<string, unknown>[],
    roles: readonly RealmFileRole[],
    held: Readonly<Record<string, readonly RealmFileRole[]>> = {}
  ) {
    for (const entry of clients) this.add(rowOf(entry));
    for (const role of roles) this.roles.set(roleKeyOf(role), roleRow(role));
    for (const [clientId, own] of Object.entries(held)) {
      this.held.set(`${clientId}-row`, new Set(own.map(roleKeyOf)));
    }
  }

  private add(row: OAuthClientRecord) {
    this.clients.set(row.id, row);
    this.held.set(row.id, new Set());
  }

  rolesOf(id: string) {
    return [...(this.held.get(id) ?? [])].flatMap(
      (key) => this.roles.get(key) ?? []
    );
  }

  state(): ImportState {
    return {
      realmId: REALM,
      realmName: 'acme',
      policiesVersion: 3,
      policies: {},
      setSecrets: [],
      clients: [...this.clients.values()].map((row) =>
        normalizedClientOf(row, this.rolesOf(row.id))
      ),
      unmanagedClients: new Map(),
      agentTypes: new Set(),
      scopes: [],
      roles: [...this.roles.values()].map(realmFileRoleOf),
      groups: [],
      resources: [],
      unmanagedResources: new Map(),
      approvedResources: new Set(),
      mappers: [],
      identityProviders: [],
      unmanagedIdentityProviders: new Map(),
      reservedClientId: () => undefined,
    };
  }

  plan(sections: Record<string, unknown>, prune = false): ImportPlan {
    return planImport(
      this.state(),
      parseRealmFile({ realm: 'acme', ...sections }),
      { prune }
    );
  }

  apply(plan: ImportPlan) {
    return applyPlan(TX, plan, ACTOR, this.dependencies());
  }

  private deleteRole(id: string) {
    this.roles.delete(id);
    for (const own of this.held.values()) own.delete(id);
  }

  private dependencies(): ApplyPlanDependencies {
    const checked =
      <A extends readonly unknown[], R>(run: (...args: A) => R) =>
      async (realmId: string, ...args: [...A, unknown]): Promise<R> => {
        expect([realmId, args.at(-1)]).toEqual([REALM, TX]);
        return run(...(args.slice(0, -1) as unknown as A));
      };
    return {
      repositories: {
        oauthClients: {
          lockForNodesEnd: checked(() => undefined),
          findByClientId: checked((clientId: string) =>
            this.clients.get(`${clientId}-row`)
          ),
          findByIdForAdminUpdate: checked((id: string) => this.clients.get(id)),
          createByAdmin: async (data: Record<string, unknown>) => {
            const row = { ...data, id: `${String(data['clientId'])}-row` };
            this.add(row as unknown as OAuthClientRecord);
            this.writes.push(`client.create ${String(data['clientId'])}`);
            return row;
          },
          updateByImport: checked(
            (id: string, data: Record<string, unknown>) => {
              const row = {
                ...(this.clients.get(id) as OAuthClientRecord),
                ...data,
              };
              this.clients.set(id, row);
              this.writes.push(`client.update ${row.clientId}`);
              return row;
            }
          ),
          delete: checked((id: string) => {
            const row = this.clients.get(id) as OAuthClientRecord;
            this.clients.delete(id);
            this.held.delete(id);
            for (const role of [...this.roles.values()]) {
              if (role.oauthClientId === id) this.deleteRole(role.id);
            }
            this.writes.push(`client.delete ${row.clientId}`);
          }),
        },
        roles: {
          listByRealm: checked(() => [...this.roles.values()]),
          findByIdForUpdate: checked((id: string) => this.roles.get(id)),
          create: checked(
            (data: {
              name: string;
              description: string | null;
              oauthClientId: string | null;
            }) => {
              const role = roleRow({
                role: data.name,
                ...(data.oauthClientId === null
                  ? {}
                  : { client_id: data.oauthClientId.replace(/-row$/, '') }),
              });
              this.roles.set(role.id, role);
              this.writes.push(`role.create ${role.id}`);
              return role;
            }
          ),
          delete: checked((id: string) => {
            this.deleteRole(id);
            this.writes.push(`role.delete ${id}`);
            return true;
          }),
          listOfClient: checked((id: string) => this.rolesOf(id)),
          assignToClient: checked((id: string, roleId: string) => {
            this.held.get(id)?.add(roleId);
            this.writes.push(`give ${id} ${roleId}`);
            return true;
          }),
          removeFromClient: checked((id: string, roleId: string) => {
            this.held.get(id)?.delete(roleId);
            this.writes.push(`take ${id} ${roleId}`);
            return true;
          }),
        },
      } as unknown as ApplyPlanDependencies['repositories'],
      policyStore: {
        update: async () => {
          throw new Error('no policy changes here');
        },
      },
      profileFields: async () => new Set(),
      hashSecret: async () => 'hash',
      emit: async (_tx, event) => {
        this.events.push(event);
      },
    };
  }
}

const summary = (plan: ImportPlan) =>
  plan.changes.map(({ section, key, path, op, permissions, direction }) => [
    section,
    key,
    path,
    op,
    permissions,
    direction,
  ]);

/** Where and why `run` refuses its file. */
function issuesOf(run: () => unknown) {
  try {
    run();
  } catch (error) {
    if (error instanceof ImportPlanError) return error.issues;
    throw error;
  }
  return [];
}

describe('the roles a client holds as itself, planned (#1511)', () => {
  it('gives and takes them as the operations do, with roles.security', () => {
    const realm = new FakeRealm([WORKER], [VIEWER, ADMIN], {
      worker: [VIEWER],
    });
    const plan = realm.plan({
      clients: [{ ...WORKER, service_account_roles: [ADMIN] }],
    });
    expect(summary(plan)).toEqual([
      [
        'clients',
        'worker',
        'service_account_roles',
        'update',
        ['roles.security'],
        'loosening',
      ],
    ]);
    expect(plan.changes[0]).toMatchObject({
      before: [VIEWER],
      after: [ADMIN],
      class: 'security',
      effects: ['token-content'],
    });
    expect(plan).toMatchObject({
      approvalRequired: true,
      permissions: ['roles.security'],
    });

    // An entry is the whole client: one that lists none takes them.
    expect(summary(realm.plan({ clients: [WORKER] }))).toEqual([
      [
        'clients',
        'worker',
        'service_account_roles',
        'update',
        ['roles.security'],
        'tightening',
      ],
    ]);
  });

  it('needs both permissions to create a client with one', () => {
    const realm = new FakeRealm([], [VIEWER]);
    expect(
      realm.plan({ clients: [{ ...WORKER, service_account_roles: [VIEWER] }] })
        .changes[0]?.permissions
    ).toEqual(['clients.security', 'roles.security']);
    expect(realm.plan({ clients: [WORKER] }).changes[0]?.permissions).toEqual([
      'clients.security',
    ]);
  });

  it('refuses a role the realm will not hold, and takes one the file creates', () => {
    const realm = new FakeRealm([WORKER], [ADMIN]);
    const clients = [{ ...WORKER, service_account_roles: [ADMIN, VIEWER] }];
    expect(
      issuesOf(() => realm.plan({ clients })).map(({ pointer }) => pointer)
    ).toEqual(['/clients/0/service_account_roles/1']);
    expect(
      issuesOf(() => realm.plan({ clients, roles: [ADMIN, VIEWER] }))
    ).toEqual([]);
    // Nor one the import deletes.
    expect(
      issuesOf(() => realm.plan({ clients, roles: [VIEWER] }, true)).map(
        ({ pointer }) => pointer
      )
    ).toEqual(['/clients/0/service_account_roles/0']);
  });

  it('adds none to a client without the client_credentials grant, and keeps one it held', () => {
    const gives = { ...DESK, service_account_roles: [VIEWER] };
    for (const realm of [
      new FakeRealm([DESK], [VIEWER]),
      new FakeRealm([], [VIEWER]),
    ]) {
      expect(issuesOf(() => realm.plan({ clients: [gives] }))).toEqual([
        {
          pointer: '/clients/0/service_account_roles/0',
          message: expect.stringContaining(
            'without the client_credentials grant'
          ),
        },
      ]);
    }
    const held = new FakeRealm([DESK], [VIEWER], { desk: [VIEWER] });
    expect(held.plan({ clients: [gives] }).changes).toEqual([]);
  });

  it('is exported by role key, and plans no change imported back', () => {
    const realm = new FakeRealm([WORKER, DESK], [VIEWER, ADMIN, DESK_EDITOR], {
      worker: [VIEWER, DESK_EDITOR, ADMIN],
    });
    const file = exportRealmFile(realm.state(), [CLIENTS_SECTION]);
    expect(file.clients?.map((entry) => entry.service_account_roles)).toEqual([
      undefined,
      [ADMIN, DESK_EDITOR, VIEWER],
    ]);
    expect(planImport(realm.state(), file, { prune: true }).changes).toEqual(
      []
    );
  });
});

describe('the roles a client holds as itself, applied (#1511)', () => {
  it('are given after the roles step, and leave the client itself unwritten', async () => {
    const realm = new FakeRealm([WORKER], [ADMIN], { worker: [ADMIN] });
    const file = {
      clients: [{ ...WORKER, service_account_roles: [VIEWER] }],
      roles: [ADMIN, VIEWER],
    };
    await realm.apply(realm.plan(file));
    expect(realm.writes).toEqual([
      'role.create viewer',
      'take worker-row admin',
      'give worker-row viewer',
    ]);
    expect(realm.events).toEqual([]);
    expect(realm.plan(file).changes).toEqual([]);
  });

  it('are given to a client the import creates or renames, whose event names no role', async () => {
    const realm = new FakeRealm([WORKER], [ADMIN]);
    const file = {
      clients: [
        { ...WORKER, name: 'Renamed', service_account_roles: [ADMIN] },
        { ...WORKER, client_id: 'job', service_account_roles: [ADMIN] },
      ],
    };
    await realm.apply(realm.plan(file));
    expect(realm.writes).toEqual([
      'client.create job',
      'client.update worker',
      'give job-row admin',
      'give worker-row admin',
    ]);
    expect(realm.events.map(({ type, data }) => [type, data])).toEqual([
      ['urn:qauth:event:client.created:v1-rc.0', expect.anything()],
      ['urn:qauth:event:client.updated:v1-rc.0', { fields: ['name'] }],
    ]);
    expect(realm.plan(file).changes).toEqual([]);
  });

  it('may be a role of a client the same import deletes, held by one it keeps or deletes', async () => {
    const other = { ...WORKER, client_id: 'z-job' };
    const realm = new FakeRealm([WORKER, DESK, other], [ADMIN, DESK_EDITOR], {
      worker: [ADMIN, DESK_EDITOR],
      'z-job': [DESK_EDITOR],
    });
    const file = { clients: [{ ...WORKER, service_account_roles: [ADMIN] }] };
    await realm.apply(realm.plan(file, true));
    expect(realm.writes).toEqual(['client.delete desk', 'client.delete z-job']);
    expect(realm.rolesOf('worker-row').map(({ id }) => id)).toEqual(['admin']);
    expect(realm.plan(file, true).changes).toEqual([]);
  });

  it('refuse to be written when the client’s roles moved since the plan', async () => {
    const realm = new FakeRealm([WORKER], [ADMIN, VIEWER]);
    const given = realm.plan({
      clients: [{ ...WORKER, service_account_roles: [ADMIN] }],
    });
    const deleted = realm.plan({ clients: [] }, true);
    realm.held.get('worker-row')?.add('viewer');
    await expect(realm.apply(given)).rejects.toThrow(PlanChangedError);
    await expect(realm.apply(deleted)).rejects.toThrow(PlanChangedError);
    expect(realm.writes).toEqual([]);
  });
});
