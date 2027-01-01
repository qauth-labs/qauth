import {
  parseRealmFile,
  type RealmFileGroup,
  type RealmFileRole,
} from '@qauth-labs/realm-file';
import { describe, expect, it } from 'vitest';

import { exportRealmFile } from '../exports/realm-file';
import {
  applyPlan,
  type ApplyPlanDependencies,
  type ImportTransaction,
} from './apply';
import { PlanChangedError } from './errors';
import { GROUPS_SECTION } from './groups-section';
import { type ImportPlan, planImport } from './plan';
import { ROLES_SECTION } from './roles-section';
import { ImportPlanError, type ImportState } from './section';
import { realmFileGroupOf, realmFileRoleOf } from './state';

/**
 * The `roles` and `groups` sections of an import (#1324), without a
 * database: what a file plans against a realm's roles and groups, what each
 * change needs, what is refused, and an in-memory realm the apply writes
 * that then plans no change against the same file. No file names an account.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const TX = { transaction: true } as unknown as ImportTransaction;
const ACTOR = {
  type: 'user',
  id: '018f2d6e-8a8b-7c3d-9e0f-0000000000aa',
} as const;

const APP = {
  client_id: 'app',
  name: 'App',
  grant_types: ['authorization_code', 'refresh_token'],
  redirect_uris: ['https://app.example.com/callback'],
  scopes: ['openid', 'profile'],
};

/** A client the operator manages, which a client role may name. */
const DESK = {
  client_id: 'desk',
  name: 'Desk',
  grant_types: ['authorization_code'],
  redirect_uris: ['https://desk.example.com/callback'],
  scopes: ['openid'],
};

function stateOf(edit: Partial<ImportState> = {}): ImportState {
  return {
    realmId: REALM,
    realmName: 'acme',
    policiesVersion: 3,
    policies: {},
    setSecrets: [],
    clients: parseRealmFile({ realm: 'acme', clients: [DESK] }).clients ?? [],
    unmanagedClients: new Map([['dev-app', 'a client a developer owns']]),
    agentTypes: new Set(),
    scopes: [],
    roles: [],
    groups: [],
    resources: [],
    unmanagedResources: new Map(),
    approvedResources: new Set(),
    mappers: [],
    identityProviders: [],
    unmanagedIdentityProviders: new Map(),
    reservedClientId: () => undefined,
    ...edit,
  };
}

const fileOf = (sections: Record<string, unknown>) =>
  parseRealmFile({ realm: 'acme', ...sections });

const planOf = (
  state: ImportState,
  sections: Record<string, unknown>,
  prune = false
) => planImport(state, fileOf(sections), { prune });

const summary = (plan: ImportPlan) =>
  plan.changes.map(
    ({ section, key, path, op, class: cls, permissions, direction }) => [
      section,
      key,
      path,
      op,
      cls,
      permissions,
      direction,
    ]
  );

const ADMIN: RealmFileRole = { role: 'admin', description: 'Runs the shop' };
const VIEWER: RealmFileRole = { role: 'viewer' };
const DESK_EDITOR: RealmFileRole = { role: 'editor', client_id: 'desk' };
const STAFF: RealmFileGroup = {
  group: 'Staff',
  default: false,
  attributes: { department: 'ops' },
  roles: [{ role: 'viewer' }],
};

describe('the roles section (#1324)', () => {
  it('creates a role as a write, and changes or deletes one as a security change', () => {
    const state = stateOf({ roles: [ADMIN, VIEWER] });
    const plan = planOf(
      state,
      {
        roles: [
          { role: 'admin', description: 'Runs everything' },
          { role: 'auditor' },
        ],
      },
      true
    );
    expect(summary(plan)).toEqual([
      [
        'roles',
        'admin',
        'description',
        'update',
        'security',
        ['roles.security'],
        'neutral',
      ],
      ['roles', 'auditor', '', 'create', 'write', ['roles.write'], 'neutral'],
      [
        'roles',
        'viewer',
        '',
        'delete',
        'security',
        ['roles.security'],
        'tightening',
      ],
    ]);
    expect(plan.changes[2]?.effects).toEqual(['token-content']);
    expect(plan.class).toBe('security');
  });

  it('keeps a role the file leaves out unless the import prunes', () => {
    const plan = planOf(stateOf({ roles: [ADMIN, VIEWER] }), {
      roles: [ADMIN],
    });
    expect(plan.changes).toEqual([]);
  });

  it('a role of create only is a write that needs no approval', () => {
    const plan = planOf(stateOf(), { roles: [VIEWER] });
    expect(plan.class).toBe('write');
    expect(plan.approvalRequired).toBe(false);
    expect(plan.permissions).toEqual(['roles.write']);
  });

  it('matches a client role by its client and its name, apart from a realm role of the name', () => {
    const plan = planOf(stateOf({ roles: [{ role: 'editor' }] }), {
      roles: [{ role: 'editor' }, DESK_EDITOR],
    });
    expect(summary(plan)).toEqual([
      [
        'roles',
        'desk/editor',
        '',
        'create',
        'write',
        ['roles.write'],
        'neutral',
      ],
    ]);
  });

  it('lets a client role name a client of the realm the operator manages, or one the file creates', () => {
    const plan = planOf(stateOf(), {
      clients: [APP],
      roles: [DESK_EDITOR, { role: 'reader', client_id: 'app' }],
    });
    expect(
      plan.changes
        .filter((change) => change.section === 'roles')
        .map((c) => c.key)
    ).toEqual(['app/reader', 'desk/editor']);
  });

  it('refuses a client role of a client the realm does not hold', () => {
    expect(() =>
      planOf(stateOf(), { roles: [{ role: 'editor', client_id: 'nobody' }] })
    ).toThrow(ImportPlanError);
    try {
      planOf(stateOf(), {
        roles: [VIEWER, { role: 'editor', client_id: 'nobody' }],
      });
      expect.unreachable();
    } catch (error) {
      expect((error as ImportPlanError).issues).toEqual([
        {
          pointer: '/roles/1/client_id',
          message:
            'names no client of the realm, and the file creates none of this client_id',
        },
      ]);
    }
  });

  it('refuses a client role of a client no realm file names, as roles.create does', () => {
    try {
      planOf(stateOf(), { roles: [{ role: 'editor', client_id: 'dev-app' }] });
      expect.unreachable();
    } catch (error) {
      expect((error as ImportPlanError).issues).toEqual([
        {
          pointer: '/roles/0/client_id',
          message:
            'names a client a developer owns: a client role belongs to a client the operator manages, as a realm file names it',
        },
      ]);
    }
  });

  it("leaves a deleted client's roles to the client's deletion, and refuses one the file lists", () => {
    const client = fileOf({ clients: [APP] }).clients?.[0];
    const state = stateOf({
      clients: client === undefined ? [] : [client],
      roles: [{ role: 'reader', client_id: 'app' }],
    });
    const plan = planOf(state, { clients: [], roles: [] }, true);
    expect(
      summary(plan).map(([section, key, , op]) => [section, key, op])
    ).toEqual([['clients', 'app', 'delete']]);
    expect(() =>
      planOf(
        state,
        { clients: [], roles: [{ role: 'reader', client_id: 'app' }] },
        true
      )
    ).toThrow('names a client the import deletes');
  });
});

describe('the groups section (#1324)', () => {
  it('creates, changes member by member and deletes groups, each a security change', () => {
    const state = stateOf({
      roles: [ADMIN, VIEWER],
      groups: [
        STAFF,
        { group: 'Old', default: false, attributes: {}, roles: [] },
      ],
    });
    const plan = planOf(
      state,
      {
        groups: [
          {
            group: 'Staff',
            default: true,
            roles: [{ role: 'admin' }, { role: 'viewer' }],
          },
          { group: 'New', description: 'Fresh' },
        ],
      },
      true
    );
    expect(summary(plan)).toEqual([
      [
        'groups',
        'New',
        '',
        'create',
        'security',
        ['groups.security'],
        'neutral',
      ],
      [
        'groups',
        'Old',
        '',
        'delete',
        'security',
        ['groups.security'],
        'tightening',
      ],
      [
        'groups',
        'Staff',
        'default',
        'update',
        'security',
        ['groups.security'],
        'loosening',
      ],
      [
        'groups',
        'Staff',
        'attributes',
        'update',
        'security',
        ['groups.security'],
        'loosening',
      ],
      [
        'groups',
        'Staff',
        'roles',
        'update',
        'security',
        ['groups.security'],
        'loosening',
      ],
    ]);
    expect(
      plan.changes.every((change) => change.effects.includes('token-content'))
    ).toBe(true);
    expect(plan.changes[4]).toMatchObject({
      before: [{ role: 'viewer' }],
      after: [{ role: 'admin' }, { role: 'viewer' }],
    });
  });

  it('a default group created loosens, and one roles removed from tightens', () => {
    const plan = planOf(stateOf({ roles: [VIEWER], groups: [STAFF] }), {
      groups: [
        { ...STAFF, roles: [] },
        { group: 'Everyone', default: true },
      ],
    });
    expect(
      summary(plan).map(([, key, path, , , , direction]) => [
        key,
        path,
        direction,
      ])
    ).toEqual([
      ['Everyone', '', 'loosening'],
      ['Staff', 'roles', 'tightening'],
    ]);
  });

  it('refuses a group that carries a role the realm will not hold', () => {
    try {
      planOf(stateOf({ roles: [VIEWER] }), {
        roles: [VIEWER],
        groups: [
          { group: 'Staff', roles: [{ role: 'viewer' }, { role: 'ghost' }] },
        ],
      });
      expect.unreachable();
    } catch (error) {
      expect(
        (error as ImportPlanError).issues.map((issue) => issue.pointer)
      ).toEqual(['/groups/0/roles/1']);
    }
    // A role the pruning import deletes is no role the group can carry.
    expect(() =>
      planOf(
        stateOf({ roles: [ADMIN, VIEWER] }),
        {
          roles: [VIEWER],
          groups: [{ group: 'Staff', roles: [{ role: 'admin' }] }],
        },
        true
      )
    ).toThrow(ImportPlanError);
    // A role the file creates is one.
    expect(
      planOf(stateOf(), {
        roles: [DESK_EDITOR],
        groups: [
          { group: 'Staff', roles: [{ role: 'editor', client_id: 'desk' }] },
        ],
      }).changes.map((change) => change.op)
    ).toEqual(['create', 'create']);
  });

  it('the format refuses a group that lists a role twice, or names another group', () => {
    expect(() =>
      fileOf({
        groups: [
          { group: 'Staff', roles: [{ role: 'viewer' }, { role: 'viewer' }] },
        ],
      })
    ).toThrow('listed already');
    expect(() =>
      fileOf({ groups: [{ group: 'Staff', parent: 'All' }] })
    ).toThrow();
    expect(() =>
      fileOf({ groups: [{ group: 'Staff', members: ['someone'] }] })
    ).toThrow();
    expect(() =>
      fileOf({ roles: [{ role: 'admin', composites: ['viewer'] }] })
    ).toThrow();
    expect(() =>
      fileOf({ roles: [{ role: 'admin', users: ['someone'] }] })
    ).toThrow();
  });
});

describe("a realm's roles and groups exported", () => {
  it('write every role and group, and plan no change imported back', () => {
    const state = stateOf({
      roles: [
        realmFileRoleOf({ name: 'viewer', clientId: null, description: null }),
        realmFileRoleOf({
          name: 'editor',
          clientId: 'desk',
          description: 'Edits',
        }),
      ],
      groups: [
        realmFileGroupOf(
          {
            name: 'Staff',
            description: null,
            isDefault: true,
            attributes: { b: '2', a: '1' },
          },
          [
            { name: 'editor', clientId: 'desk' },
            { name: 'viewer', clientId: null },
          ]
        ),
      ],
    });
    const file = exportRealmFile(state, [ROLES_SECTION, GROUPS_SECTION]);
    expect(file.roles).toEqual([
      { role: 'editor', client_id: 'desk', description: 'Edits' },
      { role: 'viewer' },
    ]);
    expect(file.groups).toEqual([
      {
        group: 'Staff',
        default: true,
        attributes: { a: '1', b: '2' },
        roles: [{ role: 'editor', client_id: 'desk' }, { role: 'viewer' }],
      },
    ]);
    expect(planImport(state, file, { prune: true }).changes).toEqual([]);
    // No account is named: neither who holds a role nor who belongs to a group.
    expect(JSON.stringify(file)).not.toMatch(/user|member/i);
  });
});

interface FakeRole {
  id: string;
  name: string;
  description: string | null;
  clientId: string | null;
  oauthClientId: string | null;
  version: number;
}

interface FakeGroup {
  id: string;
  name: string;
  description: string | null;
  attributes: Record<string, string>;
  isDefault: boolean;
  version: number;
  roles: Set<string>;
}

let ids = 0;
const nextId = () =>
  `018f2d6e-8a8b-7c3d-9e0f-${String(++ids).padStart(12, '0')}`;

/** An in-memory realm of roles and groups, and the one client `desk`. */
class FakeRealm {
  readonly roles = new Map<string, FakeRole>();
  readonly groups = new Map<string, FakeGroup>();
  readonly writes: string[] = [];

  role(
    name: string,
    clientId: string | null = null,
    description: string | null = null
  ) {
    const id = nextId();
    this.roles.set(id, {
      id,
      name,
      description,
      clientId,
      oauthClientId: clientId === null ? null : `${clientId}-row`,
      version: 1,
    });
    return id;
  }

  group(name: string, roleIds: string[] = [], isDefault = false) {
    const id = nextId();
    this.groups.set(id, {
      id,
      name,
      description: null,
      attributes: {},
      isDefault,
      version: 1,
      roles: new Set(roleIds),
    });
    return id;
  }

  private rolesOf(group: FakeGroup) {
    return [...group.roles].map((id) => this.roles.get(id) as FakeRole);
  }

  state(): ImportState {
    return stateOf({
      roles: [...this.roles.values()].map(realmFileRoleOf),
      groups: [...this.groups.values()].map((group) =>
        realmFileGroupOf(group, this.rolesOf(group))
      ),
    });
  }

  dependencies(): ApplyPlanDependencies {
    const check = (realmId: string, tx: unknown) =>
      expect([realmId, tx]).toEqual([REALM, TX]);
    return {
      repositories: {
        oauthClients: {
          findByClientId: async (
            realmId: string,
            clientId: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            return clientId === 'desk'
              ? { id: 'desk-row', clientId }
              : undefined;
          },
        },
        roles: {
          listByRealm: async (realmId: string, tx: unknown) => {
            check(realmId, tx);
            return [...this.roles.values()];
          },
          findByIdForUpdate: async (
            realmId: string,
            id: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            return this.roles.get(id);
          },
          create: async (
            realmId: string,
            data: {
              name: string;
              description: string | null;
              oauthClientId: string | null;
            },
            tx: unknown
          ) => {
            check(realmId, tx);
            const id = this.role(
              data.name,
              data.oauthClientId === null ? null : 'desk',
              data.description
            );
            this.writes.push(`role.create ${data.name}`);
            return this.roles.get(id);
          },
          update: async (
            realmId: string,
            id: string,
            settings: { name: string; description: string | null },
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const role = this.roles.get(id);
            if (role === undefined || role.version !== version)
              return undefined;
            Object.assign(role, settings, { version: version + 1 });
            this.writes.push(`role.update ${role.name}`);
            return role;
          },
          delete: async (
            realmId: string,
            id: string,
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const role = this.roles.get(id);
            if (role === undefined || role.version !== version) return false;
            this.roles.delete(id);
            for (const group of this.groups.values()) group.roles.delete(id);
            this.writes.push(`role.delete ${role.name}`);
            return true;
          },
        },
        groups: {
          listByRealm: async (realmId: string, tx: unknown) => {
            check(realmId, tx);
            return [...this.groups.values()];
          },
          findByIdForUpdate: async (
            realmId: string,
            id: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            return this.groups.get(id);
          },
          rolesOf: async (realmId: string, id: string, tx: unknown) => {
            check(realmId, tx);
            return this.rolesOf(this.groups.get(id) as FakeGroup);
          },
          create: async (
            realmId: string,
            settings: Omit<FakeGroup, 'id' | 'version' | 'roles'>,
            tx: unknown
          ) => {
            check(realmId, tx);
            const id = this.group(settings.name, [], settings.isDefault);
            Object.assign(this.groups.get(id) as FakeGroup, settings);
            this.writes.push(`group.create ${settings.name}`);
            return this.groups.get(id);
          },
          update: async (
            realmId: string,
            id: string,
            settings: Omit<FakeGroup, 'id' | 'version' | 'roles'>,
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const group = this.groups.get(id);
            if (group === undefined || group.version !== version)
              return undefined;
            Object.assign(group, settings, { version: version + 1 });
            this.writes.push(`group.update ${group.name}`);
            return group;
          },
          delete: async (
            realmId: string,
            id: string,
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const group = this.groups.get(id);
            if (group === undefined || group.version !== version) return false;
            this.groups.delete(id);
            this.writes.push(`group.delete ${group.name}`);
            return true;
          },
          addRole: async (
            realmId: string,
            groupId: string,
            roleId: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            const group = this.groups.get(groupId) as FakeGroup;
            group.roles.add(roleId);
            this.writes.push(
              `group.addRole ${group.name} ${this.roles.get(roleId)?.name}`
            );
            return true;
          },
          removeRole: async (
            realmId: string,
            groupId: string,
            roleId: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            const group = this.groups.get(groupId) as FakeGroup;
            group.roles.delete(roleId);
            this.writes.push(
              `group.removeRole ${group.name} ${this.roles.get(roleId)?.name}`
            );
            return true;
          },
        },
      } as unknown as ApplyPlanDependencies['repositories'],
      policyStore: { update: async () => ({}) as never },
      profileFields: async () => new Set<string>(),
      hashSecret: async (secret) => `hash:${secret}`,
      emit: async () => undefined,
    };
  }

  apply(plan: ImportPlan) {
    return applyPlan(TX, plan, ACTOR, this.dependencies());
  }
}

describe('applying roles and groups (#1324)', () => {
  it('writes roles before groups, and the realm then plans no change against the file', async () => {
    const realm = new FakeRealm();
    const viewer = realm.role('viewer');
    realm.role('legacy');
    realm.group('Staff', [viewer]);
    realm.group('Old');
    const sections = {
      roles: [
        { role: 'viewer', description: 'Reads' },
        { role: 'editor', client_id: 'desk' },
      ],
      groups: [
        {
          group: 'Staff',
          default: true,
          attributes: { department: 'ops' },
          roles: [{ role: 'editor', client_id: 'desk' }],
        },
        { group: 'Everyone', default: true, roles: [{ role: 'viewer' }] },
      ],
    };
    const plan = planOf(realm.state(), sections, true);
    await realm.apply(plan);
    expect(realm.writes).toEqual([
      'role.create editor',
      'role.delete legacy',
      'role.update viewer',
      'group.create Everyone',
      'group.addRole Everyone viewer',
      'group.delete Old',
      'group.update Staff',
      'group.removeRole Staff viewer',
      'group.addRole Staff editor',
    ]);
    expect(planOf(realm.state(), sections, true).changes).toEqual([]);
  });

  it('deletes a role a group carries, with the group kept or pruned, and then plans no change', async () => {
    const realm = new FakeRealm();
    const viewer = realm.role('viewer');
    const legacy = realm.role('legacy');
    realm.group('Staff', [viewer, legacy]);
    realm.group('Old', [legacy]);
    // The only file that retires the role: no group may still carry it.
    const sections = {
      roles: [{ role: 'viewer' }],
      groups: [{ group: 'Staff', roles: [{ role: 'viewer' }] }],
    };
    const plan = planOf(realm.state(), sections, true);
    expect(
      plan.changes.map(
        ({ section, key, path, op }) => `${op} ${section} ${key} ${path}`
      )
    ).toEqual(
      expect.arrayContaining([
        'delete roles legacy ',
        'delete groups Old ',
        'update groups Staff roles',
      ])
    );
    // Deleting the role takes the groups' hold of it with it before the
    // groups step reads them: the step still applies the plan.
    await realm.apply(plan);
    expect(realm.writes).toEqual(['role.delete legacy', 'group.delete Old']);
    expect(planOf(realm.state(), sections, true).changes).toEqual([]);
  });

  it('refuses a plan whose role or group moved since it was made, and writes nothing more', async () => {
    const realm = new FakeRealm();
    const viewer = realm.role('viewer');
    const plan = planOf(realm.state(), {
      roles: [{ role: 'viewer', description: 'Reads' }],
    });
    (realm.roles.get(viewer) as FakeRole).description = 'Changed meanwhile';
    await expect(realm.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);
    expect(realm.writes).toEqual([]);

    const groups = new FakeRealm();
    const staff = groups.group('Staff');
    const groupPlan = planOf(groups.state(), {
      groups: [{ group: 'Staff', default: true }],
    });
    (groups.groups.get(staff) as FakeGroup).isDefault = true;
    await expect(groups.apply(groupPlan)).rejects.toBeInstanceOf(
      PlanChangedError
    );
    expect(groups.writes).toEqual([]);

    // A role the group came to carry since the plan is no role the import deleted.
    const carried = new FakeRealm();
    const reader = carried.role('reader');
    const writer = carried.role('writer');
    const team = carried.group('Team', [reader]);
    const carriedPlan = planOf(carried.state(), {
      roles: [{ role: 'reader' }, { role: 'writer' }],
      groups: [{ group: 'Team', roles: [] }],
    });
    (carried.groups.get(team) as FakeGroup).roles.add(writer);
    await expect(carried.apply(carriedPlan)).rejects.toBeInstanceOf(
      PlanChangedError
    );
    expect(carried.writes).toEqual([]);
  });
});
