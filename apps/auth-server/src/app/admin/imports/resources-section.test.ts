import { parseRealmFile, type RealmFileResource } from '@qauth-labs/realm-file';
import { describe, expect, it } from 'vitest';

import { exportRealmFile } from '../exports/realm-file';
import {
  applyPlan,
  type ApplyPlanDependencies,
  type ImportTransaction,
} from './apply';
import { PlanChangedError } from './errors';
import {
  environmentBoundPaths,
  type ImportPlan,
  planImport,
  withheldFile,
} from './plan';
import { RESOURCES_SECTION } from './resources-section';
import { ImportPlanError, type ImportState } from './section';
import { realmFileResourceOf } from './state';

/**
 * The `resources` section of an import (#1087, #605), without a database:
 * what a file plans against the resources the operator registers, what each
 * change needs, that a developer's resource server is never the file's, the
 * export, the values a promotion withholds, and an in-memory registry the
 * apply writes that then plans no change against the same file.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const TX = { transaction: true } as unknown as ImportTransaction;
const ACTOR = {
  type: 'user',
  id: '018f2d6e-8a8b-7c3d-9e0f-0000000000aa',
} as const;

const NOTES: RealmFileResource = {
  resource: 'https://notes.example.com/mcp',
  scopes: [
    { scope: 'notes:read', text: { en: 'Read your notes' }, sensitive: false },
  ],
  clients: ['notes-app'],
};
const FILES: RealmFileResource = {
  resource: 'https://files.example.com/mcp',
  scopes: [
    { scope: 'files:read', text: { en: 'Read your files' }, sensitive: false },
  ],
  clients: 'any_client',
};
const DEVELOPERS = 'https://dev.example.com/mcp';

function stateOf(
  resources: readonly RealmFileResource[] = [],
  unmanaged: Record<string, string> = {}
): ImportState {
  return {
    realmId: REALM,
    realmName: 'acme',
    policiesVersion: 3,
    policies: {},
    setSecrets: [],
    clients: [],
    unmanagedClients: new Map(),
    agentTypes: new Set(),
    scopes: [],
    roles: [],
    groups: [],
    resources,
    unmanagedResources: new Map(Object.entries(unmanaged)),
    approvedResources: new Set(),
    mappers: [],
    identityProviders: [],
    unmanagedIdentityProviders: new Map(),
    reservedClientId: () => undefined,
  };
}

const fileOf = (resources: unknown[]) =>
  parseRealmFile({ realm: 'acme', resources });

const planOf = (state: ImportState, resources: unknown[], prune = false) =>
  planImport(state, fileOf(resources), { prune });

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

describe('the resources section (#1087, #605)', () => {
  it('registers, changes and removes a resource, each a security change with token-content', () => {
    const plan = planOf(
      stateOf([NOTES, FILES]),
      [
        {
          ...NOTES,
          scopes: [
            ...NOTES.scopes,
            {
              scope: 'notes:write',
              text: { en: 'Change your notes' },
              sensitive: true,
            },
          ],
          clients: 'any_client',
          access_token_signing_alg: 'RS256',
        },
        {
          resource: 'https://mail.example.com/mcp',
          scopes: [{ scope: 'mail:read', text: { en: 'Read your mail' } }],
          clients: ['mail-app'],
        },
      ],
      true
    );
    expect(summary(plan)).toEqual([
      [
        'resources',
        FILES.resource,
        '',
        'delete',
        'security',
        ['resourceServers.security'],
        'loosening',
      ],
      [
        'resources',
        'https://mail.example.com/mcp',
        '',
        'create',
        'security',
        ['resourceServers.security'],
        'loosening',
      ],
      [
        'resources',
        NOTES.resource,
        'scopes',
        'update',
        'security',
        ['resourceServers.security'],
        'loosening',
      ],
      [
        'resources',
        NOTES.resource,
        'clients',
        'update',
        'security',
        ['resourceServers.security'],
        'loosening',
      ],
      [
        'resources',
        NOTES.resource,
        'access_token_signing_alg',
        'update',
        'security',
        ['resourceServers.security'],
        'neutral',
      ],
    ]);
    for (const change of plan.changes)
      expect(change.effects).toEqual(['token-content']);
    expect(plan.class).toBe('security');
  });

  it('plans a status as a security change and a name as a write, and reads either left out as none and approved', () => {
    const state = stateOf([{ ...NOTES, name: 'Notes', status: 'pending' }]);
    const plan = planOf(state, [
      { ...NOTES, name: 'My notes', status: 'approved' },
    ]);
    expect(summary(plan)).toEqual([
      [
        'resources',
        NOTES.resource,
        'name',
        'update',
        'write',
        ['resourceServers.security'],
        'neutral',
      ],
      [
        'resources',
        NOTES.resource,
        'status',
        'update',
        'security',
        ['resourceServers.security'],
        'loosening',
      ],
    ]);
    expect(plan.changes.map(({ effects }) => effects)).toEqual([
      [],
      ['token-content'],
    ]);
    expect(
      planOf(state, [NOTES]).changes.map(({ path, before, after }) => [
        path,
        before,
        after,
      ])
    ).toEqual([
      ['name', 'Notes', null],
      ['status', 'pending', 'approved'],
    ]);
    expect(
      planOf(stateOf([NOTES]), [{ ...NOTES, status: 'disabled' }]).changes.map(
        ({ path, direction }) => [path, direction]
      )
    ).toEqual([['status', 'tightening']]);
    expect(
      planOf(stateOf([NOTES]), [{ ...NOTES, status: 'approved' }]).changes
    ).toEqual([]);
  });

  it('keeps a resource the file leaves out unless the import prunes, and a file without the section changes none', () => {
    expect(planOf(stateOf([NOTES, FILES]), [NOTES]).changes).toEqual([]);
    expect(
      planImport(stateOf([NOTES]), parseRealmFile({ realm: 'acme' }), {
        prune: true,
      }).changes
    ).toEqual([]);
  });

  it('reads the scopes and the clients as sets, and a left-out flag or algorithm as its default', () => {
    const state = stateOf([
      {
        ...NOTES,
        scopes: [
          {
            scope: 'notes:write',
            text: { en: 'Change your notes' },
            sensitive: false,
          },
          ...NOTES.scopes,
        ],
        clients: ['b-app', 'a-app'],
      },
    ]);
    expect(
      planOf(state, [
        {
          resource: NOTES.resource,
          scopes: [
            { scope: 'notes:read', text: { en: 'Read your notes' } },
            { scope: 'notes:write', text: { en: 'Change your notes' } },
          ],
          clients: ['a-app', 'b-app'],
        },
      ]).changes
    ).toEqual([]);
  });

  it("refuses a file that lists a developer's resource server, and never removes one", () => {
    const state = stateOf([NOTES], {
      [DEVELOPERS]: 'a resource server a developer registered',
    });
    expect(() => planOf(state, [{ ...NOTES, resource: DEVELOPERS }])).toThrow(
      ImportPlanError
    );
    try {
      planOf(state, [NOTES, { ...NOTES, resource: DEVELOPERS }]);
    } catch (error) {
      expect((error as ImportPlanError).issues).toEqual([
        {
          pointer: '/resources/1/resource',
          message:
            'names a resource server of the realm that no realm file describes (a resource server a developer registered): an import never takes it over',
        },
      ]);
    }
    // Not in the state's resources, so a pruning import has nothing of it to remove.
    expect(planOf(state, [], true).changes.map(({ key }) => key)).toEqual([
      NOTES.resource,
    ]);
  });

  it('exports every resource the operator registers by indicator, and the export plans no change', () => {
    const disabled = { ...NOTES, name: 'Notes', status: 'disabled' as const };
    const state = stateOf(
      [disabled, { ...FILES, access_token_signing_alg: 'ML-DSA-65' }],
      {
        [DEVELOPERS]: 'a resource server a developer registered',
      }
    );
    const file = exportRealmFile(state, [RESOURCES_SECTION]);
    expect(file.resources).toEqual([
      { ...FILES, access_token_signing_alg: 'ML-DSA-65' },
      disabled,
    ]);
    expect(planImport(state, file, { prune: true }).changes).toEqual([]);
    expect(exportRealmFile(stateOf(), [RESOURCES_SECTION]).resources).toEqual(
      []
    );
  });

  it('withholds the registration or removal of a resource on http or a loopback host from a promotion', () => {
    const local = { ...NOTES, resource: 'http://localhost:8088/mcp' };
    const state = stateOf([
      FILES,
      { ...FILES, resource: 'https://127.0.0.1/mcp' },
    ]);
    const file = fileOf([FILES, local, NOTES]);
    const bound = environmentBoundPaths(state, file, { prune: true });
    expect(bound).toEqual([
      {
        path: '/resources/http:~1~1localhost:8088~1mcp',
        reason:
          'registers the resource http://localhost:8088/mcp, whose indicator uses http or a loopback host',
      },
      {
        path: '/resources/https:~1~1127.0.0.1~1mcp',
        reason:
          'removes the resource https://127.0.0.1/mcp, whose indicator uses http or a loopback host',
      },
    ]);
    const withheld = withheldFile(
      state,
      file,
      new Set(bound.map(({ path }) => path)),
      {
        prune: true,
      }
    );
    const plan = planImport(state, withheld, { prune: true });
    expect(summary(plan).map(([, key, , op]) => [key, op])).toEqual([
      [NOTES.resource, 'create'],
    ]);
  });
});

interface FakeResource {
  id: string;
  resource: string;
  scopes: { scope: string; text: Record<string, string>; sensitive: boolean }[];
  anyClient: boolean;
  clientIds: string[];
  accessTokenSigningAlg: string | null;
  name: string | null;
  status: string | null;
  ownerUserId: string | null;
  version: number;
}

let ids = 0;
const nextId = () =>
  `018f2d6e-8a8b-7c3d-9e0f-${String(++ids).padStart(12, '0')}`;

type Settings = Pick<
  FakeResource,
  'scopes' | 'anyClient' | 'clientIds' | 'accessTokenSigningAlg'
> & {
  readonly name?: string | null;
  readonly status?: string;
};

/** An in-memory registry of the realm's protected resources. */
class FakeRegistry {
  readonly rows = new Map<string, FakeResource>();
  readonly writes: string[] = [];

  add(entry: RealmFileResource, extra: Partial<FakeResource> = {}): string {
    const id = nextId();
    this.rows.set(id, {
      id,
      resource: entry.resource,
      scopes: entry.scopes.map((scope) => ({
        ...scope,
        sensitive: scope.sensitive === true,
      })),
      anyClient: entry.clients === 'any_client',
      clientIds: entry.clients === 'any_client' ? [] : [...entry.clients],
      accessTokenSigningAlg: entry.access_token_signing_alg ?? null,
      name: null,
      status: null,
      ownerUserId: null,
      version: 1,
      ...extra,
    });
    return id;
  }

  state(): ImportState {
    const rows = [...this.rows.values()];
    return stateOf(
      rows
        .filter((row) => row.ownerUserId === null)
        .map((row) => realmFileResourceOf(row as never)),
      Object.fromEntries(
        rows
          .filter((row) => row.ownerUserId !== null)
          .map((row) => [
            row.resource,
            'a resource server a developer registered',
          ])
      )
    );
  }

  byResource(resource: string): FakeResource | undefined {
    return [...this.rows.values()].find((row) => row.resource === resource);
  }

  dependencies(): ApplyPlanDependencies {
    const check = (realmId: string, tx: unknown) =>
      expect([realmId, tx]).toEqual([REALM, TX]);
    return {
      repositories: {
        protectedResources: {
          findByResource: async (
            realmId: string,
            resource: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            return this.byResource(resource);
          },
          findByIdForUpdate: async (
            realmId: string,
            id: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            return this.rows.get(id);
          },
          create: async (
            realmId: string,
            resource: string,
            settings: Settings,
            tx: unknown
          ) => {
            check(realmId, tx);
            if (this.byResource(resource) !== undefined) return undefined;
            const id = nextId();
            this.rows.set(id, {
              id,
              resource,
              ...settings,
              scopes: settings.scopes.map((scope) => ({ ...scope })),
              name: settings.name ?? null,
              status: settings.status ?? 'approved',
              ownerUserId: null,
              version: 1,
            });
            this.writes.push(`create ${resource} ${settings.status}`);
            return this.rows.get(id);
          },
          update: async (
            realmId: string,
            id: string,
            settings: Settings,
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const row = this.rows.get(id);
            if (row === undefined || row.version !== version) return undefined;
            Object.assign(row, settings, { version: version + 1 });
            this.writes.push(`update ${row.resource}`);
            return row;
          },
          delete: async (
            realmId: string,
            id: string,
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const row = this.rows.get(id);
            if (row === undefined || row.version !== version) return false;
            this.rows.delete(id);
            this.writes.push(`delete ${row.resource}`);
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

describe('applying the resources (#1087, #605)', () => {
  it("writes each change, the file's name and status too, and the registry then plans no change against the file", async () => {
    const registry = new FakeRegistry();
    registry.add(FILES);
    registry.add(NOTES, { name: 'Notes', status: 'disabled' });
    registry.add(
      { ...NOTES, resource: DEVELOPERS },
      { ownerUserId: ACTOR.id, status: 'pending' }
    );
    const resources = [
      { ...NOTES, clients: 'any_client', name: 'Notes', status: 'disabled' },
      { ...FILES, resource: 'https://mail.example.com/mcp' },
      {
        ...FILES,
        resource: 'https://chat.example.com/mcp',
        name: 'Chat',
        status: 'pending',
      },
    ];
    await registry.apply(planOf(registry.state(), resources, true));
    expect(registry.writes).toEqual([
      'create https://chat.example.com/mcp pending',
      'delete https://files.example.com/mcp',
      'create https://mail.example.com/mcp approved',
      'update https://notes.example.com/mcp',
    ]);
    expect(registry.byResource('https://chat.example.com/mcp')).toMatchObject({
      name: 'Chat',
    });
    expect(registry.byResource('https://mail.example.com/mcp')).toMatchObject({
      name: null,
    });
    expect(registry.byResource(NOTES.resource)).toMatchObject({
      name: 'Notes',
      status: 'disabled',
      anyClient: true,
      clientIds: [],
    });
    expect(registry.byResource(DEVELOPERS)).toMatchObject({
      status: 'pending',
      version: 1,
    });
    expect(planOf(registry.state(), resources, true).changes).toEqual([]);

    // A file that leaves them out approves the resource and clears its name.
    await registry.apply(
      planOf(registry.state(), [{ ...NOTES, clients: 'any_client' }])
    );
    expect(registry.byResource(NOTES.resource)).toMatchObject({
      name: null,
      status: 'approved',
    });
  });

  it('refuses a plan whose resource moved since, or became a developer’s', async () => {
    const registry = new FakeRegistry();
    const id = registry.add(NOTES);
    const plan = planOf(registry.state(), [
      { ...NOTES, clients: 'any_client' },
    ]);
    (registry.rows.get(id) as FakeResource).clientIds = ['other-app'];
    await expect(registry.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);

    const taken = new FakeRegistry();
    const takenId = taken.add(NOTES);
    const takenPlan = planOf(taken.state(), [
      { ...NOTES, clients: 'any_client' },
    ]);
    (taken.rows.get(takenId) as FakeResource).ownerUserId = ACTOR.id;
    await expect(taken.apply(takenPlan)).rejects.toBeInstanceOf(
      PlanChangedError
    );
    expect(taken.writes).toEqual([]);
  });
});
