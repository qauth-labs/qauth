import {
  parseRealmFile,
  type RealmFileClient,
  type RealmFileMapper,
  type RealmFileResource,
  type RealmFileScope,
} from '@qauth-labs/realm-file';
import {
  checkTokenMapper,
  MAX_TOKEN_MAPPERS_PER_ATTACHMENT,
} from '@qauth-labs/shared-claim-mappers';
import { defined } from '@qauth-labs/shared-testing/defined';
import { describe, expect, it } from 'vitest';

import { exportRealmFile } from '../exports/realm-file';
import {
  applyPlan,
  type ApplyPlanDependencies,
  type ImportTransaction,
} from './apply';
import { ImportApplyError, PlanChangedError } from './errors';
import { MAPPERS_SECTION } from './mappers-section';
import { type ImportPlan, planImport } from './plan';
import { ImportPlanError, type ImportState } from './section';
import { realmFileMapperOf } from './state';

/**
 * The `mappers` section of an import (#704), without a database: what a
 * file plans against a realm's token mappers, what each change needs, the
 * attachments and resources a mapper may name once the file is applied, the
 * limit per attachment, the export, and an in-memory store the apply writes
 * that then plans no change against the same file.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const TX = { transaction: true } as unknown as ImportTransaction;
const ACTOR = {
  type: 'user',
  id: '018f2d6e-8a8b-7c3d-9e0f-0000000000aa',
} as const;

const ROLES = {
  type: 'role' as const,
  claim: ['roles'],
  tokens: ['access_token' as const],
};
const TIER = {
  type: 'constant' as const,
  claim: ['tier'],
  tokens: ['access_token' as const],
  value: 'gold',
};
const API = 'https://notes.example.com/api';

const client = (clientId: string) =>
  ({
    client_id: clientId,
    name: clientId,
    grant_types: ['authorization_code'],
    redirect_uris: [`https://${clientId}.example.com/callback`],
  }) as unknown as RealmFileClient;

const scope = (value: string): RealmFileScope => ({
  scope: value,
  text: { en: value },
  sensitive: false,
  clients: 'any_client',
});

const resource = (indicator: string): RealmFileResource => ({
  resource: indicator,
  scopes: [{ scope: 'notes:sync', text: { en: 'Sync your notes' } }],
  clients: 'any_client',
});

function stateOf(overrides: Partial<ImportState> = {}): ImportState {
  return {
    realmId: REALM,
    realmName: 'acme',
    policiesVersion: 3,
    policies: {},
    setSecrets: [],
    clients: [client('notes-web')],
    unmanagedClients: new Map([['dev-app', 'a client a developer owns']]),
    agentTypes: new Set(),
    scopes: [scope('notes:read')],
    roles: [],
    groups: [],
    resources: [],
    unmanagedResources: new Map(),
    approvedResources: new Set(),
    mappers: [],
    identityProviders: [],
    unmanagedIdentityProviders: new Map(),
    reservedClientId: () => undefined,
    ...overrides,
  };
}

const planOf = (
  state: ImportState,
  raw: Record<string, unknown>,
  prune = false
) => planImport(state, parseRealmFile({ realm: 'acme', ...raw }), { prune });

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

/** The issues of a plan the import refuses. */
function refusal(run: () => unknown) {
  try {
    run();
  } catch (error) {
    if (error instanceof ImportPlanError) return error.issues;
    throw error;
  }
  throw new Error('expected the plan to be refused');
}

describe('the mappers section (#704)', () => {
  it('adds, changes and removes a mapper, each a security change with token-content', () => {
    const state = stateOf({
      mappers: [
        { client_id: 'notes-web', name: 'Roles', definition: ROLES },
        { scope: 'notes:read', name: 'Old', definition: TIER },
      ],
    });
    const plan = planOf(
      state,
      {
        mappers: [
          {
            client_id: 'notes-web',
            name: 'Roles',
            definition: { ...ROLES, client: 'notes-web' },
          },
          { scope: 'notes:read', name: 'Tier', definition: TIER },
        ],
      },
      true
    );
    expect(summary(plan)).toEqual([
      [
        'mappers',
        'client:notes-web/Roles',
        'definition',
        'update',
        'security',
        ['mappers.security'],
        'loosening',
      ],
      [
        'mappers',
        'scope:notes:read/Old',
        '',
        'delete',
        'security',
        ['mappers.security'],
        'loosening',
      ],
      [
        'mappers',
        'scope:notes:read/Tier',
        '',
        'create',
        'security',
        ['mappers.security'],
        'loosening',
      ],
    ]);
    for (const change of plan.changes)
      expect(change.effects).toEqual(['token-content']);
    expect(plan.class).toBe('security');
    expect(plan.approvalRequired).toBe(true);
    expect(plan.permissions).toEqual(['mappers.security']);
    // A created mapper is shown whole: its attachment, name and definition.
    expect(plan.changes[2]?.after).toEqual({
      scope: 'notes:read',
      name: 'Tier',
      definition: TIER,
    });
    expect(plan.changes[0]?.before).toEqual(ROLES);
    expect(plan.changes[0]?.after).toEqual({ ...ROLES, client: 'notes-web' });
  });

  it('keeps a mapper the file leaves out unless the import prunes, and a file without the section changes none', () => {
    const state = stateOf({
      mappers: [{ client_id: 'notes-web', name: 'Roles', definition: ROLES }],
    });
    expect(planOf(state, { mappers: [] }).changes).toEqual([]);
    expect(planOf(state, {}, true).changes).toEqual([]);
    expect(summary(planOf(state, { mappers: [] }, true))).toEqual([
      [
        'mappers',
        'client:notes-web/Roles',
        '',
        'delete',
        'security',
        ['mappers.security'],
        'loosening',
      ],
    ]);
  });

  it("compares definitions in the mapper language's canonical form", () => {
    const state = stateOf({
      mappers: [
        {
          client_id: 'notes-web',
          name: 'Roles',
          definition: {
            tokens: ['id_token', 'access_token'],
            type: 'role',
            claim: ['roles'],
          },
        } as unknown as RealmFileMapper,
      ],
    });
    expect(
      planOf(state, {
        mappers: [
          {
            client_id: 'notes-web',
            name: 'Roles',
            definition: {
              type: 'role',
              claim: ['roles'],
              tokens: ['access_token', 'id_token'],
            },
          },
        ],
      }).changes
    ).toEqual([]);
  });

  it('names a renamed or moved mapper as one removed and one added', () => {
    const state = stateOf({
      mappers: [{ client_id: 'notes-web', name: 'Roles', definition: ROLES }],
    });
    const plan = planOf(
      state,
      { mappers: [{ scope: 'notes:read', name: 'Roles', definition: ROLES }] },
      true
    );
    expect(plan.changes.map(({ key, op }) => [key, op])).toEqual([
      ['client:notes-web/Roles', 'delete'],
      ['scope:notes:read/Roles', 'create'],
    ]);
  });

  it('attaches a mapper to a client or a scope the file creates', () => {
    const plan = planOf(stateOf(), {
      clients: [client('notes-web'), client('notes-cli')],
      scopes: [scope('notes:read'), scope('notes:write')],
      mappers: [
        { client_id: 'notes-cli', name: 'Roles', definition: ROLES },
        { scope: 'notes:write', name: 'Tier', definition: TIER },
      ],
    });
    expect(
      plan.changes
        .filter(({ section }) => section === 'mappers')
        .map(({ key }) => key)
    ).toEqual(['client:notes-cli/Roles', 'scope:notes:write/Tier']);
  });

  it('refuses a mapper of a client or a scope the realm will not hold, naming the entry', () => {
    const state = stateOf();
    const entry = (attachment: Record<string, string>) => ({
      mappers: [{ ...attachment, name: 'Roles', definition: ROLES }],
    });
    expect(
      refusal(() => planOf(state, entry({ client_id: 'nobody' })))
    ).toEqual([
      {
        pointer: '/mappers/0/client_id',
        message:
          'names no client of the realm, and the file creates none of this client_id',
      },
    ]);
    expect(
      refusal(() => planOf(state, entry({ client_id: 'dev-app' })))
    ).toEqual([
      expect.objectContaining({
        pointer: '/mappers/0/client_id',
        message: expect.stringContaining('a client a developer owns'),
      }),
    ]);
    expect(
      refusal(() => planOf(state, entry({ scope: 'notes:none' })))
    ).toEqual([
      {
        pointer: '/mappers/0/scope',
        message:
          'names no scope of the catalog, and the file adds none of this value',
      },
    ]);
    expect(
      refusal(() =>
        planOf(
          state,
          { clients: [], ...entry({ client_id: 'notes-web' }) },
          true
        )
      )
    ).toEqual([
      expect.objectContaining({
        pointer: '/mappers/0/client_id',
        message:
          'names a client the import deletes, which takes its mappers with it',
      }),
    ]);
    expect(
      refusal(() =>
        planOf(state, { scopes: [], ...entry({ scope: 'notes:read' }) }, true)
      )
    ).toEqual([
      expect.objectContaining({
        pointer: '/mappers/0/scope',
        message: expect.stringContaining('the import removes from the catalog'),
      }),
    ]);
  });

  it("leaves a deleted client's or scope's mappers to its deletion: no change of their own", () => {
    const state = stateOf({
      mappers: [
        { client_id: 'notes-web', name: 'Roles', definition: ROLES },
        { scope: 'notes:read', name: 'Tier', definition: TIER },
      ],
    });
    const plan = planOf(state, { clients: [], scopes: [], mappers: [] }, true);
    expect(plan.changes.filter(({ section }) => section === 'mappers')).toEqual(
      []
    );
    expect(plan.changes.map(({ section, op }) => [section, op])).toEqual([
      ['clients', 'delete'],
      ['scopes', 'delete'],
    ]);
  });

  it('checks an audience against the resources the realm registers and approves once the file is applied', () => {
    const audience = { type: 'audience', resource: API };
    const file = (raw: Record<string, unknown> = {}) => ({
      ...raw,
      mappers: [{ client_id: 'notes-web', name: 'API', definition: audience }],
    });
    const unregistered = [
      expect.objectContaining({
        pointer: '/mappers/0/definition/resource',
        message: expect.stringContaining(
          'does not register and approve once the import is applied'
        ),
      }),
    ];
    // Not registered: refused.
    expect(refusal(() => planOf(stateOf(), file()))).toEqual(unregistered);
    // Registered by the same file, approved: planned with it.
    expect(
      planOf(stateOf(), file({ resources: [resource(API)] })).changes.map(
        ({ section }) => section
      )
    ).toEqual(['resources', 'mappers']);
    // Registered by the file but pending: refused.
    expect(
      refusal(() =>
        planOf(
          stateOf(),
          file({ resources: [{ ...resource(API), status: 'pending' }] })
        )
      )
    ).toEqual(unregistered);
    // Approved now, a developer's or the operator's, and kept: planned.
    const approved = stateOf({ approvedResources: new Set([API]) });
    expect(planOf(approved, file()).changes).toHaveLength(1);
    const operators = stateOf({
      resources: [resource(API)],
      approvedResources: new Set([API]),
    });
    expect(
      planOf(operators, file({ resources: [resource(API)] }), true).changes
    ).toHaveLength(1);
    // Removed by a pruning import: refused.
    expect(
      refusal(() => planOf(operators, file({ resources: [] }), true))
    ).toEqual(unregistered);
  });

  it('holds a client or a scope to the limit, counting the mappers the import keeps', () => {
    const many = (count: number, prefix: string) =>
      Array.from({ length: count }, (_, index) => ({
        client_id: 'notes-web',
        name: `${prefix} ${index}`,
        definition: { ...ROLES, claim: [`${prefix.toLowerCase()}_${index}`] },
      }));
    const held = stateOf({
      mappers: many(MAX_TOKEN_MAPPERS_PER_ATTACHMENT, 'Kept'),
    });
    expect(refusal(() => planOf(held, { mappers: many(1, 'New') }))).toEqual([
      {
        pointer: '/mappers/0',
        message: `the client notes-web would hold ${MAX_TOKEN_MAPPERS_PER_ATTACHMENT + 1} mappers once the import is applied, more than the ${MAX_TOKEN_MAPPERS_PER_ATTACHMENT} one client or scope holds`,
      },
    ]);
    // A pruning import that replaces them all stays within it.
    expect(
      planOf(held, { mappers: many(1, 'New') }, true).changes
    ).toHaveLength(MAX_TOKEN_MAPPERS_PER_ATTACHMENT + 1);
  });

  it('exports every mapper the state holds, and the export plans no change', () => {
    expect(exportRealmFile(stateOf(), [MAPPERS_SECTION]).mappers).toEqual([]);
    const state = stateOf({
      mappers: [
        { scope: 'notes:read', name: 'Tier', definition: TIER },
        { client_id: 'notes-web', name: 'Roles', definition: ROLES },
      ],
    });
    const file = exportRealmFile(state, [MAPPERS_SECTION]);
    expect(file.mappers).toEqual([
      { client_id: 'notes-web', name: 'Roles', definition: ROLES },
      { scope: 'notes:read', name: 'Tier', definition: TIER },
    ]);
    expect(planImport(state, file, { prune: true }).changes).toEqual([]);
  });
});

interface FakeMapper {
  id: string;
  oauthClientId: string | null;
  realmScopeId: string | null;
  name: string;
  definition: unknown;
  version: number;
}

let ids = 0;
const nextId = () =>
  `018f2d6e-8a8b-7c3d-9e0f-${String(++ids).padStart(12, '0')}`;

/** An in-memory realm of clients, scopes and mappers, which the apply writes. */
class FakeRealm {
  readonly clients = new Map<string, string>([['notes-web', nextId()]]);
  readonly scopes = new Map<string, string>([['notes:read', nextId()]]);
  readonly mappers = new Map<string, FakeMapper>();
  readonly writes: string[] = [];

  add(
    attachment: { client_id: string } | { scope: string },
    name: string,
    definition: unknown
  ) {
    const id = nextId();
    this.mappers.set(id, {
      id,
      oauthClientId:
        'client_id' in attachment
          ? (this.clients.get(attachment.client_id) ?? null)
          : null,
      realmScopeId:
        'scope' in attachment
          ? (this.scopes.get(attachment.scope) ?? null)
          : null,
      name,
      definition,
      version: 1,
    });
    return id;
  }

  state(): ImportState {
    const clientIds = new Map(
      [...this.clients].map(([clientId, id]) => [id, clientId])
    );
    const scopeIds = new Map(
      [...this.scopes].map(([value, id]) => [id, value])
    );
    return stateOf({
      mappers: [...this.mappers.values()].map((row) =>
        row.oauthClientId === null
          ? realmFileMapperOf(row, {
              scope: scopeIds.get(row.realmScopeId ?? '') ?? '',
            })
          : realmFileMapperOf(row, {
              client_id: clientIds.get(row.oauthClientId) ?? '',
            })
      ),
    });
  }

  dependencies(): ApplyPlanDependencies {
    const check = (realmId: string, tx: unknown) =>
      expect([realmId, tx]).toEqual([REALM, TX]);
    type Attachment = { oauthClientId?: string; realmScopeId?: string };
    const of = (attachment: Attachment) => (row: FakeMapper) =>
      attachment.oauthClientId !== undefined
        ? row.oauthClientId === attachment.oauthClientId
        : row.realmScopeId === attachment.realmScopeId;
    return {
      repositories: {
        oauthClients: {
          findByClientId: async (
            realmId: string,
            clientId: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            const id = this.clients.get(clientId);
            return id === undefined ? undefined : { id, clientId };
          },
        },
        realmScopes: {
          findByScope: async (realmId: string, value: string, tx: unknown) => {
            check(realmId, tx);
            const id = this.scopes.get(value);
            return id === undefined ? undefined : { id, scope: value };
          },
        },
        tokenMappers: {
          listByAttachment: async (
            realmId: string,
            attachment: Attachment,
            tx: unknown
          ) => {
            check(realmId, tx);
            return [...this.mappers.values()].filter(of(attachment));
          },
          create: async (
            realmId: string,
            attachment: Attachment,
            settings: { name: string; definition: unknown },
            tx: unknown
          ) => {
            check(realmId, tx);
            const held = [...this.mappers.values()].filter(of(attachment));
            if (held.length >= MAX_TOKEN_MAPPERS_PER_ATTACHMENT) {
              return { ok: false, reason: 'limit_reached', problems: [] };
            }
            if (held.some((row) => row.name === settings.name)) {
              return { ok: false, reason: 'name_taken', problems: [] };
            }
            const checked = checkTokenMapper(settings.definition, {
              registeredResources: new Set(),
            });
            if (!checked.ok)
              return {
                ok: false,
                reason: 'invalid',
                problems: checked.problems,
              };
            const id = nextId();
            const row: FakeMapper = {
              id,
              oauthClientId: attachment.oauthClientId ?? null,
              realmScopeId: attachment.realmScopeId ?? null,
              name: settings.name,
              definition: checked.mapper,
              version: 1,
            };
            this.mappers.set(id, row);
            this.writes.push(`create ${settings.name}`);
            return { ok: true, mapper: row };
          },
          update: async (
            realmId: string,
            id: string,
            settings: { name: string; definition: unknown },
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const row = this.mappers.get(id);
            if (row === undefined || row.version !== version) {
              return { ok: false, reason: 'not_found', problems: [] };
            }
            Object.assign(row, { ...settings, version: version + 1 });
            this.writes.push(`update ${row.name}`);
            return { ok: true, mapper: row };
          },
          delete: async (
            realmId: string,
            id: string,
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const row = this.mappers.get(id);
            if (row === undefined || row.version !== version) return false;
            this.mappers.delete(id);
            this.writes.push(`delete ${row.name}`);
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

describe('applying the mappers (#704)', () => {
  it('removes, then changes, then adds, and the realm then plans no change against the file', async () => {
    const realm = new FakeRealm();
    realm.add({ client_id: 'notes-web' }, 'Roles', ROLES);
    realm.add({ scope: 'notes:read' }, 'Old', TIER);
    const mappers = [
      {
        scope: 'notes:read',
        name: 'Tier',
        definition: { ...TIER, value: { plan: 'gold' } },
      },
      {
        client_id: 'notes-web',
        name: 'Roles',
        definition: { ...ROLES, tokens: ['id_token'] },
      },
    ];
    await realm.apply(planOf(realm.state(), { mappers }, true));
    expect(realm.writes).toEqual(['delete Old', 'update Roles', 'create Tier']);
    expect(planOf(realm.state(), { mappers }, true).changes).toEqual([]);
  });

  it('takes a mapper in place of one removed on a client at its limit', async () => {
    const realm = new FakeRealm();
    for (let index = 0; index < MAX_TOKEN_MAPPERS_PER_ATTACHMENT; index++) {
      realm.add({ client_id: 'notes-web' }, `Kept ${index}`, {
        ...ROLES,
        claim: [`k${index}`],
      });
    }
    const mappers = Array.from(
      { length: MAX_TOKEN_MAPPERS_PER_ATTACHMENT },
      (_, index) => ({
        client_id: 'notes-web',
        name: index === 0 ? 'Replacement' : `Kept ${index}`,
        definition: { ...ROLES, claim: [`k${index}`] },
      })
    );
    await realm.apply(planOf(realm.state(), { mappers }, true));
    expect(realm.writes).toEqual(['delete Kept 0', 'create Replacement']);
  });

  it('refuses a plan whose mapper moved since, and one that forges a change', async () => {
    const realm = new FakeRealm();
    const id = realm.add({ client_id: 'notes-web' }, 'Roles', ROLES);
    const plan = planOf(realm.state(), {
      mappers: [{ client_id: 'notes-web', name: 'Roles', definition: TIER }],
    });
    (realm.mappers.get(id) as FakeMapper).definition = {
      ...ROLES,
      claim: ['moved'],
    };
    await expect(realm.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);

    const forged: ImportPlan = {
      ...plan,
      changes: [
        {
          ...defined(plan.changes[0]),
          path: 'name',
          before: 'Roles',
          after: 'Other',
        },
      ],
    };
    await expect(new FakeRealm().apply(forged)).rejects.toBeInstanceOf(
      ImportApplyError
    );
    const elsewhere: ImportPlan = {
      ...plan,
      changes: [
        {
          ...defined(plan.changes[0]),
          op: 'create',
          path: '',
          before: null,
          after: { client_id: 'other', name: 'Roles', definition: ROLES },
        },
      ],
    };
    await expect(new FakeRealm().apply(elsewhere)).rejects.toBeInstanceOf(
      ImportApplyError
    );
    expect(realm.writes).toEqual([]);
  });

  it('refuses a mapper whose client is gone since the plan', async () => {
    const realm = new FakeRealm();
    const plan = planOf(realm.state(), {
      mappers: [{ client_id: 'notes-web', name: 'Roles', definition: ROLES }],
    });
    realm.clients.delete('notes-web');
    await expect(realm.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);
  });
});
