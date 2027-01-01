import { parseRealmFile, type RealmFileScope } from '@qauth-labs/realm-file';
import { defined } from '@qauth-labs/shared-testing/defined';
import { SYSTEM_SCOPES } from '@qauth-labs/shared-validation';
import { describe, expect, it } from 'vitest';

import { exportRealmFile } from '../exports/realm-file';
import {
  applyPlan,
  type ApplyPlanDependencies,
  type ImportTransaction,
} from './apply';
import { ImportApplyError, PlanChangedError } from './errors';
import { type ImportPlan, planImport } from './plan';
import { SCOPES_SECTION } from './scopes-section';
import type { ImportState } from './section';
import { realmFileScopeOf } from './state';

/**
 * The `scopes` section of an import (#702), without a database: what a file
 * plans against a realm's scope catalog, what each change needs, that a
 * system scope keeps its meaning and is never removed, the export, and an
 * in-memory catalog the apply writes that then plans no change against the
 * same file.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const TX = { transaction: true } as unknown as ImportTransaction;
const ACTOR = {
  type: 'user',
  id: '018f2d6e-8a8b-7c3d-9e0f-0000000000aa',
} as const;

/** The system scopes at the text QAuth ships, as the import reads a seeded catalog. */
const SEEDED: RealmFileScope[] = SYSTEM_SCOPES.map((entry) => ({
  scope: entry.scope,
  text: { ...entry.text },
  sensitive: false,
  clients: 'any_client',
}));

const NOTES_READ: RealmFileScope = {
  scope: 'notes:read',
  text: { en: 'Read your notes' },
  sensitive: false,
  clients: ['notes-app'],
};

function stateOf(scopes: readonly RealmFileScope[] = SEEDED): ImportState {
  return {
    realmId: REALM,
    realmName: 'acme',
    policiesVersion: 3,
    policies: {},
    setSecrets: [],
    clients: [],
    unmanagedClients: new Map(),
    agentTypes: new Set(),
    scopes,
    roles: [],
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

const planOf = (state: ImportState, scopes: unknown[], prune = false) =>
  planImport(state, parseRealmFile({ realm: 'acme', scopes }), { prune });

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

describe('the scopes section (#702)', () => {
  it('adds, changes and removes a scope, each a security change with token-content', () => {
    const plan = planOf(
      stateOf([...SEEDED, NOTES_READ, { ...NOTES_READ, scope: 'notes:old' }]),
      [
        {
          scope: 'notes:read',
          text: { en: 'Read all your notes' },
          sensitive: true,
          clients: ['notes-app', 'cli'],
        },
        { scope: 'notes:write', text: { en: 'Change your notes' } },
      ],
      true
    );
    expect(summary(plan)).toEqual([
      [
        'scopes',
        'notes:old',
        '',
        'delete',
        'security',
        ['scopes.security'],
        'loosening',
      ],
      [
        'scopes',
        'notes:read',
        'text',
        'update',
        'security',
        ['scopes.security'],
        'loosening',
      ],
      [
        'scopes',
        'notes:read',
        'sensitive',
        'update',
        'security',
        ['scopes.security'],
        'tightening',
      ],
      [
        'scopes',
        'notes:read',
        'clients',
        'update',
        'security',
        ['scopes.security'],
        'loosening',
      ],
      [
        'scopes',
        'notes:write',
        '',
        'create',
        'security',
        ['scopes.security'],
        'loosening',
      ],
    ]);
    for (const change of plan.changes)
      expect(change.effects).toEqual(['token-content']);
    expect(plan.class).toBe('security');
    expect(plan.approvalRequired).toBe(true);
  });

  it('keeps a scope the file leaves out unless the import prunes, and a file without the section changes none', () => {
    const state = stateOf([...SEEDED, NOTES_READ]);
    expect(planOf(state, []).changes).toEqual([]);
    expect(
      planImport(state, parseRealmFile({ realm: 'acme' }), { prune: true })
        .changes
    ).toEqual([]);
  });

  it('never removes a system scope, and changes only its text', () => {
    const state = stateOf();
    expect(planOf(state, [], true).changes).toEqual([]);
    const plan = planOf(
      state,
      [{ scope: 'openid', text: { en: 'Prove who you are' } }],
      true
    );
    expect(summary(plan)).toEqual([
      [
        'scopes',
        'openid',
        'text',
        'update',
        'security',
        ['scopes.security'],
        'loosening',
      ],
    ]);
    expect(plan.changes[0]?.before).toEqual({ en: 'Verify your identity' });
    expect(plan.changes[0]?.after).toEqual({ en: 'Prove who you are' });
  });

  it('reads the clients as a set, and a left-out flag or clients as their defaults', () => {
    const state = stateOf([...SEEDED, { ...NOTES_READ, clients: ['b', 'a'] }]);
    expect(
      planOf(state, [{ ...NOTES_READ, clients: ['a', 'b'] }]).changes
    ).toEqual([]);
    const open = stateOf([...SEEDED, { ...NOTES_READ, clients: 'any_client' }]);
    expect(
      planOf(open, [{ scope: 'notes:read', text: { en: 'Read your notes' } }])
        .changes
    ).toEqual([]);
  });

  it('exports every scope but a system scope at the shipped text, and the export plans no change', () => {
    expect(exportRealmFile(stateOf(), [SCOPES_SECTION]).scopes).toEqual([]);
    const state = stateOf([
      ...SEEDED.map((entry) =>
        entry.scope === 'email'
          ? { ...entry, text: { en: 'See your address' } }
          : entry
      ),
      {
        ...NOTES_READ,
        text: { en: 'Read your notes', de: 'Deine Notizen lesen' },
      },
    ]);
    const file = exportRealmFile(state, [SCOPES_SECTION]);
    expect(file.scopes).toEqual([
      {
        scope: 'email',
        text: { en: 'See your address' },
        sensitive: false,
        clients: 'any_client',
      },
      {
        scope: 'notes:read',
        text: { de: 'Deine Notizen lesen', en: 'Read your notes' },
        sensitive: false,
        clients: ['notes-app'],
      },
    ]);
    expect(planImport(state, file, { prune: true }).changes).toEqual([]);
  });
});

interface FakeScope {
  id: string;
  scope: string;
  text: Record<string, string>;
  sensitive: boolean;
  anyClient: boolean;
  clientIds: string[];
  system: boolean;
  version: number;
}

let ids = 0;
const nextId = () =>
  `018f2d6e-8a8b-7c3d-9e0f-${String(++ids).padStart(12, '0')}`;

/** An in-memory scope catalog, seeded with the system scopes. */
class FakeCatalog {
  readonly scopes = new Map<string, FakeScope>();
  readonly writes: string[] = [];

  constructor() {
    for (const entry of SYSTEM_SCOPES)
      this.add(entry.scope, { ...entry.text }, true);
  }

  add(
    scope: string,
    text: Record<string, string>,
    system = false,
    clientIds: string[] = []
  ) {
    const id = nextId();
    this.scopes.set(id, {
      id,
      scope,
      text,
      sensitive: false,
      anyClient: clientIds.length === 0,
      clientIds,
      system,
      version: 1,
    });
    return id;
  }

  state(): ImportState {
    return stateOf([...this.scopes.values()].map(realmFileScopeOf));
  }

  dependencies(): ApplyPlanDependencies {
    const check = (realmId: string, tx: unknown) =>
      expect([realmId, tx]).toEqual([REALM, TX]);
    type Settings = Pick<
      FakeScope,
      'text' | 'sensitive' | 'anyClient' | 'clientIds'
    >;
    return {
      repositories: {
        realmScopes: {
          listByRealm: async (realmId: string, tx: unknown) => {
            check(realmId, tx);
            return [...this.scopes.values()];
          },
          findByIdForUpdate: async (
            realmId: string,
            id: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            return this.scopes.get(id);
          },
          create: async (
            realmId: string,
            scope: string,
            settings: Settings,
            tx: unknown
          ) => {
            check(realmId, tx);
            const id = this.add(scope, settings.text);
            Object.assign(this.scopes.get(id) as FakeScope, settings);
            this.writes.push(`create ${scope}`);
            return this.scopes.get(id);
          },
          update: async (
            realmId: string,
            id: string,
            settings: Settings,
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const entry = this.scopes.get(id);
            if (entry === undefined || entry.version !== version)
              return undefined;
            Object.assign(
              entry,
              entry.system ? { text: settings.text } : settings,
              {
                version: version + 1,
              }
            );
            this.writes.push(`update ${entry.scope}`);
            return entry;
          },
          delete: async (
            realmId: string,
            id: string,
            version: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const entry = this.scopes.get(id);
            if (
              entry === undefined ||
              entry.version !== version ||
              entry.system
            )
              return false;
            this.scopes.delete(id);
            this.writes.push(`delete ${entry.scope}`);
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

describe('applying the scope catalog (#702)', () => {
  it('writes each change, and the catalog then plans no change against the file', async () => {
    const catalog = new FakeCatalog();
    catalog.add('notes:old', { en: 'Old notes' });
    catalog.add('notes:read', { en: 'Read your notes' }, false, ['notes-app']);
    const scopes = [
      {
        scope: 'openid',
        text: { en: 'Prove who you are', de: 'Beweisen, wer Sie sind' },
      },
      {
        scope: 'notes:read',
        text: { en: 'Read your notes' },
        sensitive: true,
        clients: 'any_client',
      },
      {
        scope: 'notes:write',
        text: { en: 'Change your notes' },
        clients: ['notes-app'],
      },
    ];
    await catalog.apply(planOf(catalog.state(), scopes, true));
    expect(catalog.writes).toEqual([
      'delete notes:old',
      'update notes:read',
      'create notes:write',
      'update openid',
    ]);
    expect(planOf(catalog.state(), scopes, true).changes).toEqual([]);
    const openid = [...catalog.scopes.values()].find(
      (entry) => entry.scope === 'openid'
    );
    expect(openid).toMatchObject({
      system: true,
      sensitive: false,
      anyClient: true,
    });
  });

  it('refuses a plan whose scope moved since, and one that removes a system scope', async () => {
    const catalog = new FakeCatalog();
    const id = catalog.add('notes:read', { en: 'Read your notes' });
    const plan = planOf(catalog.state(), [
      { scope: 'notes:read', text: { en: 'Read notes' } },
    ]);
    (catalog.scopes.get(id) as FakeScope).text = { en: 'Changed meanwhile' };
    await expect(catalog.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);

    const forged: ImportPlan = {
      ...plan,
      changes: [
        {
          ...defined(plan.changes[0]),
          key: 'openid',
          path: '',
          op: 'delete',
          before: { scope: 'openid' },
          after: null,
        },
      ],
    };
    await expect(new FakeCatalog().apply(forged)).rejects.toBeInstanceOf(
      ImportApplyError
    );
  });

  it('refuses a plan that would give a system scope another meaning', async () => {
    const catalog = new FakeCatalog();
    const plan = planOf(catalog.state(), [
      { scope: 'email', text: { en: 'Your address' } },
    ]);
    const forged: ImportPlan = {
      ...plan,
      changes: [
        ...plan.changes,
        {
          ...defined(plan.changes[0]),
          path: 'sensitive',
          before: false,
          after: true,
        },
      ],
    };
    await expect(catalog.apply(forged)).rejects.toBeInstanceOf(
      ImportApplyError
    );
    expect(catalog.writes).toEqual([]);
  });
});
