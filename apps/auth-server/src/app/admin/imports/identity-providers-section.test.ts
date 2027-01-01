import {
  storeUpstreamOidcSettings,
  UPSTREAM_ASSERTION_ALGORITHMS,
  UPSTREAM_CLIENT_AUTHENTICATION_METHODS,
  UPSTREAM_ID_TOKEN_ALGORITHMS,
  upstreamClientSecretDestination,
  type UpstreamOidcSettings,
} from '@qauth-labs/fastify-plugin-federation';
import {
  IDENTITY_PROVIDER_ASSERTION_ALGORITHMS,
  IDENTITY_PROVIDER_AUTH_METHODS,
  IDENTITY_PROVIDER_ICONS,
  IDENTITY_PROVIDER_ID_TOKEN_ALGORITHMS,
  IDENTITY_PROVIDERS_MAX,
  parseRealmFile,
  type RealmFile,
  realmFileIdentityProviderSchema,
} from '@qauth-labs/realm-file';
import { describe, expect, it } from 'vitest';

import { BUILT_IN_UPSTREAM_PROVIDER_ICON_NAMES } from '../../helpers/upstream-provider-icons';
import { exportRealmFile, RealmFileExportError } from '../exports/realm-file';
import { MAX_GENERIC_PROVIDERS } from '../upstream-providers/provider-operations';
import {
  MAX_PROVIDER_ORDER,
  providerAliasSchema,
  providerNameSchema,
} from '../upstream-providers/provider-representation';
import {
  applyPlan,
  type ApplyPlanDependencies,
  ImportApplyError,
  type ImportEvent,
  type ImportTransaction,
  PlanChangedError,
} from './apply';
import {
  IDENTITY_PROVIDERS_SECTION,
  settingsOfEntry,
} from './identity-providers-section';
import { environmentBoundPaths, type ImportPlan, planImport } from './plan';
import { ImportPlanError, type ImportState } from './section';
import { identityProviderOfRow } from './state';

/**
 * The identity providers of an import (#714): planned against the realm's,
 * exported back with no change, and applied to an in-memory realm. No plan,
 * file or write holds a client secret; a change of what a provider trusts is
 * refused while accounts are linked; a deletion ends their links.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const TX = { transaction: true } as unknown as ImportTransaction;
const ACTOR = {
  type: 'user',
  id: '018f2d6e-8a8b-7c3d-9e0f-0000000000aa',
} as const;
const SEALED = 'v1.kid.iv.ciphertext-of-the-client-secret';

const CORP = {
  alias: 'corp',
  display_name: 'Corp',
  issuer: 'https://id.corp.example.com',
  client_id: 'qauth-at-corp',
  token_endpoint_auth_method: 'client_secret_basic',
};

const ENDPOINTS = {
  authorization: 'https://id.corp.example.com/authorize',
  token: 'https://id.corp.example.com/token',
  jwks: 'https://id.corp.example.com/jwks',
};

const DEPARTMENT = {
  name: 'Department',
  definition: { claim: ['department'], attribute: 'department' },
};
const TITLE = {
  name: 'Title',
  definition: { claim: ['job', 'title'], attribute: 'title' },
};
const OFFICE = {
  name: 'Office',
  definition: { claim: ['office'], attribute: 'office' },
};

const POLICIES = {
  userProfile: {
    fields: [{ name: 'department' }, { name: 'title' }, { name: 'office' }],
  },
};

type Entry = Record<string, unknown>;

interface Row {
  type: string;
  displayName: string;
  displayOrder: number;
  hidden: boolean;
  enabled: boolean;
  marksVerified: boolean;
  iconName: string | null;
  iconSha256: string | null;
  config: Record<string, unknown>;
  version: number;
}

interface MapperRow {
  id: string;
  name: string;
  definition: unknown;
  version: number;
}

let ids = 0;
const nextId = () =>
  `018f2d6e-8a8b-7c3d-9e0f-${String(++ids).padStart(12, '0')}`;

/** An entry as the format reads it. */
const entryOf = (raw: Entry) => realmFileIdentityProviderSchema.parse(raw);

/** A stored provider of an entry, its client secret stored unless `secret` is false. */
function rowOf(
  raw: Entry,
  options: { secret?: boolean; icon?: 'uploaded' } = {}
): Row {
  const entry = entryOf(raw);
  const check = settingsOfEntry(entry);
  if (!check.ok) throw new Error(JSON.stringify(check.problems));
  const config = structuredClone({
    ...storeUpstreamOidcSettings(check.settings),
  }) as Record<string, unknown>;
  const authentication = config['clientAuthentication'] as Record<
    string,
    unknown
  >;
  if (
    options.secret !== false &&
    authentication['method'] !== 'private_key_jwt'
  ) {
    authentication['clientSecretSealed'] = SEALED;
    authentication['clientSecretDestination'] = upstreamClientSecretDestination(
      check.settings
    );
  }
  return {
    type: `oidc_${entry.alias}`,
    displayName: entry.display_name,
    displayOrder: entry.order ?? 0,
    hidden: entry.hidden ?? false,
    enabled: entry.enabled ?? true,
    marksVerified: entry.marks_verified ?? true,
    iconName: options.icon === 'uploaded' ? null : (entry.icon ?? null),
    iconSha256: options.icon === 'uploaded' ? 'a'.repeat(64) : null,
    config,
    version: 1,
  };
}

/** An in-memory realm of generic providers, their mappers and the accounts linked to them. */
class FakeRealm {
  readonly providers = new Map<string, Row>();
  readonly mappers = new Map<string, MapperRow[]>();
  readonly links = new Map<
    string,
    { credentialId: string; userId: string }[]
  >();
  readonly writes: string[] = [];
  readonly events: ImportEvent[] = [];
  readonly locks: string[] = [];
  policies: Record<string, unknown> = POLICIES;

  add(
    raw: Entry,
    options: { secret?: boolean; icon?: 'uploaded'; links?: number } = {}
  ): FakeRealm {
    const { mappers = [], ...entry } = raw as {
      mappers?: { name: string; definition: unknown }[];
    };
    const row = rowOf(entry, options);
    this.providers.set(row.type, row);
    this.mappers.set(
      row.type,
      mappers.map((mapper) => ({
        id: nextId(),
        version: 1,
        ...structuredClone(mapper),
      }))
    );
    this.links.set(
      row.type,
      Array.from({ length: options.links ?? 0 }, () => ({
        credentialId: nextId(),
        userId: nextId(),
      }))
    );
    return this;
  }

  row(alias: string): Row {
    const row = this.providers.get(`oidc_${alias}`);
    if (row === undefined) throw new Error(`no provider ${alias}`);
    return row;
  }

  state(overrides: Partial<ImportState> = {}): ImportState {
    const identityProviders: ImportState['identityProviders'][number][] = [];
    const unmanaged = new Map<string, string>();
    for (const row of this.providers.values()) {
      const held = identityProviderOfRow(row as never, {
        linkedCredentials: this.links.get(row.type)?.length ?? 0,
        mappers: (this.mappers.get(row.type) ?? []) as never,
      });
      if (held === undefined)
        unmanaged.set(row.type.slice(5), 'one that cannot be read');
      else identityProviders.push(held);
    }
    return {
      realmId: REALM,
      realmName: 'acme',
      policiesVersion: 3,
      policies: this.policies,
      setSecrets: [],
      clients: [],
      unmanagedClients: new Map(),
      agentTypes: new Set(),
      scopes: [],
      roles: [],
      groups: [],
      resources: [],
      unmanagedResources: new Map(),
      approvedResources: new Set(),
      mappers: [],
      identityProviders,
      unmanagedIdentityProviders: unmanaged,
      reservedClientId: () => undefined,
      ...overrides,
    };
  }

  dependencies(): ApplyPlanDependencies {
    const check = (realmId: string, tx: unknown) =>
      expect([realmId, tx]).toEqual([REALM, TX]);
    const typeOf = (provider: { providerType: string }) =>
      provider.providerType;
    return {
      repositories: {
        realmUpstreamProviders: {
          lockTrust: async (
            realmId: string,
            type: string,
            mode: string,
            tx: unknown
          ) => {
            check(realmId, tx);
            expect(this.writes).toEqual([]);
            this.locks.push(`${mode} ${type}`);
          },
          find: async (realmId: string, type: string, tx: unknown) => {
            check(realmId, tx);
            return structuredClone(this.providers.get(type));
          },
          countLinks: async (realmId: string, type: string, tx: unknown) => {
            check(realmId, tx);
            return this.links.get(type)?.length ?? 0;
          },
          endLinks: async (realmId: string, type: string, tx: unknown) => {
            check(realmId, tx);
            const ended = this.links.get(type) ?? [];
            this.links.set(type, []);
            this.writes.push(`unlink ${type} ${ended.length}`);
            return ended;
          },
          create: async (data: Row & { realmId: string }, tx: unknown) => {
            const { realmId, ...row } = data;
            check(realmId, tx);
            this.providers.set(row.type, {
              ...structuredClone(row),
              version: 1,
            });
            this.mappers.set(row.type, []);
            this.writes.push(`create ${row.type}`);
          },
          update: async (
            realmId: string,
            type: string,
            changes: Partial<Row>,
            { expectedVersion }: { expectedVersion: number },
            tx: unknown
          ) => {
            check(realmId, tx);
            const row = this.providers.get(type);
            if (row === undefined || row.version !== expectedVersion)
              return undefined;
            const next = {
              ...row,
              ...structuredClone(changes),
              version: row.version + 1,
            };
            this.providers.set(type, next);
            this.writes.push(`update ${type}`);
            return next;
          },
          delete: async (
            realmId: string,
            type: string,
            { expectedVersion }: { expectedVersion: number },
            tx: unknown
          ) => {
            check(realmId, tx);
            if (this.providers.get(type)?.version !== expectedVersion)
              return false;
            // What the database refuses: a provider with links is not deleted.
            expect(this.links.get(type) ?? []).toEqual([]);
            this.providers.delete(type);
            this.mappers.delete(type);
            this.writes.push(`delete ${type}`);
            return true;
          },
        },
        upstreamProviderIcons: {
          delete: async (
            realmId: string,
            provider: { providerType: string },
            tx: unknown
          ) => {
            check(realmId, tx);
            this.writes.push(`delete the icon of ${typeOf(provider)}`);
            return true;
          },
        },
        upstreamProviderMappers: {
          listByProvider: async (
            realmId: string,
            provider: { providerType: string },
            tx: unknown
          ) => {
            check(realmId, tx);
            return structuredClone(this.mappers.get(typeOf(provider)) ?? []);
          },
          create: async (
            realmId: string,
            provider: { providerType: string },
            settings: { name: string; definition: unknown },
            fields: ReadonlySet<string>,
            tx: unknown
          ) => {
            check(realmId, tx);
            expect([...fields]).toEqual(['department', 'title', 'office']);
            const mapper = { id: nextId(), version: 1, ...settings };
            this.mappers.get(typeOf(provider))?.push(mapper);
            this.writes.push(`create ${typeOf(provider)}/${settings.name}`);
            return { ok: true, mapper };
          },
          update: async (
            realmId: string,
            provider: { providerType: string },
            id: string,
            settings: { name: string; definition: unknown },
            _fields: ReadonlySet<string>,
            _expectedVersion: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const mapper = this.mappers
              .get(typeOf(provider))
              ?.find((held) => held.id === id);
            if (mapper === undefined)
              return { ok: false, reason: 'not_found', problems: [] };
            Object.assign(mapper, settings);
            this.writes.push(`update ${typeOf(provider)}/${settings.name}`);
            return { ok: true, mapper };
          },
          delete: async (
            realmId: string,
            provider: { providerType: string },
            id: string,
            _expectedVersion: number,
            tx: unknown
          ) => {
            check(realmId, tx);
            const held = this.mappers.get(typeOf(provider)) ?? [];
            const gone = held.find((mapper) => mapper.id === id);
            this.mappers.set(
              typeOf(provider),
              held.filter((mapper) => mapper !== gone)
            );
            this.writes.push(`delete ${typeOf(provider)}/${gone?.name}`);
            return gone !== undefined;
          },
        },
      } as unknown as ApplyPlanDependencies['repositories'],
      policyStore: {
        update: async () => {
          throw new Error('No policy changes here');
        },
      },
      profileFields: async (tx, realmId) => {
        check(realmId, tx);
        return new Set(['department', 'title', 'office']);
      },
      hashSecret: async (secret) => `hash:${secret}`,
      emit: async (tx, event, actor) => {
        expect([tx, actor]).toEqual([TX, ACTOR]);
        this.events.push(event);
      },
    };
  }

  apply(plan: ImportPlan) {
    return applyPlan(TX, plan, ACTOR, this.dependencies());
  }
}

const fileOf = (
  identityProviders: Entry[],
  rest: Record<string, unknown> = {}
): RealmFile => parseRealmFile({ realm: 'acme', identityProviders, ...rest });

const planOf = (state: ImportState, providers: Entry[], prune = false) =>
  planImport(state, fileOf(providers), { prune });

const summary = (plan: ImportPlan) =>
  plan.changes.map(
    ({ key, path, op, direction, environmentBound, needsSecret }) => [
      key,
      path,
      op,
      direction,
      environmentBound,
      needsSecret,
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

describe('the file format and the server hold one another (#714)', () => {
  it('names the client methods, algorithms and icons of the server', () => {
    expect([...IDENTITY_PROVIDER_AUTH_METHODS]).toEqual([
      ...UPSTREAM_CLIENT_AUTHENTICATION_METHODS,
    ]);
    expect([...IDENTITY_PROVIDER_ASSERTION_ALGORITHMS]).toEqual([
      ...UPSTREAM_ASSERTION_ALGORITHMS,
    ]);
    expect([...IDENTITY_PROVIDER_ID_TOKEN_ALGORITHMS]).toEqual([
      ...UPSTREAM_ID_TOKEN_ALGORITHMS,
    ]);
    expect([...IDENTITY_PROVIDER_ICONS].sort()).toEqual(
      [...BUILT_IN_UPSTREAM_PROVIDER_ICON_NAMES].sort()
    );
    expect(IDENTITY_PROVIDERS_MAX).toBe(MAX_GENERIC_PROVIDERS);
  });

  it.each([
    ['a', true],
    ['a'.repeat(58), true],
    ['a'.repeat(59), false],
    ['Corp', false],
    ['corp-id', false],
    ['_corp', false],
  ])('holds the alias %s to the rule of the admin API', (alias, valid) => {
    expect(
      realmFileIdentityProviderSchema.safeParse({ ...CORP, alias }).success
    ).toBe(valid);
    expect(providerAliasSchema.safeParse(alias).success).toBe(valid);
  });

  it.each([
    ['n'.repeat(64), true],
    ['n'.repeat(65), false],
    [' Corp', false],
    ['Co\nrp', false],
    ['Co\u2028rp', false],
  ])('holds the name %j to the rule of the admin API', (name, valid) => {
    const file = realmFileIdentityProviderSchema.safeParse({
      ...CORP,
      display_name: name,
    });
    expect(file.success).toBe(valid);
    expect(providerNameSchema.safeParse(name).success).toBe(valid);
  });

  it('holds the order to the limit of the admin API', () => {
    const order = (value: number) =>
      realmFileIdentityProviderSchema.safeParse({ ...CORP, order: value })
        .success;
    expect([order(MAX_PROVIDER_ORDER), order(MAX_PROVIDER_ORDER + 1)]).toEqual([
      true,
      false,
    ]);
  });

  it('names a member the client refuses by its name in the file', () => {
    const check = settingsOfEntry(
      { ...entryOf(CORP), fetch_userinfo: true, endpoints: ENDPOINTS },
      '/identityProviders/0'
    );
    expect(check.ok).toBe(false);
    expect(
      check.ok ? [] : check.problems.map(({ pointer }) => pointer)
    ).toEqual([
      expect.stringMatching(
        /^\/identityProviders\/0\/(endpoints(\/userinfo)?|fetch_userinfo)$/
      ),
    ]);
  });
});

describe('the identityProviders section (#714)', () => {
  it('creates a provider with no client secret, a security change that names the secret to set', () => {
    const plan = planOf(new FakeRealm().state(), [
      { ...CORP, mappers: [DEPARTMENT] },
    ]);
    expect(summary(plan)).toEqual([
      ['corp', '', 'create', 'loosening', true, true],
      ['corp', 'mappers.Department', 'create', 'loosening', false, false],
    ]);
    expect(plan.class).toBe('security');
    expect(plan.effects).toContain('credential-path');
    expect(plan.permissions).toEqual(
      expect.arrayContaining([
        'upstreamProviders.security',
        'upstreamProviders.mappers.security',
      ])
    );
    expect(plan.secretsToSet).toEqual(['identityProviders.corp.client_secret']);
    expect(plan.changes[0]?.after).toMatchObject({
      alias: 'corp',
      order: 0,
      hidden: false,
      enabled: true,
      marks_verified: true,
      icon: null,
      endpoints: null,
      response_mode: 'query',
      fetch_userinfo: false,
    });
  });

  it('needs no secret for a provider that authenticates with a key', () => {
    const plan = planOf(new FakeRealm().state(), [
      { ...CORP, token_endpoint_auth_method: 'private_key_jwt' },
    ]);
    expect(plan.secretsToSet).toEqual([]);
    expect(plan.changes[0]).toMatchObject({ needsSecret: false });
    expect(plan.changes[0]?.after).toMatchObject({
      token_endpoint_auth_signing_alg: 'RS256',
    });
  });

  it('changes each member that differs, and only it', () => {
    const state = new FakeRealm()
      .add({ ...CORP, icon: 'building' }, { links: 2 })
      .state();
    const plan = planOf(state, [
      {
        ...CORP,
        display_name: 'Corporation',
        order: 4,
        hidden: true,
        enabled: false,
        marks_verified: false,
        client_id: 'other-client',
        scopes: ['openid', 'email'],
      },
    ]);
    expect(summary(plan)).toEqual([
      ['corp', 'display_name', 'update', 'neutral', false, false],
      ['corp', 'icon', 'update', 'neutral', false, false],
      ['corp', 'order', 'update', 'neutral', false, false],
      ['corp', 'hidden', 'update', 'neutral', false, false],
      ['corp', 'enabled', 'update', 'tightening', false, false],
      ['corp', 'marks_verified', 'update', 'tightening', false, false],
      ['corp', 'client_id', 'update', 'loosening', true, false],
      ['corp', 'scopes', 'update', 'loosening', false, false],
    ]);
    expect(plan.changes.every((change) => change.class === 'security')).toBe(
      true
    );
    expect(plan.secretsToSet).toEqual([]);
  });

  it('needs the client secret again for another issuer or token endpoint', () => {
    const state = new FakeRealm().add(CORP).state();
    const issuer = planOf(state, [
      { ...CORP, issuer: 'https://id.other.example.com' },
    ]);
    expect(summary(issuer)).toEqual([
      ['corp', 'issuer', 'update', 'loosening', true, true],
    ]);
    expect(issuer.secretsToSet).toEqual([
      'identityProviders.corp.client_secret',
    ]);

    const manual = planOf(state, [{ ...CORP, endpoints: ENDPOINTS }]);
    expect(summary(manual)).toEqual([
      ['corp', 'endpoints', 'update', 'loosening', true, true],
    ]);
  });

  it.each([
    [
      'its issuer',
      CORP,
      { ...CORP, issuer: 'https://id.other.example.com' },
      'issuer',
    ],
    [
      'discovery to endpoints set by hand',
      CORP,
      { ...CORP, endpoints: ENDPOINTS },
      'endpoints',
    ],
    [
      'endpoints set by hand to discovery',
      { ...CORP, endpoints: ENDPOINTS },
      CORP,
      'endpoints',
    ],
    [
      'its key set',
      { ...CORP, endpoints: ENDPOINTS },
      {
        ...CORP,
        endpoints: { ...ENDPOINTS, jwks: 'https://keys.example.com/jwks' },
      },
      'endpoints',
    ],
    [
      'its token endpoint',
      { ...CORP, endpoints: ENDPOINTS },
      {
        ...CORP,
        endpoints: { ...ENDPOINTS, token: 'https://token.example.com/token' },
      },
      'endpoints',
    ],
  ])(
    'refuses to change %s while accounts are linked',
    (_, held, wanted, member) => {
      const linked = new FakeRealm().add(held, { links: 1 }).state();
      expect(refusal(() => planOf(linked, [wanted]))).toEqual([
        {
          pointer: `/identityProviders/0/${member}`,
          message: expect.stringContaining('unlinkCredentials'),
        },
      ]);
      const unlinked = new FakeRealm().add(held).state();
      expect(planOf(unlinked, [wanted]).changes).toHaveLength(1);
    }
  );

  it('changes an authorization endpoint while accounts are linked: it is not what the provider trusts', () => {
    const state = new FakeRealm()
      .add({ ...CORP, endpoints: ENDPOINTS }, { links: 1 })
      .state();
    const plan = planOf(state, [
      {
        ...CORP,
        endpoints: {
          ...ENDPOINTS,
          authorization: 'https://id.corp.example.com/go',
        },
      },
    ]);
    expect(summary(plan)).toEqual([
      ['corp', 'endpoints', 'update', 'loosening', true, false],
    ]);
  });

  it('keeps a provider the file leaves out, and deletes it when the import prunes, with a warning', () => {
    const state = new FakeRealm()
      .add({ ...CORP, mappers: [DEPARTMENT] }, { links: 3 })
      .state();
    expect(planOf(state, []).changes).toEqual([]);
    const plan = planOf(state, [], true);
    expect(summary(plan)).toEqual([
      ['corp', '', 'delete', 'tightening', true, false],
    ]);
    expect(plan.warnings).toEqual([
      'deleting the identity provider corp unlinks every account linked to it (3): none of them signs in through it any more',
    ]);
  });

  it('keeps an uploaded icon the file does not name, and replaces it with one it names', () => {
    const state = new FakeRealm().add(CORP, { icon: 'uploaded' }).state();
    expect(planOf(state, [CORP]).changes).toEqual([]);
    const [change] = planOf(state, [{ ...CORP, icon: 'key' }]).changes;
    expect(change).toMatchObject({
      path: 'icon',
      before: 'uploaded',
      after: 'key',
    });
  });

  it('makes the mappers the list of the entry, in its order', () => {
    const state = new FakeRealm()
      .add({ ...CORP, mappers: [DEPARTMENT, TITLE, OFFICE] })
      .state();
    const changesOf = (mappers: Entry[]) =>
      planOf(state, [{ ...CORP, mappers }]).changes.map(({ path, op }) => [
        path,
        op,
      ]);
    expect(changesOf([DEPARTMENT, TITLE, OFFICE])).toEqual([]);
    expect(
      changesOf([
        {
          ...DEPARTMENT,
          definition: {
            claim: ['department'],
            attribute: 'department',
            transform: 'trim',
          },
        },
        TITLE,
      ])
    ).toEqual([
      ['mappers.Office', 'delete'],
      ['mappers.Department', 'update'],
    ]);
    // Title now stands before Department: from there on they are added again.
    expect(changesOf([TITLE, DEPARTMENT, OFFICE])).toEqual([
      ['mappers.Department', 'delete'],
      ['mappers.Title', 'delete'],
      ['mappers.Office', 'delete'],
      ['mappers.Title', 'create'],
      ['mappers.Department', 'create'],
      ['mappers.Office', 'create'],
    ]);
    expect(changesOf([])).toHaveLength(3);
  });

  it('refuses a mapper of an attribute the realm will not hold, and takes one the file adds', () => {
    const state = new FakeRealm().state();
    const badge = {
      name: 'Badge',
      definition: { claim: ['badge'], attribute: 'badge' },
    };
    const providers = [{ ...CORP, mappers: [DEPARTMENT, badge] }];
    expect(refusal(() => planOf(state, providers))).toEqual([
      {
        pointer: '/identityProviders/0/mappers/1/definition/attribute',
        message: expect.stringContaining('policies.userProfile.fields'),
      },
    ]);
  });

  it('refuses a provider whose stored settings cannot be read, and never deletes it', () => {
    const realm = new FakeRealm().add(CORP);
    realm.row('corp').config = { issuer: 'https://id.corp.example.com' };
    const state = realm.state();
    expect(
      refusal(() => planOf(state, [CORP])).map(({ pointer }) => pointer)
    ).toEqual(['/identityProviders/0/alias']);
    expect(planOf(state, [], true).changes).toEqual([]);
    expect(() => exportRealmFile(state, [IDENTITY_PROVIDERS_SECTION])).toThrow(
      RealmFileExportError
    );
  });

  it('holds the realm to its limit of providers, counting those it keeps', () => {
    const realm = new FakeRealm();
    for (let index = 0; index < MAX_GENERIC_PROVIDERS; index += 1) {
      realm.add({ ...CORP, alias: `kept_${index}` });
    }
    expect(
      refusal(() => planOf(realm.state(), [CORP])).map(({ pointer }) => pointer)
    ).toEqual(['/identityProviders']);
    expect(planOf(realm.state(), [CORP], true).changes).toHaveLength(
      MAX_GENERIC_PROVIDERS + 1
    );
  });

  it('exports what the state holds, without a secret, and the export plans no change', () => {
    const state = new FakeRealm()
      .add({ ...CORP, icon: 'key', mappers: [TITLE, DEPARTMENT] }, { links: 2 })
      .add(
        {
          ...CORP,
          alias: 'another',
          endpoints: {
            ...ENDPOINTS,
            userinfo: 'https://id.corp.example.com/userinfo',
          },
          fetch_userinfo: true,
          token_endpoint_auth_method: 'private_key_jwt',
          token_endpoint_auth_signing_alg: 'ES256',
        },
        { icon: 'uploaded' }
      )
      .state();
    const file = exportRealmFile(state, [IDENTITY_PROVIDERS_SECTION]);
    expect(
      file.identityProviders?.map(({ alias, icon }) => [alias, icon])
    ).toEqual([
      ['another', undefined],
      ['corp', 'key'],
    ]);
    expect(
      file.identityProviders?.[1]?.mappers?.map(({ name }) => name)
    ).toEqual(['Title', 'Department']);
    expect(JSON.stringify(file)).not.toContain(SEALED);
    expect(JSON.stringify(state)).not.toContain(SEALED);
    expect(planImport(state, file, { prune: true }).changes).toEqual([]);
  });
});

describe('what a promotion withholds of an identity provider (#714)', () => {
  const live = () =>
    new FakeRealm()
      .add(CORP, { links: 1 })
      .add({ ...CORP, alias: 'live_only' }, { links: 1 });
  const sandbox = fileOf([
    {
      ...CORP,
      display_name: 'Corp SSO',
      issuer: 'https://sandbox.corp.example.com',
      client_id: 'qauth-sandbox',
    },
    { ...CORP, alias: 'sandbox_only' },
  ]);

  it('offers the issuer, the client id and the endpoints, and each provider created or deleted', () => {
    const paths = environmentBoundPaths(live().state(), sandbox, {
      prune: true,
    });
    expect(paths.map(({ path }) => path)).toEqual([
      '/identityProviders/corp/issuer',
      '/identityProviders/corp/client_id',
      '/identityProviders/live_only',
      '/identityProviders/sandbox_only',
    ]);
    expect(paths.every(({ reason }) => reason.length > 0)).toBe(true);
  });

  it('promotes the rest of a provider with them withheld', () => {
    const state = live().state();
    const withheld = environmentBoundPaths(state, sandbox, { prune: true });
    const plan = planImport(state, sandbox, { prune: true, withheld });
    expect(plan.changes.map(({ key, path }) => [key, path])).toEqual([
      ['corp', 'display_name'],
    ]);
    expect(plan.secretsToSet).toEqual([]);
    // Selected, the issuer is refused as any change of the trust is.
    const rest = withheld.filter(
      ({ path }) => path !== '/identityProviders/corp/issuer'
    );
    expect(
      refusal(() =>
        planImport(state, sandbox, { prune: true, withheld: rest })
      ).map(({ pointer }) => pointer)
    ).toEqual(['/identityProviders/0/issuer']);
  });
});

describe('applying the identity providers of a plan (#714)', () => {
  it('creates, changes and deletes providers and their mappers, and then plans nothing', async () => {
    const realm = new FakeRealm()
      .add(
        { ...CORP, mappers: [DEPARTMENT, TITLE] },
        { links: 1, icon: 'uploaded' }
      )
      .add({ ...CORP, alias: 'old', mappers: [OFFICE] }, { links: 2 });
    const linked = realm.links.get('oidc_old') ?? [];
    const providers = [
      {
        ...CORP,
        display_name: 'Corp SSO',
        icon: 'building',
        token_endpoint_auth_method: 'client_secret_post',
        mappers: [
          {
            ...DEPARTMENT,
            definition: { ...DEPARTMENT.definition, transform: 'trim' },
          },
          OFFICE,
        ],
      },
      { ...CORP, alias: 'fresh', mappers: [TITLE, DEPARTMENT] },
    ];
    const plan = planOf(realm.state(), providers, true);
    await realm.apply(plan);

    expect(realm.locks).toEqual(['change oidc_old']);
    expect(realm.writes).toEqual([
      'unlink oidc_old 2',
      'delete oidc_old',
      'update oidc_corp',
      'delete the icon of oidc_corp',
      'delete oidc_corp/Title',
      'update oidc_corp/Department',
      'create oidc_corp/Office',
      'create oidc_fresh',
      'create oidc_fresh/Title',
      'create oidc_fresh/Department',
    ]);
    // One event for each account a deletion unlinked, and none for the rest.
    expect(realm.events).toEqual(
      linked.map(({ userId, credentialId }) => ({
        type: 'urn:qauth:event:user.upstream_unlinked:v1-rc.0',
        userId,
        data: { provider: 'oidc_old', credentialId },
      }))
    );
    // The stored secret stays for the same destination, whatever the method.
    expect(realm.row('corp').config['clientAuthentication']).toMatchObject({
      method: 'client_secret_post',
      clientSecretSealed: SEALED,
    });
    expect(JSON.stringify(realm.row('fresh').config)).not.toContain(
      'clientSecretSealed'
    );
    expect(planOf(realm.state(), providers, true).changes).toEqual([]);
  });

  it('drops the client secret stored for another issuer', async () => {
    const realm = new FakeRealm().add(CORP);
    const wanted = { ...CORP, issuer: 'https://id.other.example.com' };
    await realm.apply(planOf(realm.state(), [wanted]));
    expect(realm.locks).toEqual(['change oidc_corp']);
    expect(JSON.stringify(realm.row('corp').config)).not.toContain(SEALED);
    // Planned again, the import changes nothing and still says what is missing.
    const again = planOf(realm.state(), [wanted]);
    expect(again.changes).toEqual([]);
    expect(again.secretsToSet).toEqual([
      'identityProviders.corp.client_secret',
    ]);
  });

  it('refuses a change of the trust when an account was linked since the plan', async () => {
    const realm = new FakeRealm().add(CORP);
    const plan = planOf(realm.state(), [
      { ...CORP, issuer: 'https://id.other.example.com' },
    ]);
    realm.links.set('oidc_corp', [
      { credentialId: nextId(), userId: nextId() },
    ]);
    await expect(realm.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);
    expect(realm.writes).toEqual([]);
  });

  it('refuses a plan when the provider or a mapper of it changed since', async () => {
    const wanted = [{ ...CORP, display_name: 'Corp SSO', mappers: [] }];
    const renamed = new FakeRealm().add({ ...CORP, mappers: [TITLE] });
    const plan = planOf(renamed.state(), wanted);
    renamed.row('corp').displayName = 'Changed';
    await expect(renamed.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);

    const remapped = new FakeRealm().add({ ...CORP, mappers: [TITLE] });
    const mapper = remapped.mappers.get('oidc_corp')?.[0];
    if (mapper !== undefined) mapper.definition = OFFICE.definition;
    await expect(remapped.apply(plan)).rejects.toBeInstanceOf(PlanChangedError);

    const pruned = new FakeRealm().add(CORP, { links: 1 });
    const deletion = planOf(pruned.state(), [], true);
    pruned.row('corp').hidden = true;
    await expect(pruned.apply(deletion)).rejects.toBeInstanceOf(
      PlanChangedError
    );
    expect(pruned.links.get('oidc_corp')).toHaveLength(1);
  });

  it('never gives a new provider the links of one of its alias that is gone', async () => {
    const realm = new FakeRealm();
    const plan = planOf(realm.state(), [CORP]);
    realm.links.set('oidc_corp', [
      { credentialId: nextId(), userId: nextId() },
    ]);
    await expect(realm.apply(plan)).rejects.toBeInstanceOf(ImportApplyError);
    expect(realm.writes).toEqual([]);
  });

  it('stores the settings the upstream client reads', async () => {
    const realm = new FakeRealm();
    await realm.apply(
      planOf(realm.state(), [{ ...CORP, endpoints: ENDPOINTS }])
    );
    const stored = realm.row('corp').config as unknown as UpstreamOidcSettings;
    expect(stored).toMatchObject({
      issuer: CORP.issuer,
      clientId: CORP.client_id,
      endpoints: ENDPOINTS,
      clientAuthentication: { method: 'client_secret_basic' },
    });
  });
});
