import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  parseRealmFile,
  type RealmFileClient,
  realmFileClientSchema,
  realmFileIdentityProviderSchema,
  type RealmFileMapper,
  type RealmFileResource,
  type RealmFileScope,
} from '@qauth-labs/realm-file';
import { describe, expect, it } from 'vitest';

import { importApprovalFields } from './approval-fields';
import { importRecordOf } from './audit';
import {
  environmentBoundPaths,
  IMPORT_SECTIONS,
  type ImportPlan,
  type ImportSource,
  planImport,
} from './plan';
import { ImportPlanError, type ImportState } from './section';

/**
 * The items only the realm has (#1839), without a database: a plan that does
 * not prune names, section by section, exactly what the same import would
 * delete if it pruned, and nothing for a section the file leaves out; it is
 * no change, so neither the digest, what the import needs, nor what is
 * audited or shown to an approver moves with it.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const SANDBOX: ImportSource = {
  type: 'sandbox',
  realmId: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e70',
  select: [],
};

const client = (
  clientId: string,
  edit: Record<string, unknown> = {}
): RealmFileClient =>
  realmFileClientSchema.parse({
    client_id: clientId,
    name: clientId,
    grant_types: ['authorization_code'],
    redirect_uris: [`https://${clientId}.example.com/callback`],
    ...edit,
  });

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

const mapper = (
  attachment: { client_id: string } | { scope: string },
  name: string
): RealmFileMapper => ({
  ...attachment,
  name,
  definition: {
    type: 'constant',
    claim: [name],
    tokens: ['access_token'],
    value: 'gold',
  },
});

const provider = (alias: string) => ({
  alias,
  display_name: alias,
  issuer: `https://${alias}.example.com`,
  client_id: 'qauth',
  token_endpoint_auth_method: 'client_secret_basic',
});

/** What the realm holds, two of each, the second of which a test's file leaves out. */
const HELD = {
  clients: [client('app'), client('added')],
  resources: [
    resource('https://notes.example.com/api'),
    resource('https://added.example.com/api'),
  ],
  // A system scope is in every catalog, and never removed.
  scopes: [scope('openid'), scope('notes:read'), scope('added:read')],
  roles: [
    { role: 'editor' },
    { role: 'added' },
    { role: 'editor', client_id: 'app' },
    { role: 'editor', client_id: 'added' },
  ],
  groups: [{ group: 'staff' }, { group: 'added' }],
  mappers: [
    mapper({ client_id: 'app' }, 'tier'),
    mapper({ client_id: 'app' }, 'added'),
    mapper({ client_id: 'added' }, 'tier'),
    mapper({ scope: 'notes:read' }, 'tier'),
    mapper({ scope: 'added:read' }, 'tier'),
  ],
  identityProviders: [provider('corp'), provider('added')],
} satisfies Record<string, unknown[]>;

function stateOf(edit: Partial<ImportState> = {}): ImportState {
  return {
    realmId: REALM,
    realmName: 'acme',
    policiesVersion: 7,
    policies: structuredClone(defaultsFromEnv({})) as unknown as Record<
      string,
      unknown
    >,
    setSecrets: [],
    clients: HELD.clients,
    unmanagedClients: new Map([
      ['dev-app', 'a client a developer owns'],
      ['self-made', 'a client that registered itself'],
    ]),
    agentTypes: new Set(),
    scopes: HELD.scopes,
    roles: HELD.roles,
    groups: HELD.groups,
    resources: HELD.resources,
    unmanagedResources: new Map([
      ['https://dev.example.com/api', 'one a developer registered'],
    ]),
    approvedResources: new Set(HELD.resources.map((entry) => entry.resource)),
    mappers: HELD.mappers,
    identityProviders: HELD.identityProviders.map((entry) => ({
      entry: realmFileIdentityProviderSchema.parse(entry),
      uploadedIcon: false,
      clientSecretSet: true,
      linkedCredentials: 2,
    })),
    unmanagedIdentityProviders: new Map([
      ['later', 'its stored settings are of a later release'],
    ]),
    reservedClientId: () => undefined,
    ...edit,
  };
}

const fileOf = (sections: Record<string, unknown>) =>
  parseRealmFile({ realm: 'acme', ...sections });

/** What a plan that prunes deletes whole. A provider's mapper is a member of its entry. */
const deletedBy = (plan: ImportPlan) =>
  plan.changes
    .filter((change) => change.op === 'delete' && change.path === '')
    .map(({ section, key }) => ({ section, key }));

describe('what only the realm has, section by section (#1839)', () => {
  /** A file of one section, and the items it leaves out. */
  const CASES: [section: string, listed: unknown[], left: string[]][] = [
    ['clients', [HELD.clients[0]], ['added']],
    ['resources', [HELD.resources[0]], ['https://added.example.com/api']],
    ['scopes', [scope('notes:read')], ['added:read']],
    ['roles', [HELD.roles[0], HELD.roles[2]], ['added', 'added/editor']],
    ['groups', [HELD.groups[0]], ['added']],
    [
      'mappers',
      [HELD.mappers[0], HELD.mappers[3]],
      ['client:added/tier', 'client:app/added', 'scope:added:read/tier'],
    ],
    ['identityProviders', [HELD.identityProviders[0]], ['added']],
  ];

  it('has a case for every section that lists items', () => {
    expect(CASES.map(([section]) => section)).toEqual(
      IMPORT_SECTIONS.filter((section) => section.naturalKey !== undefined).map(
        (section) => section.name
      )
    );
  });

  it.each(CASES)(
    'names the %s the same file deletes with prune: true',
    (section, listed, left) => {
      const file = fileOf({ [section]: listed });
      const plan = planImport(stateOf(), file);
      expect(plan.changes).toEqual([]);
      expect(plan.onlyInRealm).toEqual(left.map((key) => ({ section, key })));
      const pruned = planImport(stateOf(), file, { prune: true });
      expect(plan.onlyInRealm).toEqual(deletedBy(pruned));
      expect(pruned.onlyInRealm).toEqual([]);
    }
  );

  it.each(CASES)('names all of the %s for an empty list', (section) => {
    const file = fileOf({ [section]: [] });
    const { onlyInRealm } = planImport(stateOf(), file);
    expect(onlyInRealm.length).toBeGreaterThan(1);
    expect(onlyInRealm).toEqual(
      deletedBy(planImport(stateOf(), file, { prune: true }))
    );
  });

  it('names what a file of every section leaves out, but no role or mapper its client or scope takes with it', () => {
    const file = fileOf(
      Object.fromEntries(CASES.map(([section, listed]) => [section, listed]))
    );
    const plan = planImport(stateOf(), file);
    expect(plan.onlyInRealm).toEqual([
      { section: 'clients', key: 'added' },
      { section: 'resources', key: 'https://added.example.com/api' },
      { section: 'scopes', key: 'added:read' },
      { section: 'roles', key: 'added' },
      { section: 'groups', key: 'added' },
      { section: 'mappers', key: 'client:app/added' },
      { section: 'identityProviders', key: 'added' },
    ]);
    expect(plan.onlyInRealm).toEqual(
      deletedBy(planImport(stateOf(), file, { prune: true }))
    );
  });

  it('names nothing of a section the file leaves out, nor of the policies', () => {
    expect(planImport(stateOf(), fileOf({})).onlyInRealm).toEqual([]);
    expect(
      planImport(stateOf(), fileOf({ policies: stateOf().policies }))
        .onlyInRealm
    ).toEqual([]);
  });

  it('never names an item no realm file describes', () => {
    const { onlyInRealm } = planImport(
      stateOf(),
      fileOf({ clients: [], resources: [], identityProviders: [], scopes: [] })
    );
    const keys = onlyInRealm.map((item) => item.key);
    for (const key of [
      'dev-app',
      'self-made',
      'https://dev.example.com/api',
      'later',
      'openid',
    ]) {
      expect(keys).not.toContain(key);
    }
  });

  it('names a client that a mapper or a role of the file still needs, which a pruning import refuses', () => {
    const file = fileOf({
      clients: [HELD.clients[0]],
      roles: HELD.roles,
      mappers: HELD.mappers,
    });
    expect(() => planImport(stateOf(), file, { prune: true })).toThrow(
      ImportPlanError
    );
    expect(planImport(stateOf(), file).onlyInRealm).toEqual([
      { section: 'clients', key: 'added' },
    ]);
  });

  it('masks a user name and password in the key of a client, its roles and its mappers', () => {
    const legacy = 'http://ops:pa55@app.example.com';
    const state = stateOf({
      clients: [client('app', { client_id: legacy })],
      roles: [{ role: 'editor', client_id: legacy }],
      mappers: [
        mapper({ client_id: legacy }, 'tier/one'),
        mapper({ scope: 'notes:read' }, 'tier'),
      ],
    });
    expect(planImport(state, fileOf({ clients: [] })).onlyInRealm).toEqual([
      { section: 'clients', key: 'http://***@app.example.com' },
    ]);
    expect(
      planImport(state, fileOf({ roles: [], mappers: [] })).onlyInRealm
    ).toEqual([
      { section: 'roles', key: 'http://***@app.example.com/editor' },
      {
        section: 'mappers',
        key: 'client:http:~1~1***@app.example.com/tier/one',
      },
      { section: 'mappers', key: 'scope:notes:read/tier' },
    ]);
  });
});

describe('a plan with items only the realm has does what it did without them (#1839)', () => {
  const file = fileOf({
    clients: [{ ...HELD.clients[0], name: 'The app' }],
  });
  const alone = planImport(stateOf({ clients: [client('app')] }), file);
  const beside = planImport(stateOf(), file);

  it('has the same digest, and is the same plan but for the list', () => {
    expect(alone.onlyInRealm).toEqual([]);
    expect(beside.onlyInRealm).toEqual([{ section: 'clients', key: 'added' }]);
    expect(beside.digest).toBe(alone.digest);
    expect({ ...beside, onlyInRealm: [] }).toEqual(alone);
  });

  it('shows an approver and the audit log the same', () => {
    expect(importApprovalFields(beside)).toEqual(importApprovalFields(alone));
    expect(importRecordOf(beside, [])).toEqual(importRecordOf(alone, []));
  });
});

describe('what only the live realm has, in a promotion (#1839, #555)', () => {
  /** A client that describes its environment, with a role and a mapper of its own. */
  const native = client('native', {
    redirect_uris: ['http://127.0.0.1/callback'],
    token_endpoint_auth_method: 'none',
  });
  const state = stateOf({
    clients: [...HELD.clients, native],
    roles: [...HELD.roles, { role: 'editor', client_id: 'native' }],
    mappers: [...HELD.mappers, mapper({ client_id: 'native' }, 'tier')],
    resources: [...HELD.resources, resource('http://localhost:3000/api')],
  });
  const file = fileOf({
    clients: [HELD.clients[0]],
    resources: [HELD.resources[0]],
    roles: [HELD.roles[0], HELD.roles[2]],
    mappers: [HELD.mappers[0]],
    identityProviders: [HELD.identityProviders[0]],
  });

  it('leaves out what a pruning promotion would withhold, and names what it would delete', () => {
    const withheldBy = (prune: boolean) =>
      environmentBoundPaths(state, file, { prune });
    expect(withheldBy(true).map((entry) => entry.path)).toEqual([
      '/clients/native',
      '/resources/http:~1~1localhost:3000~1api',
      '/identityProviders/added',
    ]);
    const plan = planImport(state, file, {
      source: SANDBOX,
      withheld: withheldBy(false),
    });
    const pruned = planImport(state, file, {
      prune: true,
      source: SANDBOX,
      withheld: withheldBy(true),
    });
    expect(plan.onlyInRealm).toEqual(deletedBy(pruned));
    expect(plan.onlyInRealm).toEqual([
      { section: 'clients', key: 'added' },
      { section: 'resources', key: 'https://added.example.com/api' },
      { section: 'roles', key: 'added' },
      // The client stays, so its role and its mapper are on their own.
      { section: 'roles', key: 'native/editor' },
      { section: 'mappers', key: 'client:app/added' },
      { section: 'mappers', key: 'client:native/tier' },
      { section: 'mappers', key: 'scope:added:read/tier' },
      { section: 'mappers', key: 'scope:notes:read/tier' },
    ]);
  });

  it('names each of them for the same file imported as a file', () => {
    const plan = planImport(state, file);
    expect(plan.onlyInRealm).toEqual(
      deletedBy(planImport(state, file, { prune: true }))
    );
    expect(plan.onlyInRealm).toContainEqual({
      section: 'clients',
      key: 'native',
    });
  });
});
