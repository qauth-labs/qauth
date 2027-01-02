import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  parseRealmFile,
  type RealmFileClient,
  realmFileClientSchema,
} from '@qauth-labs/realm-file';
import { defined } from '@qauth-labs/shared-testing/defined';
import { ADMIN_API_AUDIENCE } from '@qauth-labs/shared-validation';
import { assert, describe, expect, it } from 'vitest';

import { IMPORT_CLIENT_FIELD_NAMES } from './client-fields';
import {
  type ImportChange,
  type ImportPlan,
  planDigest,
  planImport,
} from './plan';
import { ImportPlanError, type ImportState } from './section';

/**
 * The import plan of a realm file (#518), without a listener: a fixture
 * state and file give the expected plan change by change; every client
 * field of #518's table moves the right way in both directions; the plan's
 * class is the strictest change's; the digest is stable and moves with
 * anything the plan would do; a file built from the state plans nothing;
 * nothing is deleted unless the import prunes; and the secrets the file's
 * choices need are named, never their values.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';

type Document = Record<string, Record<string, unknown>>;

/** The policies of an empty environment, edited. */
function policiesOf(
  edit: (document: Document) => void = () => undefined
): Document {
  const document = structuredClone(defaultsFromEnv({})) as unknown as Document;
  edit(document);
  return document;
}

const client = (entry: Record<string, unknown>): RealmFileClient =>
  realmFileClientSchema.parse(entry);

const APP = {
  client_id: 'app',
  name: 'App',
  grant_types: ['authorization_code', 'refresh_token'],
  redirect_uris: ['https://app.example.com/callback'],
  scopes: ['openid', 'profile'],
};

const WORKER = {
  client_id: 'worker',
  name: 'Report worker',
  grant_types: ['client_credentials'],
  scopes: ['reports:read'],
  client_credentials_scopes: ['reports:read'],
  token_endpoint_auth_method: 'private_key_jwt',
  jwks_uri: 'https://worker.example.com/jwks.json',
};

/** A realm with the default policies, APP and WORKER, and two clients no file may name. */
function stateOf(edit: Partial<ImportState> = {}): ImportState {
  return {
    realmId: REALM,
    realmName: 'acme',
    policiesVersion: 7,
    policies: policiesOf(),
    setSecrets: [],
    clients: [client(APP), client(WORKER)],
    unmanagedClients: new Map([
      [
        'system',
        'the system client, which the system_client section describes',
      ],
      ['dev-app', 'a client a developer owns'],
    ]),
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
    reservedClientId: (clientId) =>
      clientId === 'portal-system'
        ? 'the system client, which the system_client section describes'
        : clientId.startsWith('https://')
          ? 'a CIMD client_id, which its metadata document describes'
          : undefined,
    ...edit,
  };
}

/** A file: `realm` and the sections given. */
const fileOf = (sections: Record<string, unknown>) =>
  parseRealmFile({ realm: 'acme', ...sections });

/** The members of a change a test compares, beside its values. */
const summary = (change: ImportChange) => ({
  section: change.section,
  key: change.key,
  path: change.path,
  op: change.op,
  direction: change.direction,
  class: change.class,
  effects: change.effects,
  permissions: change.permissions,
});

describe('the plan of a fixture state and file (#518)', () => {
  it('lists every change, section by section, with what each needs', () => {
    const file = fileOf({
      policies: policiesOf((document) => {
        defined(document['password'])['minScore'] = 1;
        defined(document['tokens'])['accessTokenLifespanSeconds'] = 300;
      }),
      clients: [
        {
          ...APP,
          name: 'The App',
          redirect_uris: [
            ...APP.redirect_uris,
            'https://app.example.com/other',
          ],
        },
        {
          client_id: 'cli',
          name: 'Command line',
          grant_types: ['authorization_code'],
          redirect_uris: ['http://127.0.0.1/callback'],
          token_endpoint_auth_method: 'none',
          environment: 'development',
        },
      ],
    });
    const plan = planImport(stateOf(), file);

    expect(plan.changes.map(summary)).toEqual([
      {
        section: 'policies',
        key: null,
        path: 'tokens.accessTokenLifespanSeconds',
        op: 'update',
        direction: 'tightening',
        class: 'write',
        effects: [],
        permissions: ['realms.policies.write'],
      },
      {
        section: 'policies',
        key: null,
        path: 'password.minScore',
        op: 'update',
        direction: 'loosening',
        class: 'security',
        effects: ['credential-path'],
        permissions: ['realms.policies.security'],
      },
      {
        section: 'clients',
        key: 'app',
        path: 'name',
        op: 'update',
        direction: 'neutral',
        class: 'write',
        effects: [],
        permissions: ['clients.write'],
      },
      {
        section: 'clients',
        key: 'app',
        path: 'redirect_uris',
        op: 'update',
        direction: 'loosening',
        class: 'security',
        effects: ['token-content'],
        permissions: ['clients.security'],
      },
      {
        section: 'clients',
        key: 'cli',
        path: '',
        op: 'create',
        direction: 'loosening',
        class: 'security',
        effects: ['token-content'],
        permissions: ['clients.security'],
      },
    ]);

    const [lifetime, score, name, redirects, created] = plan.changes;
    assert.isDefined(lifetime);
    assert.isDefined(score);
    assert.isDefined(name);
    assert.isDefined(redirects);
    assert.isDefined(created);
    expect([lifetime.before, lifetime.after]).toEqual([900, 300]);
    expect([score.before, score.after]).toEqual([2, 1]);
    expect([name.before, name.after]).toEqual(['App', 'The App']);
    expect(redirects.before).toEqual(['https://app.example.com/callback']);
    expect(redirects.after).toEqual([
      'https://app.example.com/callback',
      'https://app.example.com/other',
    ]);
    expect(created.before).toBeNull();
    expect(created.after).toMatchObject({
      client_id: 'cli',
      name: 'Command line',
      token_endpoint_auth_method: 'none',
      require_pkce: true,
      environment: 'development',
    });
    // A public client gets no secret; a development client with a loopback
    // redirect URI describes the environment it runs in.
    expect([created.needsSecret, created.environmentBound]).toEqual([
      false,
      true,
    ]);
    expect(created.scopes).toEqual(['qauth:admin:security']);
    expect(lifetime.scopes).toEqual(['qauth:admin:write']);

    expect(plan).toMatchObject({
      realmId: REALM,
      baseVersion: 7,
      prune: false,
      class: 'security',
      effects: ['credential-path', 'token-content'],
      permissions: [
        'clients.security',
        'clients.write',
        'realms.policies.security',
        'realms.policies.write',
      ],
      scopes: ['qauth:admin:write', 'qauth:admin:security'],
      approvalRequired: true,
      secretsToSet: [],
      warnings: [],
    });
    // WORKER is not in the file and the import does not prune: it stays.
    expect(plan.changes.some((change) => change.key === 'worker')).toBe(false);
  });

  it('warns when the file names another realm, and plans it all the same', () => {
    const plan = planImport(
      stateOf(),
      parseRealmFile({ realm: 'acme-sandbox' })
    );
    expect(plan.changes).toEqual([]);
    expect(plan.warnings).toEqual([
      'the file describes the realm "acme-sandbox" and is imported into "acme": the target realm is the one the import names',
    ]);
  });

  it('refuses a section it does not plan yet, naming it', () => {
    const file = fileOf({
      cimd_clients: [
        { client_id: 'https://agent.example.com/client.json', scopes: [] },
      ],
    });
    expect(() => planImport(stateOf(), file)).toThrow(ImportPlanError);
    try {
      planImport(stateOf(), file);
    } catch (error) {
      expect((error as ImportPlanError).issues).toEqual([
        {
          pointer: '/cimd_clients',
          message:
            'this server does not import the cimd_clients section yet: leave it out of the file, and change it through its own operations',
        },
      ]);
    }
  });

  it('refuses a file that names a client no realm file manages', () => {
    const file = fileOf({ clients: [APP, { ...APP, client_id: 'dev-app' }] });
    try {
      planImport(stateOf(), file);
      expect.unreachable('a developer’s client is never taken over');
    } catch (error) {
      expect(error).toBeInstanceOf(ImportPlanError);
      expect((error as ImportPlanError).issues).toEqual([
        {
          pointer: '/clients/1/client_id',
          message:
            'names a client of the realm that no realm file manages (a client a developer owns): an import never takes it over',
        },
      ]);
    }
  });

  it('refuses a client the file would create under an id kept for the system client or a CIMD client', () => {
    const file = fileOf({
      clients: [
        APP,
        { ...APP, client_id: 'portal-system' },
        { ...APP, client_id: 'https://tool.example.com/client.json' },
      ],
    });
    try {
      planImport(stateOf(), file);
      expect.unreachable('a reserved client_id is never created');
    } catch (error) {
      expect(error).toBeInstanceOf(ImportPlanError);
      expect(
        (error as ImportPlanError).issues.map((issue) => issue.pointer)
      ).toEqual(['/clients/1/client_id', '/clients/2/client_id']);
      expect((error as ImportPlanError).issues[0]?.message).toContain(
        'the system client'
      );
    }
  });

  describe('the agent types a client may start (ADR-014 §11, #1687)', () => {
    const agentType = (client_id: string, fields = {}) => ({
      client_id,
      name: client_id,
      grant_types: ['authorization_code', 'refresh_token'],
      redirect_uris: [`https://${client_id}.example.com/callback`],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: `https://${client_id}.example.com/jwks.json`,
      is_agent: true,
      max_agent_mode: 'readonly',
      ...fields,
    });
    const leadOf = (spawn_allowlist: string[], fields = {}) =>
      agentType('lead', { spawn_allowlist, ...fields });

    /** What the plan of `clients` refuses, in a realm with a `reviewer` of its own and a developer's agent type. */
    function issuesOf(
      clients: readonly Record<string, unknown>[],
      prune = false
    ) {
      const state = stateOf({
        clients: [client(APP), client(agentType('reviewer'))],
        unmanagedClients: new Map([['dev-agent', 'a client a developer owns']]),
        agentTypes: new Set(['reviewer', 'dev-agent']),
      });
      try {
        planImport(state, fileOf({ clients }), { prune });
        return [];
      } catch (error) {
        if (!(error instanceof ImportPlanError)) throw error;
        return error.issues.map(({ pointer, message }) => [
          pointer,
          message.split(':')[0],
        ]);
      }
    }
    const NO_TYPE = 'names no agent type';

    it('are of the realm or of the file, whoever manages them, the client itself among them', () => {
      expect(
        issuesOf([
          leadOf(['reviewer', 'dev-agent', 'tester', 'lead']),
          agentType('tester'),
        ])
      ).toEqual([]);
    });

    it('are refused where one is no agent type, each by its place in the file', () => {
      expect(
        issuesOf([
          leadOf(['reviewer', 'notes-app', 'nobody', 'self-made']),
          APP,
          // An agent client without a mode is no agent type.
          agentType('self-made', { max_agent_mode: undefined }),
        ])
      ).toEqual([
        ['/clients/0/spawn_allowlist/1', NO_TYPE],
        ['/clients/0/spawn_allowlist/2', NO_TYPE],
        ['/clients/0/spawn_allowlist/3', NO_TYPE],
      ]);
    });

    it('are refused where the import itself makes one none', () => {
      const ceased = agentType('reviewer', { is_agent: false });
      expect(issuesOf([leadOf(['reviewer']), ceased])).toEqual([
        ['/clients/0/spawn_allowlist/0', NO_TYPE],
      ]);
      // The prune deletes the realm's reviewer, and leaves a developer's.
      expect(issuesOf([leadOf(['reviewer', 'dev-agent'])], true)).toEqual([
        ['/clients/0/spawn_allowlist/0', NO_TYPE],
      ]);
    });

    it.each([
      ['an ordinary client', { is_agent: false }],
      ['an agent client without a mode', { max_agent_mode: undefined }],
    ])('are refused on %s, and an empty list is not', (_case, fields) => {
      expect(issuesOf([leadOf(['reviewer'], fields)])).toEqual([
        [
          '/clients/0/spawn_allowlist',
          'lists agent types to start on a client that is no agent type',
        ],
      ]);
      expect(issuesOf([leadOf([], fields)])).toEqual([]);
    });

    it('loosen with one added and tighten with one taken off, each a security change', () => {
      const types = ['lead', 'reviewer', 'tester'];
      const planOf = (before: string[], after: string[]) =>
        planImport(
          stateOf({
            clients: [client(leadOf(before))],
            agentTypes: new Set(types),
          }),
          fileOf({ clients: [leadOf(after)] })
        );
      expect(
        planOf(['reviewer'], ['tester', 'reviewer']).changes
      ).toMatchObject([
        {
          key: 'lead',
          path: 'spawn_allowlist',
          op: 'update',
          before: ['reviewer'],
          after: ['reviewer', 'tester'],
          direction: 'loosening',
          class: 'security',
          effects: ['token-content'],
        },
      ]);
      expect(planOf(['reviewer', 'tester'], ['tester'])).toMatchObject({
        class: 'security',
        approvalRequired: true,
        changes: [{ direction: 'tightening' }],
      });
      // A set: its order says nothing.
      expect(planOf(types, [...types].reverse()).changes).toEqual([]);
    });
  });

  describe('the most an agent type may ever hold (ADR-014 §5, #1701)', () => {
    const agentOf = (registered_rights?: unknown, fields = {}) => ({
      client_id: 'lead',
      name: 'Lead',
      grant_types: ['authorization_code', 'refresh_token'],
      redirect_uris: ['https://lead.example.com/callback'],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://lead.example.com/jwks.json',
      is_agent: true,
      max_agent_mode: 'readonly',
      registered_rights,
      ...fields,
    });
    const planOf = (before: unknown, after: unknown) =>
      planImport(
        stateOf({ clients: [client(agentOf(before))] }),
        fileOf({ clients: [agentOf(after)] })
      );
    const HERE = { actions: ['read'], locations: ['here'] };

    it.each([
      ['an action', { a: { actions: ['read', 'write'], locations: ['here'] } }],
      ['a place', { a: { actions: ['read'], locations: ['here', 'there'] } }],
      ['every place', { a: { actions: ['read'] } }],
      [
        'an adapter',
        { a: HERE, b: { actions: ['read'], locations: ['here'] } },
      ],
      // Every object inherits a member of this name.
      ['an adapter named constructor', { a: HERE, constructor: HERE }],
      ['an action for another', { a: { ...HERE, actions: ['write'] } }],
      ['the same under another adapter', { b: HERE }],
    ])(
      'loosens with %s added, and is taken back by a security change too',
      (_what, more) => {
        const added = planOf({ a: HERE }, more);
        expect(added).toMatchObject({
          class: 'security',
          approvalRequired: true,
        });
        expect(added.changes).toMatchObject([
          {
            key: 'lead',
            path: 'registered_rights',
            op: 'update',
            before: { a: HERE },
            after: more,
            direction: 'loosening',
            class: 'security',
            effects: ['token-content'],
          },
        ]);
        expect(planOf(more, { a: HERE })).toMatchObject({ class: 'security' });
      }
    );

    it.each([
      ['an action', { a: { actions: [], locations: ['here'] } }],
      ['a place', { a: { actions: ['read'], locations: [] } }],
      ['every place, for a list', { a: HERE, b: HERE }],
      ['an adapter', { a: HERE }],
      ['all of them', undefined],
    ])('tightens with %s taken off', (_what, less) => {
      expect(
        planOf({ a: HERE, b: { actions: ['read'] } }, less).changes
      ).toMatchObject([{ direction: 'tightening', class: 'security' }]);
    });

    it('is a set of sets: no order of it is a change', () => {
      expect(
        planOf(
          { a: { actions: ['x', 'y'], locations: ['p', 'q'] }, b: HERE },
          { b: HERE, a: { locations: ['q', 'p'], actions: ['y', 'x'] } }
        ).changes
      ).toEqual([]);
      expect(planOf({}, undefined).changes).toEqual([]);
    });

    it.each([
      ['an ordinary client', { is_agent: false }],
      ['an agent client without a mode', { max_agent_mode: undefined }],
    ])('is refused on %s, and an empty one is not', (_case, fields) => {
      const plan = (rights: unknown) =>
        planImport(stateOf(), fileOf({ clients: [agentOf(rights, fields)] }));
      expect(() => plan({ a: HERE })).toThrow(ImportPlanError);
      expect(() => plan({ a: HERE })).toThrow('/clients/0/registered_rights');
      expect(plan({}).changes).toHaveLength(1);
    });
  });

  describe('the resources a client may report about (ADR-014 §7, #1678)', () => {
    const entryOf = (event_audiences?: string[]) => ({
      client_id: 'notes-api',
      name: 'Notes API',
      grant_types: ['client_credentials'],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://notes.example.com/jwks.json',
      event_audiences,
    });
    const changesOf = (before?: string[], after?: string[]) =>
      planImport(
        stateOf({ clients: [client(entryOf(before))] }),
        fileOf({ clients: [entryOf(after)] })
      ).changes;
    const [ONE, OTHER] = ['https://a.example', 'https://b.example'];

    it('loosen with one added, and tighten with one taken off', () => {
      expect(changesOf(undefined, [ONE])).toMatchObject([
        {
          key: 'notes-api',
          path: 'event_audiences',
          before: null,
          after: [ONE],
          direction: 'loosening',
          class: 'security',
        },
      ]);
      expect(changesOf([ONE, OTHER], [OTHER])).toMatchObject([
        { direction: 'tightening', class: 'security' },
      ]);
      expect(changesOf([ONE], undefined)).toMatchObject([
        { before: [ONE], after: null, direction: 'tightening' },
      ]);
    });

    it('are a set, and an empty one is none: neither is a change', () => {
      expect(changesOf([ONE, OTHER], [OTHER, ONE])).toEqual([]);
      expect(changesOf([], undefined)).toEqual([]);
    });

    it('are refused on a public client, and an empty list is not', () => {
      const plan = (audiences: string[]) =>
        planImport(
          stateOf(),
          fileOf({
            clients: [
              {
                client_id: 'notes-web',
                name: 'Notes',
                grant_types: ['authorization_code'],
                redirect_uris: ['https://notes.example.com/callback'],
                token_endpoint_auth_method: 'none',
                event_audiences: audiences,
              },
            ],
          })
        );
      expect(() => plan([ONE])).toThrow(ImportPlanError);
      expect(() => plan([ONE])).toThrow('/clients/0/event_audiences');
      expect(plan([]).changes).toHaveLength(1);
    });
  });

  it('plans a change of a client the realm already manages, whatever its id', () => {
    const state = stateOf({
      clients: [
        client({ ...APP, client_id: 'https://legacy.example.com/app' }),
        client(WORKER),
      ],
    });
    const plan = planImport(
      state,
      fileOf({
        clients: [
          {
            ...APP,
            client_id: 'https://legacy.example.com/app',
            name: 'Renamed',
          },
          WORKER,
        ],
      })
    );
    expect(plan.changes.map((change) => change.path)).toEqual(['name']);
  });

  it('gives creating a client whose audience names the admin API the effect administration', () => {
    const plan = planImport(
      stateOf(),
      fileOf({
        clients: [
          APP,
          WORKER,
          { ...WORKER, client_id: 'ops', audience: [ADMIN_API_AUDIENCE] },
        ],
      })
    );
    expect(plan.changes.find((change) => change.key === 'ops')).toMatchObject({
      op: 'create',
      effects: ['token-content', 'administration'],
    });
  });

  it('gives a new client that authenticates with a secret needsSecret, and one with an admin scope administration', () => {
    const plan = planImport(
      stateOf(),
      fileOf({
        clients: [
          APP,
          WORKER,
          {
            client_id: 'console',
            name: 'Console',
            grant_types: ['client_credentials'],
            scopes: ['qauth:admin:read'],
            token_endpoint_auth_method: 'private_key_jwt',
            jwks_uri: 'https://console.example.com/jwks.json',
          },
          {
            client_id: 'web',
            name: 'Web',
            grant_types: ['client_credentials'],
          },
        ],
      })
    );
    const byKey = new Map(plan.changes.map((change) => [change.key, change]));
    expect(byKey.get('console')).toMatchObject({
      op: 'create',
      effects: ['token-content', 'administration'],
      needsSecret: false,
    });
    // client_secret_basic is the seed manifest's default.
    expect(byKey.get('web')).toMatchObject({ op: 'create', needsSecret: true });
  });
});

/** The change of `field` when the realm's client is `before` and the file's `after`. */
function changeOfField(
  field: string,
  before: Record<string, unknown>,
  after: Record<string, unknown>
): ImportChange | undefined {
  const state = stateOf({
    clients: [client(before)],
    roles: [{ role: 'admin' }, { role: 'viewer' }],
  });
  const plan = planImport(state, fileOf({ clients: [after] }));
  return plan.changes.find((change) => change.path === field);
}

const BASE = {
  client_id: 'c',
  name: 'C',
  grant_types: ['authorization_code'],
  redirect_uris: ['https://c.example.com/callback'],
};
const SIGNED = {
  ...BASE,
  token_endpoint_auth_method: 'private_key_jwt',
  jwks_uri: 'https://c.example.com/jwks.json',
};
const MACHINE = {
  client_id: 'c',
  name: 'C',
  grant_types: ['client_credentials'],
};
const KEY = {
  kty: 'OKP',
  crv: 'Ed25519',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
};
const OTHER_KEY = {
  kty: 'OKP',
  crv: 'Ed25519',
  x: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'.slice(
    0,
    43
  ),
};

/** One field of #518's table: a stricter entry, a looser one, and which way the change from the first to the second moves. */
interface DirectionCase {
  readonly field: string;
  readonly stricter: Record<string, unknown>;
  readonly looser: Record<string, unknown>;
}

const DIRECTION_CASES: readonly DirectionCase[] = [
  {
    field: 'redirect_uris',
    stricter: BASE,
    looser: {
      ...BASE,
      redirect_uris: [...BASE.redirect_uris, 'https://c.example.com/two'],
    },
  },
  {
    field: 'scopes',
    stricter: { ...BASE, scopes: ['openid'] },
    looser: { ...BASE, scopes: ['openid', 'email'] },
  },
  {
    field: 'grant_types',
    stricter: BASE,
    looser: { ...BASE, grant_types: ['authorization_code', 'refresh_token'] },
  },
  {
    field: 'response_types',
    stricter: { ...MACHINE, response_types: [] },
    looser: { ...MACHINE, response_types: ['code'] },
  },
  {
    field: 'audience',
    stricter: { ...MACHINE, audience: ['https://api.example.com'] },
    looser: {
      ...MACHINE,
      audience: ['https://api.example.com', 'https://other.example.com'],
    },
  },
  {
    field: 'require_pkce',
    stricter: BASE,
    looser: { ...BASE, require_pkce: false },
  },
  {
    field: 'token_endpoint_auth_method',
    stricter: SIGNED,
    looser: { ...SIGNED, token_endpoint_auth_method: 'client_secret_basic' },
  },
  {
    field: 'token_endpoint_auth_method',
    stricter: { ...BASE, token_endpoint_auth_method: 'client_secret_post' },
    looser: { ...BASE, token_endpoint_auth_method: 'none' },
  },
  {
    field: 'is_agent',
    stricter: SIGNED,
    looser: { ...SIGNED, is_agent: true },
  },
  {
    field: 'max_agent_mode',
    stricter: { ...SIGNED, is_agent: true },
    looser: { ...SIGNED, is_agent: true, max_agent_mode: 'readonly' },
  },
  {
    field: 'max_agent_mode',
    stricter: { ...SIGNED, is_agent: true, max_agent_mode: 'readonly' },
    looser: { ...SIGNED, is_agent: true, max_agent_mode: 'exec' },
  },
  {
    field: 'environment',
    stricter: BASE,
    looser: { ...BASE, environment: 'development' },
  },
  {
    field: 'environment',
    stricter: { ...BASE, environment: 'production' },
    looser: { ...BASE, environment: 'staging' },
  },
  {
    field: 'sign_in_policy',
    stricter: { ...BASE, sign_in_policy: { mfa: 'required' } },
    looser: BASE,
  },
  {
    field: 'sign_in_policy',
    stricter: { ...BASE, sign_in_policy: { methods: ['passkey'] } },
    looser: { ...BASE, sign_in_policy: { methods: ['password', 'passkey'] } },
  },
  {
    field: 'service_account_roles',
    stricter: { ...MACHINE, service_account_roles: [{ role: 'viewer' }] },
    looser: {
      ...MACHINE,
      service_account_roles: [{ role: 'admin' }, { role: 'viewer' }],
    },
  },
];

describe('the direction of each client field of #518’s table, both ways', () => {
  it.each(DIRECTION_CASES)(
    '$field: toward the stricter tightens, toward the looser loosens',
    ({ field, stricter, looser }) => {
      expect(changeOfField(field, stricter, looser)?.direction).toBe(
        'loosening'
      );
      expect(changeOfField(field, looser, stricter)?.direction).toBe(
        'tightening'
      );
    }
  );

  it('counts any change of a key set or its URL as loosening, its direction unknown', () => {
    const one = {
      ...BASE,
      token_endpoint_auth_method: 'private_key_jwt',
      jwks: { keys: [KEY] },
    };
    const two = { ...one, jwks: { keys: [OTHER_KEY] } };
    expect(changeOfField('jwks', one, two)?.direction).toBe('loosening');
    expect(changeOfField('jwks', two, one)?.direction).toBe('loosening');
    const moved = { ...SIGNED, jwks_uri: 'https://keys.example.com/jwks.json' };
    expect(changeOfField('jwks_uri', SIGNED, moved)?.direction).toBe(
      'loosening'
    );
    expect(changeOfField('jwks_uri', moved, SIGNED)?.direction).toBe(
      'loosening'
    );
  });

  it('leaves the two secret methods as strict as each other', () => {
    const basic = {
      ...BASE,
      token_endpoint_auth_method: 'client_secret_basic',
    };
    const post = { ...BASE, token_endpoint_auth_method: 'client_secret_post' };
    expect(
      changeOfField('token_endpoint_auth_method', basic, post)?.direction
    ).toBe('neutral');
    expect(
      changeOfField('token_endpoint_auth_method', post, basic)?.direction
    ).toBe('neutral');
  });

  it('ranks private_key_jwt above a secret above none, both ways', () => {
    const none = { ...SIGNED, token_endpoint_auth_method: 'none' };
    expect(
      changeOfField('token_endpoint_auth_method', SIGNED, none)?.direction
    ).toBe('loosening');
    expect(
      changeOfField('token_endpoint_auth_method', none, SIGNED)?.direction
    ).toBe('tightening');
  });

  it('gives a looser environment the effect posture-loosening, and a stricter one none', () => {
    const development = { ...BASE, environment: 'development' };
    expect(changeOfField('environment', BASE, development)).toMatchObject({
      class: 'security',
      effects: ['posture-loosening'],
      environmentBound: true,
    });
    expect(changeOfField('environment', development, BASE)).toMatchObject({
      class: 'write',
      effects: [],
    });
  });

  it('keeps the name and the description neutral, both ways', () => {
    const named = { ...BASE, name: 'Other', description: 'A description' };
    for (const field of ['name', 'description']) {
      expect(changeOfField(field, BASE, named)?.direction).toBe('neutral');
      expect(changeOfField(field, named, BASE)?.direction).toBe('neutral');
    }
  });

  it('has a direction for every member of a clients entry but its natural key', () => {
    expect(IMPORT_CLIENT_FIELD_NAMES).toEqual(
      Object.keys(realmFileClientSchema.shape).filter(
        (name) => name !== 'client_id'
      )
    );
  });
});

describe('the class of a plan (#518)', () => {
  it('is write when every change is a display field, and security once one change is', () => {
    const display = planImport(
      stateOf(),
      fileOf({
        clients: [
          { ...APP, name: 'Renamed', description: 'Shown to admins' },
          WORKER,
        ],
      })
    );
    expect(display.changes.map((change) => change.path)).toEqual([
      'name',
      'description',
    ]);
    expect(display).toMatchObject({
      class: 'write',
      effects: [],
      permissions: ['clients.write'],
      scopes: ['qauth:admin:write'],
      approvalRequired: false,
    });

    const withSecurity = planImport(
      stateOf(),
      fileOf({
        clients: [
          {
            ...APP,
            name: 'Renamed',
            redirect_uris: [
              ...APP.redirect_uris,
              'https://app.example.com/more',
            ],
          },
          WORKER,
        ],
      })
    );
    expect(withSecurity).toMatchObject({
      class: 'security',
      effects: ['token-content'],
      permissions: ['clients.security', 'clients.write'],
      scopes: ['qauth:admin:write', 'qauth:admin:security'],
      approvalRequired: true,
    });
  });

  it.each([
    // No admin operation writes it: it fails closed.
    ['id_jag_targets', SIGNED, ['https://as.example.com']],
    // `clients.update` writes the next three (#1741). The agent types an agent type may start (ADR-014 §11, #1687): itself here.
    [
      'spawn_allowlist',
      { ...SIGNED, is_agent: true, max_agent_mode: 'exec' },
      [SIGNED.client_id],
    ],
    // The most an agent type may hold (ADR-014 §5, #1701).
    [
      'registered_rights',
      { ...SIGNED, is_agent: true, max_agent_mode: 'exec' },
      { github: { actions: ['contents:read'] } },
    ],
    // The resources a client may report about (ADR-014 §7, #1678).
    ['event_audiences', SIGNED, ['https://api.example.com/notes']],
  ])(
    'classifies %s as a security change, both ways',
    (field, client, value) => {
      const targets = { ...client, [field]: value };
      for (const [before, after] of [
        [client, targets],
        [targets, client],
      ]) {
        expect(
          changeOfField(field, defined(before), defined(after))
        ).toMatchObject({
          class: 'security',
          effects: ['token-content'],
          permissions: ['clients.security'],
        });
      }
    }
  );

  it('makes every change of a client that holds an admin scope a security change with administration', () => {
    const admin = {
      ...SIGNED,
      grant_types: ['client_credentials'],
      scopes: ['qauth:admin:read'],
    };
    expect(
      changeOfField('name', admin, { ...admin, name: 'Renamed' })
    ).toMatchObject({
      class: 'security',
      effects: ['administration'],
      permissions: ['admins.security', 'clients.security'],
    });
  });
});

describe('the digest of a plan (#518)', () => {
  const file = () =>
    fileOf({
      policies: policiesOf((document) => {
        defined(document['password'])['minScore'] = 3;
      }),
      clients: [{ ...APP, scopes: ['profile', 'openid', 'email'] }, WORKER],
    });

  it('is stable for equal input, whatever the order the file lists its entries and sets in', () => {
    const first = planImport(stateOf(), file());
    const reordered = fileOf({
      policies: policiesOf((document) => {
        defined(document['password'])['minScore'] = 3;
      }),
      clients: [WORKER, { ...APP, scopes: ['email', 'openid', 'profile'] }],
    });
    expect(planImport(stateOf(), file()).digest).toBe(first.digest);
    expect(planImport(stateOf(), reordered).digest).toBe(first.digest);
    expect(first.digest).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(planDigest(first)).toBe(first.digest);
  });

  it('differs for the base version, the realm, the prune flag and any change', () => {
    const base = planImport(stateOf(), file()).digest;
    const digests = [
      planImport(stateOf({ policiesVersion: 8 }), file()).digest,
      planImport(
        stateOf({ realmId: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e70' }),
        file()
      ).digest,
      planImport(stateOf(), file(), { prune: true }).digest,
      planImport(
        stateOf(),
        fileOf({
          policies: policiesOf((document) => {
            defined(document['password'])['minScore'] = 4;
          }),
          clients: [{ ...APP, scopes: ['profile', 'openid', 'email'] }, WORKER],
        })
      ).digest,
      planImport(
        stateOf({
          clients: [client({ ...APP, name: 'Old name' }), client(WORKER)],
        }),
        file()
      ).digest,
    ];
    for (const digest of digests) expect(digest).not.toBe(base);
    expect(new Set(digests).size).toBe(digests.length);
  });

  it('leaves the warnings out', () => {
    const named = planImport(stateOf(), file());
    const renamed = planImport(stateOf({ realmName: 'other' }), file());
    expect(renamed.warnings).not.toEqual(named.warnings);
    expect(renamed.digest).toBe(named.digest);
  });
});

describe('a file built from the realm’s state (#518)', () => {
  it('plans no change', () => {
    const state = stateOf({
      policies: policiesOf((document) => {
        defined(document['password'])['minScore'] = 4;
        defined(document['tokens'])['accessTokenLifespanSeconds'] = 600;
      }),
    });
    const file = parseRealmFile({
      realm: 'acme',
      policies: state.policies,
      clients: state.clients,
    });
    const plan: ImportPlan = planImport(state, file);
    expect(plan.changes).toEqual([]);
    expect(plan).toMatchObject({
      class: 'write',
      effects: [],
      permissions: [],
      scopes: [],
      approvalRequired: false,
      secretsToSet: [],
    });
    // Pruning removes nothing either: the file lists every client.
    expect(planImport(state, file, { prune: true }).changes).toEqual([]);
  });

  it('plans no change when the file leaves out what the seed manifest defaults', () => {
    const explicit = {
      ...APP,
      response_types: ['code'],
      require_pkce: true,
      token_endpoint_auth_method: 'client_secret_basic',
      is_agent: false,
      environment: 'production',
      post_logout_redirect_uris: [],
      id_jag_targets: [],
    };
    const plan = planImport(
      stateOf({ clients: [client(explicit), client(WORKER)] }),
      fileOf({ clients: [APP, WORKER] })
    );
    expect(plan.changes).toEqual([]);
  });
});

describe('deletes (#518)', () => {
  it('never deletes by default: a client the file leaves out stays', () => {
    const plan = planImport(stateOf(), fileOf({ clients: [APP] }));
    expect(plan.changes).toEqual([]);
  });

  it('deletes a client the file leaves out only when the import prunes', () => {
    const plan = planImport(stateOf(), fileOf({ clients: [APP] }), {
      prune: true,
    });
    expect(plan.changes.map(summary)).toEqual([
      {
        section: 'clients',
        key: 'worker',
        path: '',
        op: 'delete',
        direction: 'tightening',
        class: 'security',
        effects: ['token-content'],
        permissions: ['clients.security'],
      },
    ]);
    expect(plan.changes[0]?.before).toMatchObject({
      client_id: 'worker',
      name: 'Report worker',
    });
    expect(plan.changes[0]?.after).toBeNull();
    expect(plan.prune).toBe(true);
  });

  it('deletes nothing for a file without a clients section, pruning or not', () => {
    expect(planImport(stateOf(), fileOf({}), { prune: true }).changes).toEqual(
      []
    );
  });
});

describe('the secrets a file needs (#518)', () => {
  const smtp = (host = 'smtp.example.com') =>
    policiesOf((document) => {
      defined(document['mail'])['provider'] = 'smtp';
      defined(document['mail'])['fromAddress'] = 'no-reply@example.com';
      defined(document['mail'])['smtp'] = {
        ...(defined(document['mail'])['smtp'] as object),
        host,
        port: 587,
        user: 'mailer',
      };
    });

  it('names mail.smtp.password when the file selects smtp and none is stored, on the change that selects it', () => {
    const plan = planImport(stateOf(), fileOf({ policies: smtp() }));
    expect(plan.secretsToSet).toEqual(['mail.smtp.password']);
    const provider = plan.changes.find(
      (change) => change.path === 'mail.provider'
    );
    expect(provider).toMatchObject({
      before: 'mock',
      after: 'smtp',
      needsSecret: true,
    });
    const from = plan.changes.find(
      (change) => change.path === 'mail.fromAddress'
    );
    expect(from?.needsSecret).toBe(false);
  });

  it('names none when the password is stored and the server stays the same', () => {
    const plan = planImport(
      stateOf({ policies: smtp(), setSecrets: ['mail.smtp.password'] }),
      fileOf({ policies: smtp() })
    );
    expect(plan.secretsToSet).toEqual([]);
  });

  it('names the password again when the file moves the smtp server', () => {
    const plan = planImport(
      stateOf({ policies: smtp(), setSecrets: ['mail.smtp.password'] }),
      fileOf({ policies: smtp('smtp.other.example.com') })
    );
    expect(plan.secretsToSet).toEqual(['mail.smtp.password']);
    expect(
      plan.changes.find((change) => change.path === 'mail.smtp.host')
        ?.needsSecret
    ).toBe(true);
  });

  it('keeps a stored secret: a file holds none, so no change sets or clears it', () => {
    const plan = planImport(
      stateOf({ policies: smtp(), setSecrets: ['mail.smtp.password'] }),
      fileOf({ policies: smtp() })
    );
    expect(plan.changes).toEqual([]);
  });

  it('names none for a file without policies', () => {
    expect(planImport(stateOf(), fileOf({})).secretsToSet).toEqual([]);
  });
});

describe('values that carry a secret (#518)', () => {
  it('masks the user name and password of a URL the realm stores', () => {
    const stored = {
      ...SIGNED,
      jwks_uri: 'https://keys.example.com/jwks.json',
    };
    const state = stateOf({
      clients: [
        {
          ...client(stored),
          jwks_uri: 'https://user:s3cret-value@keys.example.com/jwks.json',
        },
      ],
    });
    const plan = planImport(state, fileOf({ clients: [SIGNED] }));
    const change = plan.changes.find((entry) => entry.path === 'jwks_uri');
    expect(change?.before).toBe('https://***@keys.example.com/jwks.json');
    expect(JSON.stringify(plan)).not.toContain('s3cret-value');
  });
});
