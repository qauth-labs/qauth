import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { defaultsFromEnv } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  parseRealmFile,
  type RealmFileClient,
  realmFileClientSchema,
} from '@qauth-labs/realm-file';
import { defined } from '@qauth-labs/shared-testing/defined';
import { describe, expect, it } from 'vitest';

import { parseSeedFile } from '../../helpers/seed-oauth-clients-command';
import type { OAuthClientRecord } from '../clients/representation';
import {
  applyPlan,
  type ApplyPlanDependencies,
  type ImportTransaction,
} from './apply';
import { planImport } from './plan';
import { ImportPlanError, type ImportState } from './section';
import {
  retiredSecretClients,
  SEED_COMMAND,
  seedAuditEntry,
  seedClassification,
  seedFailureAuditEntry,
  seedPlan,
  seedPlanFile,
  type SeedResult,
  type SeedRun,
  selectSeedClients,
  vouchableClients,
  withSpawnTargets,
  withVouchedClients,
} from './seed';
import { NOT_PROVISIONED_REASON } from './state';

/**
 * The seed script's run (#533) without a database: which `clients` entries a
 * run creates, converges, skips and refuses; the file the import plans; the
 * audit row; and the golden test, which holds every seed manifest fixture of
 * the repository to the rows the seed wrote before it applied them through
 * the import (`seed-golden/`).
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const DEFAULTS = structuredClone(defaultsFromEnv({})) as unknown as Record<
  string,
  Record<string, unknown>
>;
const REPO_ROOT = join(__dirname, '..', '..', '..', '..', '..', '..');
const TX = { transaction: true } as unknown as ImportTransaction;

const entry = (fields: Record<string, unknown>): RealmFileClient =>
  realmFileClientSchema.parse({
    name: 'A client',
    grant_types: ['client_credentials'],
    ...fields,
  });

/** A realm that holds `managed` and the unmanaged clients given, each with why. */
function stateOf(
  managed: readonly RealmFileClient[],
  unmanaged: Record<string, string> = {}
): ImportState {
  return {
    realmId: REALM,
    realmName: 'master',
    policiesVersion: 3,
    policies: structuredClone(DEFAULTS),
    setSecrets: [],
    clients: [...managed],
    unmanagedClients: new Map(Object.entries(unmanaged)),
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
      clientId === 'system'
        ? 'the system client, which the system_client section describes'
        : clientId.startsWith('https://')
          ? 'a CIMD client_id, which its metadata document describes'
          : undefined,
  };
}

const KEPT = entry({ client_id: 'kept' });
const LIMITED = entry({
  client_id: 'limited',
  scopes: ['ssf:stream', 'openid'],
  client_credentials_scopes: ['ssf:stream'],
});
const STATE = stateOf([KEPT, LIMITED], {
  'dev-app': 'a client a developer owns',
  orphan: NOT_PROVISIONED_REASON,
});

describe('selectSeedClients', () => {
  const file = [
    entry({ client_id: 'new' }),
    entry({ client_id: 'kept', name: 'Renamed' }),
    entry({ client_id: 'dev-app' }),
    entry({ client_id: 'https://app.example.com/client.json' }),
  ];

  it('creates what the realm lacks and skips what it holds, whoever manages it, by default', () => {
    expect(selectSeedClients(STATE, file, 'create')).toEqual({
      planned: [file[0]],
      created: ['new'],
      converged: [],
      skipped: ['kept', 'dev-app'],
      refused: [
        {
          clientId: 'https://app.example.com/client.json',
          kind: 'reserved',
          reason: 'a CIMD client_id, which its metadata document describes',
        },
      ],
    });
  });

  it.each(['rotate', 'sync'] as const)(
    'with --%s converges a managed client and refuses one no realm file manages',
    (mode) => {
      const selection = selectSeedClients(STATE, file, mode);
      expect(selection.planned).toEqual([file[0], file[1]]);
      expect(selection.created).toEqual(['new']);
      expect(selection.converged).toEqual(['kept']);
      expect(selection.skipped).toEqual([]);
      expect(
        selection.refused.map(({ clientId, kind }) => [clientId, kind])
      ).toEqual([
        ['dev-app', 'unmanaged'],
        ['https://app.example.com/client.json', 'reserved'],
      ]);
    }
  );

  it('refuses to converge an entry that would lift a stored client_credentials_scopes (#891)', () => {
    const dropped = entry({
      client_id: 'limited',
      scopes: ['ssf:stream', 'openid'],
    });
    expect(selectSeedClients(STATE, [dropped], 'sync').refused).toEqual([
      {
        clientId: 'limited',
        kind: 'client_credentials_scopes_dropped',
        reason:
          'the client limits client_credentials_scopes, and the entry does not',
      },
    ]);
    expect(selectSeedClients(STATE, [LIMITED], 'sync').converged).toEqual([
      'limited',
    ]);
  });

  it('refuses to converge an entry that would drop a stored sign_in_policy (#1511)', () => {
    const strict = entry({
      client_id: 'strict',
      sign_in_policy: { mfa: 'required' },
    });
    const state = stateOf([strict]);
    expect(
      selectSeedClients(state, [entry({ client_id: 'strict' })], 'sync').refused
    ).toEqual([
      {
        clientId: 'strict',
        kind: 'sign_in_policy_dropped',
        reason:
          'the client has a sign_in_policy of its own, and the entry does not',
      },
    ]);
    // An entry that names one is the operator's word on it.
    const named = entry({
      client_id: 'strict',
      sign_in_policy: { mfa: 'optional' },
    });
    expect(selectSeedClients(state, [named], 'sync').converged).toEqual([
      'strict',
    ]);
  });

  it('retires, under --sync, the secret of a converged client its entry moves off a secret', () => {
    const keys = { jwks_uri: 'https://kept.example.com/jwks.json' };
    const moved = entry({
      client_id: 'kept',
      token_endpoint_auth_method: 'private_key_jwt',
      ...keys,
    });
    const keyed = entry({
      client_id: 'keyed',
      token_endpoint_auth_method: 'private_key_jwt',
      ...keys,
    });
    const state = stateOf([KEPT, keyed]);
    const clients = [
      moved,
      keyed,
      entry({ client_id: 'new', token_endpoint_auth_method: 'none' }),
    ];
    expect(
      retiredSecretClients(
        state,
        clients,
        selectSeedClients(state, clients, 'sync'),
        'sync'
      )
    ).toEqual(['kept']);
    // --rotate writes a hash no secret matches for every such client itself;
    // the default converges nothing.
    for (const mode of ['rotate', 'create'] as const) {
      expect(
        retiredSecretClients(
          state,
          clients,
          selectSeedClients(state, clients, mode),
          mode
        )
      ).toEqual([]);
    }
    expect(
      retiredSecretClients(
        state,
        [KEPT],
        selectSeedClients(state, [KEPT], 'sync'),
        'sync'
      )
    ).toEqual([]);
  });

  it('lets --rotate alone vouch for a client no operator path is known to have written', () => {
    const orphan = entry({ client_id: 'orphan' });
    expect(
      vouchableClients(STATE, [orphan, defined(file[2])], 'rotate')
    ).toEqual(['orphan']);
    expect(vouchableClients(STATE, [orphan], 'sync')).toEqual([]);
    expect(vouchableClients(STATE, [orphan], 'create')).toEqual([]);

    const vouched = withVouchedClients(STATE, [orphan]);
    expect(vouched.unmanagedClients.has('orphan')).toBe(false);
    expect(selectSeedClients(vouched, [orphan], 'rotate').converged).toEqual([
      'orphan',
    ]);
    // Without the vouch, --sync names why it stays out.
    expect(selectSeedClients(STATE, [orphan], 'sync').refused).toEqual([
      { clientId: 'orphan', kind: 'unmanaged', reason: NOT_PROVISIONED_REASON },
    ]);
  });

  describe('an agent type while the Authority Tree is on (#1673)', () => {
    const agentType = (client_id: string, fields: Record<string, unknown>) =>
      entry({
        client_id,
        is_agent: true,
        max_agent_mode: 'readonly',
        token_endpoint_auth_method: 'private_key_jwt',
        jwks_uri: `https://${client_id}.example.com/jwks.json`,
        grant_types: ['authorization_code', 'refresh_token'],
        redirect_uris: [`https://${client_id}.example.com/callback`],
        dpop_bound_access_tokens: true,
        ...fields,
      });
    const clients = [
      agentType('ready', {}),
      agentType('kept', {
        token_endpoint_auth_method: undefined,
        jwks_uri: undefined,
      }),
      agentType('machine', {
        grant_types: ['authorization_code', 'client_credentials'],
      }),
      // An agent client without a mode is no agent type.
      entry({ client_id: 'notes', is_agent: true }),
    ];

    it('is refused when it breaks a rule, naming each member at fault, and the rest is written', () => {
      const selection = selectSeedClients(STATE, clients, 'sync', true);
      expect(selection.created).toEqual(['ready', 'notes']);
      expect(selection.converged).toEqual([]);
      expect(selection.planned).toEqual([clients[0], clients[3]]);
      expect(selection.refused).toEqual([
        {
          clientId: 'kept',
          kind: 'authority_tree',
          reason: expect.stringMatching(
            /^\/clients\/1\/token_endpoint_auth_method: .*client_secret_basic.*; \/clients\/1\/jwks: /
          ),
        },
        {
          clientId: 'machine',
          kind: 'authority_tree',
          reason: expect.stringMatching(
            /^\/clients\/2\/grant_types: .*remove client_credentials$/
          ),
        },
      ]);
    });

    it('is written as before while the tree is off, and skipped where the run writes none', () => {
      const off = selectSeedClients(STATE, clients, 'sync', false);
      expect(off.refused).toEqual([]);
      expect(off.converged).toEqual(['kept']);
      const create = selectSeedClients(STATE, clients, 'create', true);
      expect(create.skipped).toEqual(['kept']);
      expect(create.refused.map(({ clientId }) => clientId)).toEqual([
        'machine',
      ]);
    });
  });
});

describe('the agent types a client of the file may start (#1687)', () => {
  const agentType = (client_id: string, fields: Record<string, unknown> = {}) =>
    entry({
      client_id,
      is_agent: true,
      max_agent_mode: 'readonly',
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: `https://${client_id}.example.com/jwks.json`,
      grant_types: ['authorization_code', 'refresh_token'],
      redirect_uris: [`https://${client_id}.example.com/callback`],
      // A run puts it in first (`withBoundAgentTypes`, #1691).
      dpop_bound_access_tokens: true,
      ...fields,
    });
  /** A realm the run reads the clients of its file from alone, with a `reviewer` the file leaves out. */
  const agentTypesAmong = async (
    realmId: string,
    clientIds: readonly string[]
  ) => {
    expect(realmId).toBe(REALM);
    return clientIds
      .filter((clientId) => clientId === 'reviewer')
      .map((clientId) => ({ clientId, name: 'Reviewer' }));
  };
  const server = {
    repositories: { oauthClients: { agentTypesAmong } },
  } as unknown as Parameters<typeof withSpawnTargets>[0];

  const ordinary = (client_id: string) => entry({ client_id });
  const NO_TYPE = 'names no agent type (is_agent with a max_agent_mode)';
  const ON_NONE =
    'lists agent types to start on a client that is no agent type';

  /** What a run on `clients` plans, or where it refuses their lists, each with why. */
  async function planned(
    clients: readonly RealmFileClient[],
    mode: 'create' | 'sync',
    realm: ImportState = stateOf([])
  ) {
    const state = await withSpawnTargets(server, realm, clients, TX);
    const selection = selectSeedClients(state, clients, mode, true);
    const file = parseRealmFile({ realm: 'master', clients });
    try {
      // The file's own entries, which the selection holds.
      return seedPlan(state, { ...file, clients: [...clients] }, selection)
        .changes;
    } catch (error) {
      if (!(error instanceof ImportPlanError)) throw error;
      return error.issues.map(({ pointer, message }) => [
        pointer,
        message.split(':')[0],
      ]);
    }
  }

  it('lets a list name an agent type of the realm the file leaves out, and one of the file', async () => {
    expect(
      await planned(
        [
          agentType('lead', { spawn_allowlist: ['reviewer', 'tester'] }),
          agentType('tester'),
        ],
        'create'
      )
    ).toMatchObject([
      {
        key: 'lead',
        op: 'create',
        after: { spawn_allowlist: ['reviewer', 'tester'] },
      },
      { key: 'tester', op: 'create' },
    ]);
  });

  it('refuses the whole file for a name that is no agent type, at its place in the file', async () => {
    expect(
      await planned(
        [
          ordinary('kept'),
          agentType('lead', { spawn_allowlist: ['reviewer', 'nobody'] }),
        ],
        'create',
        stateOf([KEPT])
      )
    ).toEqual([['/clients/1/spawn_allowlist/1', NO_TYPE]]);
  });

  it('refuses it for the list of an entry the run skips or refuses too', async () => {
    const clients = [
      agentType('lead', { spawn_allowlist: ['nobody'] }),
      entry({ client_id: 'kept', spawn_allowlist: ['reviewer'] }),
      ordinary('new'),
    ];
    const realm = stateOf([KEPT], { lead: 'a client a developer owns' });
    for (const mode of ['create', 'sync'] as const)
      expect(await planned(clients, mode, realm)).toEqual([
        ['/clients/0/spawn_allowlist/0', NO_TYPE],
        ['/clients/1/spawn_allowlist', ON_NONE],
      ]);
  });

  it('refuses it for the rights of an entry that is no agent type, written or not (#1701)', async () => {
    const registered_rights = { github: { actions: ['contents:read'] } };
    const clients = [
      agentType('lead', { registered_rights }),
      entry({ client_id: 'kept', registered_rights }),
      entry({ client_id: 'new', registered_rights }),
    ];
    for (const mode of ['create', 'sync'] as const)
      expect(await planned(clients, mode, stateOf([KEPT]))).toEqual(
        [1, 2].map((index) => [
          `/clients/${index}/registered_rights`,
          'registers rights for a client that is no agent type',
        ])
      );
  });

  it('refuses it for the resources a public client would report about, written or not (#1678)', async () => {
    const event_audiences = ['https://notes.example.com/api'];
    const listed = (client_id: string, fields = {}) =>
      entry({ client_id, event_audiences, ...fields });
    const PUBLIC = { token_endpoint_auth_method: 'none' };
    const clients = [
      listed('notes-api'),
      listed('kept', PUBLIC),
      listed('new', PUBLIC),
    ];
    for (const mode of ['create', 'sync'] as const)
      expect(await planned(clients, mode, stateOf([KEPT]))).toEqual(
        [1, 2].map((index) => [
          `/clients/${index}/event_audiences`,
          'lets a public client report what an agent did',
        ])
      );
  });

  it.each<[string, 'create' | 'sync', RealmFileClient, ImportState]>([
    [
      'the Authority Tree refuses',
      'sync',
      agentType('tester', {
        token_endpoint_auth_method: undefined,
        jwks_uri: undefined,
      }),
      stateOf([]),
    ],
    [
      'a developer’s client holds the name of',
      'sync',
      agentType('tester'),
      stateOf([], { tester: 'a client a developer owns' }),
    ],
    [
      'the realm holds as an ordinary client, and the run skips',
      'create',
      agentType('tester'),
      stateOf([ordinary('tester')]),
    ],
  ])(
    'writes no list that names a type of the file %s',
    async (_case, mode, tester, realm) => {
      const lead = agentType('lead', { spawn_allowlist: ['tester'] });
      expect(await planned([lead, tester], mode, realm)).toEqual([
        ['/clients/0/spawn_allowlist/0', NO_TYPE],
      ]);
    }
  );

  it('refuses no file whose types the run only skips', async () => {
    expect(
      await planned(
        [
          agentType('lead', { spawn_allowlist: ['tester'] }),
          agentType('tester'),
        ],
        'create',
        stateOf([ordinary('lead'), ordinary('tester')])
      )
    ).toEqual([]);
  });
});

describe('seedPlanFile', () => {
  it('keeps the policies and the planned clients, and leaves the sections the import does not plan', () => {
    const file = parseRealmFile({
      realm: 'master',
      policies: {
        ...DEFAULTS,
        tokens: { ...DEFAULTS['tokens'], accessTokenLifespanSeconds: 300 },
      },
      clients: [
        {
          client_id: 'kept',
          name: 'A client',
          grant_types: ['client_credentials'],
        },
      ],
      resources: [
        {
          resource: 'https://mcp.example.com/mcp',
          scopes: [{ scope: 'files:read', text: { en: 'Read your files' } }],
          clients: 'any_client',
        },
      ],
    });
    const selection = selectSeedClients(STATE, file.clients ?? [], 'create');
    const planned = seedPlanFile(file, selection);
    expect(Object.keys(planned).sort()).toEqual([
      'clients',
      'format',
      'policies',
      'realm',
    ]);
    expect(planned.clients).toEqual([]);
    // The import plans it, which it would refuse with `resources` in it.
    expect(
      planImport(STATE, planned).changes.map((change) => change.path)
    ).toEqual(['tokens.accessTokenLifespanSeconds']);
  });
});

describe('seedPlan', () => {
  it('names no client it skips as one only the realm has (#1839)', () => {
    const file = parseRealmFile({ realm: 'master', clients: [KEPT] });
    const selection = selectSeedClients(STATE, file.clients ?? [], 'create');
    expect(selection.skipped).toEqual(['kept']);
    const plan = seedPlan(STATE, file, selection);
    expect(plan.changes).toEqual([]);
    expect(plan.onlyInRealm).toEqual([]);
  });
});

const OPERATOR = {
  name: 'deploy',
  uid: 1001,
  loginUid: 1000,
  sudoUser: 'alice',
  host: 'db-host-1',
};
const RUN: SeedRun = {
  id: '018f2d6e-8a8b-7c3d-9e0f-00000000beef',
  arguments: ['--manifest=/etc/qauth/clients.json', '--rotate'],
  operator: OPERATOR,
};

/** A result of a run against STATE of `file`'s clients. */
function resultOf(edit: Partial<SeedResult> = {}): SeedResult {
  const clients = [entry({ client_id: 'new' }), KEPT];
  const selection = selectSeedClients(STATE, clients, 'rotate');
  const plan = planImport(
    STATE,
    seedPlanFile(parseRealmFile({ realm: 'master', clients }), selection)
  );
  return {
    status: 'applied',
    realm: { id: REALM, name: 'master' },
    mode: 'rotate',
    plan,
    selection,
    vouched: [],
    createdClientSecrets: [
      { id: 'row-new', clientId: 'new', clientSecret: 'secret-new' },
    ],
    createdWithoutSecret: [],
    rotated: [
      { id: 'row-kept', clientId: 'kept', clientSecret: 'secret-kept' },
    ],
    firstPartyChanges: [],
    needSecret: [],
    secretRetired: [],
    cimdGrants: [],
    resources: [],
    ...edit,
  };
}

describe('seedAuditEntry', () => {
  it('records the run as a host operator with the operating-system user and host, never a secret', () => {
    const entry = seedAuditEntry(resultOf(), RUN);
    expect(entry).toMatchObject({
      realmId: REALM,
      actorKind: 'host_operator',
      actorId: 'deploy',
      actorRealmId: null,
      actChain: null,
      operationId: 'realms.imports.apply',
      operationClass: 'security',
      effects: ['token-content', 'import'],
      outcome: 'succeeded',
      traceId: RUN.id,
    });
    const after = entry.diff?.change.after as Record<
      string,
      Record<string, unknown>
    >;
    expect(after['run']).toEqual({
      command: SEED_COMMAND,
      arguments: RUN.arguments,
      operatingSystemUser: {
        name: 'deploy',
        uid: 1001,
        loginUid: 1000,
        sudoUser: 'alice',
      },
      host: 'db-host-1',
    });
    expect(after['import']?.['clientsGivenASecret']).toEqual(['new', 'kept']);
    expect(after['seed']).toMatchObject({
      mode: 'rotate',
      dryRun: false,
      created: ['new'],
      converged: ['kept'],
      rotated: ['kept'],
    });
    const text = JSON.stringify(entry);
    expect(text).not.toContain('secret-new');
    expect(text).not.toContain('secret-kept');
  });

  it('records a dry run as the plan operation, a read', () => {
    const entry = seedAuditEntry(
      resultOf({ status: 'planned', createdClientSecrets: [], rotated: [] }),
      RUN
    );
    expect(entry).toMatchObject({
      operationId: 'realms.imports.plan',
      operationClass: 'read',
      effects: [],
    });
    const after = entry.diff?.change.after as
      | Record<string, Record<string, unknown>>
      | undefined;
    expect(after?.['seed']).toMatchObject({ dryRun: true });
  });

  it('records a failed run as failed, with who ran it and the name of the error only', () => {
    const failed = seedFailureAuditEntry(
      REALM,
      { mode: 'sync', dryRun: false, run: RUN },
      'SeedPoliciesNotStoredError'
    );
    expect(failed).toMatchObject({
      realmId: REALM,
      actorKind: 'host_operator',
      actorId: 'deploy',
      actorRealmId: null,
      operationId: 'realms.imports.apply',
      operationClass: 'security',
      effects: ['import'],
      outcome: 'failed',
      traceId: RUN.id,
    });
    const after = failed.diff?.change.after as
      | Record<string, Record<string, unknown>>
      | undefined;
    expect(after?.['run']).toMatchObject({
      command: SEED_COMMAND,
      host: 'db-host-1',
    });
    expect(after?.['seed']).toEqual({
      mode: 'sync',
      dryRun: false,
      failure: 'SeedPoliciesNotStoredError',
    });
    expect(
      seedFailureAuditEntry(
        REALM,
        { mode: 'create', dryRun: true, run: RUN },
        'Error'
      )
    ).toMatchObject({
      operationId: 'realms.imports.plan',
      operationClass: 'read',
      effects: [],
    });
  });

  it('classifies a run as the admin API classifies an import, a new secret a security change', () => {
    const empty = resultOf({
      plan: planImport(STATE, parseRealmFile({ realm: 'master' })),
      createdClientSecrets: [],
      rotated: [],
    });
    expect(seedClassification(empty)).toEqual({
      operationClass: 'read',
      effects: [],
    });
    expect(
      seedClassification({
        ...empty,
        rotated: [{ id: 'r', clientId: 'kept', clientSecret: 's' }],
      })
    ).toEqual({
      operationClass: 'security',
      effects: ['token-content', 'import'],
    });
    expect(seedClassification({ ...empty, secretRetired: ['kept'] })).toEqual({
      operationClass: 'security',
      effects: ['token-content', 'import'],
    });
    expect(
      seedClassification({
        ...empty,
        resources: [
          {
            resource: 'https://mcp.example.com/mcp',
            status: 'unchanged',
            changes: [],
          },
        ],
      })
    ).toEqual({ operationClass: 'read', effects: [] });
  });
});

/* ------------------------------------------------------------------------ */
/*                     The golden test: the rows the seed wrote             */
/* ------------------------------------------------------------------------ */

interface Golden {
  /** The fixture, by its path from the repository's root. */
  readonly manifest: string;
  readonly realm: string;
  /** Each client the seed created, as its insert gave it, and whether it got a secret. */
  readonly clients: readonly (Record<string, unknown> & {
    readonly secret: 'issued' | 'none';
  })[];
}

const GOLDEN_DIR = join(__dirname, 'seed-golden');
const GOLDEN: Golden[] = readdirSync(GOLDEN_DIR)
  .filter((name) => name.endsWith('.json'))
  .sort()
  .map(
    (name) => JSON.parse(readFileSync(join(GOLDEN_DIR, name), 'utf8')) as Golden
  );

/**
 * A column as the comparison reads it. The import stores a list that is a
 * set sorted and once each (RFC 8785's order), where the seed kept the
 * manifest's order, and an empty audience as nothing: neither changes what
 * the client may do.
 */
function comparable(value: unknown, column?: string): unknown {
  if (column === 'audience' && Array.isArray(value) && value.length === 0)
    return null;
  if (Array.isArray(value)) {
    const items = value.map((item) => comparable(item));
    return items.every((item) => typeof item === 'string')
      ? [...new Set(items as string[])].sort()
      : items;
  }
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([member, item]) => [
        member,
        comparable(item, member),
      ])
    );
  }
  return value;
}

let rowIds = 0;

/** A stored row of the columns a create wrote, the rest as the database fills them. */
function storedRow(data: Record<string, unknown>): OAuthClientRecord {
  return {
    id: `018f2d6e-8a8b-7c3d-9e0f-${String(++rowIds).padStart(12, '0')}`,
    dynamicRegisteredAt: null,
    metadata: null,
    suspendedAt: null,
    accessTokenLifespanSeconds: null,
    refreshTokenLifespanSeconds: null,
    introspectionRateLimit: null,
    createdAt: 0,
    updatedAt: 0,
    lastUsedAt: null,
    ...data,
  } as unknown as OAuthClientRecord;
}

/** Plan and apply `raw` into an empty realm, as a seed run without a flag does: the rows it creates. */
async function seedRows(raw: unknown) {
  const file = parseSeedFile(raw, {});
  const state = stateOf([]);
  const selection = selectSeedClients(state, file.clients ?? [], 'create');
  const plan = planImport(state, seedPlanFile(file, selection));
  const created: Record<string, unknown>[] = [];
  const deps: ApplyPlanDependencies = {
    repositories: {
      oauthClients: {
        createByAdmin: async (data: Record<string, unknown>) => {
          created.push(data);
          return storedRow(data);
        },
      },
      refreshTokens: {},
    } as unknown as ApplyPlanDependencies['repositories'],
    policyStore: {
      update: async () => {
        throw new Error('no fixture sets policies');
      },
    },
    profileFields: async () => new Set<string>(),
    hashSecret: async (secret) => `hash:${secret}`,
    emit: async () => undefined,
  };
  const applied = await applyPlan(
    TX,
    plan,
    { type: 'operator_cli', id: 'deploy' },
    deps
  );
  return { file, selection, created, applied };
}

describe('a seed manifest past the limits of the admin API (#1851)', () => {
  it('is accepted as before: only an import through the admin API is held to them', async () => {
    const scopes = Array.from({ length: 51 }, (_, index) => `files:${index}`);
    const redirectUris = Array.from(
      { length: 51 },
      (_, index) => `https://app.example.com/${index}`
    );
    const resource = {
      resource: 'https://notes.example.com',
      scopes: [{ scope: 'notes:read', text: { en: 'Read your notes' } }],
      clients: 'any_client',
      access_token_signing_alg: 'ML-DSA-65',
    };
    const { file, selection, created } = await seedRows({
      realm: 'master',
      clients: [
        {
          client_id: 'app',
          name: 'App',
          grant_types: ['authorization_code'],
          redirect_uris: redirectUris,
          scopes: [...scopes, 'read files'],
        },
      ],
      resources: [resource],
    });
    expect(selection.refused).toEqual([]);
    expect(created).toHaveLength(1);
    expect(created[0]).toMatchObject({ clientId: 'app' });
    expect(created[0]?.['scopes']).toHaveLength(52);
    expect(created[0]?.['scopes']).toContain('read files');
    expect(created[0]?.['redirectUris']).toHaveLength(51);
    // The run's own step writes the resources, and reads no key.
    expect(file.resources).toMatchObject([resource]);
  });
});

describe('every pre-change seed manifest fixture produces the same rows (golden)', () => {
  it('covers every fixture the repository holds', () => {
    expect(GOLDEN.map((golden) => golden.manifest).sort()).toEqual([
      'apps/wire-suite/seed/clients.json',
      'graphs/fixtures/seed-manifest.json',
      'libs/fastify/realm-file/fixtures/seed-manifests/cimd-grants.json',
      'libs/fastify/realm-file/fixtures/seed-manifests/first-party-and-system-client.json',
      'libs/fastify/realm-file/fixtures/seed-manifests/id-jag-clients.json',
      'libs/fastify/realm-file/fixtures/seed-manifests/protected-resource.json',
    ]);
  });

  it.each(GOLDEN.map((golden) => [golden.manifest, golden] as const))(
    '%s',
    async (_name, golden) => {
      const raw: unknown = JSON.parse(
        readFileSync(join(REPO_ROOT, golden.manifest), 'utf8')
      );
      const { file, selection, created, applied } = await seedRows(raw);
      expect(file.realm).toBe(golden.realm);
      expect(selection.refused).toEqual([]);
      expect(created).toHaveLength(golden.clients.length);

      const given = new Set(
        applied.createdClientSecrets.map(({ clientId }) => clientId)
      );
      const rows = new Map(
        created.map((data) => [data['clientId'], data] as const)
      );
      for (const { secret, ...expected } of golden.clients) {
        const actual = rows.get(expected['clientId']);
        expect(actual, String(expected['clientId'])).toBeDefined();
        const written = actual as Record<string, unknown>;
        const columns = Object.fromEntries(
          Object.keys(expected).map((column) => [column, written[column]])
        );
        expect(comparable(columns), String(expected['clientId'])).toEqual(
          comparable(expected)
        );
        expect(given.has(expected['clientId'] as string)).toBe(
          secret === 'issued'
        );
        // The columns the seed's insert left to the database's defaults.
        expect(written).toMatchObject({
          realmId: REALM,
          developerId: null,
          environment: 'production',
          suspended: false,
        });
      }
    }
  );
});
