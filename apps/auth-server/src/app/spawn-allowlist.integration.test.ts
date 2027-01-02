import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  type CaseClient,
  memberOf,
  post,
  TOKEN_EXCHANGE,
} from '../testing/authority-tree-cases';
import {
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  answerInteractionStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  decodeJwtClaims,
  developerPortalToken,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type InteractionAnswerResult,
  interactionIdOf,
  type PemKeyPair,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { spawnAssertion } from '../testing/spawn-assertion';

/**
 * THE AGENT TYPES AN AGENT TYPE MAY START (`spawn_allowlist`, ADR-014 §1 and
 * §11, ADR-015 Decision 2, #1687), end to end against a real Postgres and
 * Redis. An operator seeds the types from a realm file, a person approves one
 * on the consent step, and the agent redeems and refreshes what it got.
 *
 * With `AUTHORITY_TREE_ENABLED` on, the root of a type with a list names the
 * type and its list in its `aud`, and the consent step showed the same. A
 * refresh never adds one. A bad list is refused with its whole file, and no
 * client can give itself one.
 *
 * With the switch off the recording of `authority-tree-off.integration.test.ts`
 * holds for a type with a list. The import's plan is in
 * `admin-realm-import-plan.integration.test.ts`. Locally the suite skips when
 * no Docker daemon is reachable; on CI it fails (`requireDockerOrSkip`).
 */

// The metadata document of a CIMD client, answered here.
const { egressGet } = vi.hoisted(() => ({ egressGet: vi.fn() }));
vi.mock('./helpers/egress-get', () => ({ egressGet }));

const OWNER_EMAIL = 'spawn-owner@example.test';
const CONSENT = stepUrn('consent');
const NOTES = 'https://api.example.com/notes';
const TASKS = 'https://api.example.com/tasks';
/** Who runs the seed command. */
const OPERATOR = Object.freeze({
  name: 'seed-operator',
  uid: 4343,
  loginUid: 1000,
  sudoUser: null,
  host: 'db-host-1',
});
const SETTINGS = {
  DPOP_ENABLED: 'true',
  AUTHORIZE_RATE_LIMIT: '10000',
  TOKEN_RATE_LIMIT: '10000',
};

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
let key: ClientAssertionKey;
let dpopKey: DpopTestKey;

beforeAll(async () => {
  key = await clientAssertionKey();
  dpopKey = await dpopTestKey();
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [...Object.keys(SETTINGS), 'AUTHORITY_TREE_ENABLED'])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** A server on the suite's database, with the switch on or off. */
const boot = (on: boolean): Promise<BootedAuthServer> =>
  bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });

/** An agent type of a realm file, which signs with the suite's key. */
const agentType = (
  client_id: string,
  fields: Readonly<Record<string, unknown>> = {}
) => ({
  client_id,
  name: client_id,
  is_agent: true,
  max_agent_mode: 'readonly',
  token_endpoint_auth_method: 'private_key_jwt',
  jwks: clientJwks(key),
  scopes: ['openid', 'read:notes'],
  grant_types: ['authorization_code', 'refresh_token', TOKEN_EXCHANGE],
  redirect_uris: [`https://${client_id}.example.com/callback`],
  ...fields,
});

/** A client that is no agent. */
const ORDINARY = {
  client_id: 'notes-app',
  name: 'Notes',
  token_endpoint_auth_method: 'none',
  grant_types: ['authorization_code'],
  redirect_uris: ['https://notes-app.example.com/callback'],
};

/** Run the seed command on a file of `clients`. */
async function seed(
  clients: readonly Readonly<Record<string, unknown>>[],
  ...flags: string[]
): Promise<{ code: number; stderr: string }> {
  const { runSeedProcess } =
    await import('./helpers/seed-oauth-clients-command');
  const dir = mkdtempSync(join(tmpdir(), 'qauth-spawn-allowlist-'));
  const manifest = join(dir, 'realm.json');
  writeFileSync(manifest, JSON.stringify({ realm: E2E_REALM_NAME, clients }));
  const err: string[] = [];
  try {
    const code = await runSeedProcess(
      [`--manifest=${manifest}`, ...flags],
      {
        DATABASE_URL: defined(infra).postgres.connectionString,
        AUTHORITY_TREE_ENABLED: 'true',
      },
      { out: () => undefined, err: (line) => err.push(line) },
      { operator: () => OPERATOR }
    );
    return { code, stderr: err.join('\n') };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function seeded(
  clients: readonly Readonly<Record<string, unknown>>[],
  ...flags: string[]
): Promise<void> {
  const { code, stderr } = await seed(clients, ...flags);
  expect(code, stderr).toBe(0);
}

/**
 * The agent of a seeded type. Every one proves the suite's DPoP key (#1691): a
 * bound token is exchanged under its own key, or by an agent that its holder
 * starts (`spawn-assertion.integration.test.ts`, #1694).
 */
const agentOf = (id: string): CaseClient => ({
  id,
  secret: '',
  redirectUri: `https://${id}.example.com/callback`,
  scopes: ['openid', 'read:notes'],
  key,
  dpopKey,
});

/** What the consent step showed, and the form that redeems what the person allowed there. */
interface Approval {
  readonly params: Readonly<Record<string, unknown>>;
  readonly form: Readonly<Record<string, string>>;
}

/** The person allows the agent `id`, for `resources`, and has the decision remembered. */
async function approve(
  app: FastifyInstance,
  jar: CookieJar,
  id: string,
  resources: readonly string[] = []
): Promise<Approval> {
  const { redirectUri, scopes } = agentOf(id);
  const pkce = pkcePair();
  const cookie = defined(jar.header());
  const query = new URLSearchParams({
    response_type: 'code',
    client_id: id,
    redirect_uri: redirectUri,
    scope: scopes.join(' '),
    code_challenge: pkce.challenge,
    code_challenge_method: 'S256',
    state: 'spawn-state',
  });
  for (const resource of resources) query.append('resource', resource);
  const authorized = await app.inject({
    method: 'GET',
    url: `/oauth/authorize?${query.toString()}`,
    headers: { cookie },
  });
  const browser = {
    jar: new CookieJar(),
    interactionId: interactionIdOf(authorized, 'the authorization request'),
  };
  browser.jar.absorb(cookie.split('; '));
  browser.jar.absorb(authorized.headers['set-cookie']);
  const view = await readInteractionStep(app, browser.interactionId);
  const allowed = await answerInteractionStep(app, browser, {
    type: CONSENT,
    decision: 'allow',
    remember: true,
  });
  expect(allowed.statusCode, allowed.body).toBe(200);
  const answer = allowed.json<InteractionAnswerResult>();
  if (answer.result !== 'redirect')
    throw new Error(`the consent goes on at ${answer.interaction.step}`);
  const code = new URL(answer.location).searchParams.get('code');
  return {
    params: defined(view.params[CONSENT]),
    form: {
      grant_type: 'authorization_code',
      code: defined(code ?? undefined),
      redirect_uri: redirectUri,
      code_verifier: pkce.verifier,
    },
  };
}

/** The `aud` of the access token `form` gets the agent `id`, and its next refresh. */
async function redeemed(
  app: FastifyInstance,
  id: string,
  form: Readonly<Record<string, string>>
) {
  const answer = await post(app, '/oauth/token', agentOf(id), form);
  return {
    aud: decodeJwtClaims(memberOf(answer, 'access_token'))['aud'],
    accessToken: memberOf(answer, 'access_token'),
    refresh: {
      grant_type: 'refresh_token',
      refresh_token: memberOf(answer, 'refresh_token'),
    },
  };
}

/** Every client of every realm, as text. */
async function storedClients(app: FastifyInstance): Promise<string> {
  const { rows } = await app.dbPool.query<{ row: string }>(
    'SELECT c::text AS row FROM oauth_clients c ORDER BY c.id'
  );
  return rows.map(({ row }) => row).join('\n');
}

/** What the client `id` has that only an operator gives an agent type. */
async function operatorGave(
  app: FastifyInstance,
  id: string
): Promise<unknown> {
  const { rows } = await app.dbPool.query(
    'SELECT spawn_allowlist, registered_rights, event_audiences FROM oauth_clients WHERE client_id = $1',
    [id]
  );
  return defined(rows[0]);
}

describe('with AUTHORITY_TREE_ENABLED=true (#1687, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let jar: CookieJar;
  /** The `aud` of a type without a list while the switch is off, as JSON text. */
  const audienceWhileOff: string[] = [];
  /** The types without a list, and what each is asked for. */
  const WITHOUT_A_LIST: [Record<string, unknown>, string[]][] = [
    [{ client_id: 'solo' }, []],
    [{ client_id: 'solo' }, [NOTES]],
    [{ client_id: 'solo-with-audience', audience: [NOTES] }, []],
    [{ client_id: 'solo-with-audience', audience: [NOTES, TASKS] }, []],
  ];

  /** The `aud` each of {@link WITHOUT_A_LIST} gets at `at`, as JSON text. */
  async function audiencesWithoutAList(at: FastifyInstance): Promise<string[]> {
    const texts: string[] = [];
    for (const [fields, resources] of WITHOUT_A_LIST) {
      const id = String(fields['client_id']);
      await seeded([agentType(id, fields)], '--sync');
      const { params, form } = await approve(at, jar, id, resources);
      texts.push(
        JSON.stringify([
          params['resources'],
          params['audience'],
          (await redeemed(at, id, form)).aud,
        ])
      );
    }
    return texts;
  }

  async function personSignedIn(at: FastifyInstance): Promise<void> {
    await resetE2eState(at);
    await registerPasswordAccount(at, OWNER_EMAIL);
    jar = await signInWithPassword(at, OWNER_EMAIL);
  }

  beforeAll(async () => {
    if (infra === undefined) return;
    const off = await boot(false);
    try {
      await personSignedIn(off.app);
      audienceWhileOff.push(...(await audiencesWithoutAList(off.app)));
    } finally {
      await off.close();
    }
    server = await boot(true);
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    egressGet.mockReset();
    await personSignedIn(app);
  });

  const LEAD = (spawn_allowlist: string[], fields = {}) =>
    agentType('lead', { spawn_allowlist, ...fields });

  it('gives a root its resources, its own type and the types of its list, and the consent step shows the same', async () => {
    await seeded([
      LEAD(['reviewer', 'tester']),
      agentType('reviewer'),
      agentType('tester'),
    ]);

    const { params, form } = await approve(app, jar, 'lead', [NOTES, TASKS]);
    expect(params).toMatchObject({
      resources: [NOTES, TASKS],
      audience: ['lead', 'reviewer', 'tester'],
      agent: {},
    });
    const root = await redeemed(app, 'lead', form);
    expect(root.aud).toEqual([NOTES, TASKS, 'lead', 'reviewer', 'tester']);

    // A type it lists may exchange the token, once the lead signs for it and its
    // key (#1694). It gets the resources and its own name, and neither the lead nor
    // the tester: its own list names nobody (#1700).
    const reviewer = { ...agentOf('reviewer'), dpopKey: await dpopTestKey() };
    const exchanged = await post(app, '/oauth/token', reviewer, {
      grant_type: TOKEN_EXCHANGE,
      subject_token: root.accessToken,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      scope: 'read:notes',
      spawn_assertion: await spawnAssertion({
        parent: { clientId: 'lead', token: root.accessToken, key: dpopKey },
        child: {
          clientId: reviewer.id,
          thumbprint: reviewer.dpopKey.thumbprint,
        },
        issuer: String(decodeJwtClaims(root.accessToken)['iss']),
        scope: 'read:notes',
      }),
    });
    expect(decodeJwtClaims(memberOf(exchanged, 'access_token'))['aud']).toEqual(
      [NOTES, TASKS, 'reviewer']
    );
  });

  it('adds them to the audience the operator gave the type, and leaves one out that is no agent type now', async () => {
    await seeded([
      LEAD(['reviewer', 'lead', 'tester'], { audience: [NOTES] }),
      agentType('reviewer'),
      agentType('tester'),
    ]);
    await app.dbPool.query(
      `UPDATE oauth_clients SET max_agent_mode = NULL WHERE client_id = 'reviewer'`
    );

    const { params, form } = await approve(app, jar, 'lead');

    expect(params).toMatchObject({
      resources: [],
      audience: [NOTES, 'lead', 'tester'],
    });
    expect((await redeemed(app, 'lead', form)).aud).toEqual([
      NOTES,
      'lead',
      'tester',
    ]);
  });

  it('gives a type with an empty list what it gets with the switch off, byte for byte', async () => {
    const texts = await audiencesWithoutAList(app);
    expect(texts).toHaveLength(WITHOUT_A_LIST.length);
    expect(texts).toEqual(audienceWhileOff);
  });

  it('refuses a request whose audience the consent step cannot show whole with invalid_target', async () => {
    // In the order the list is stored in.
    const types = Array.from('abcdefghijklmnop', (letter) => `type-${letter}`);
    await seeded([LEAD(types), ...types.map((id) => agentType(id))]);
    const resources = Array.from(
      { length: 4 },
      (_, i) => `https://api${i}.example.com/`
    );
    const query = new URLSearchParams({
      response_type: 'code',
      client_id: 'lead',
      redirect_uri: agentOf('lead').redirectUri,
      scope: 'openid',
      code_challenge: pkcePair().challenge,
      code_challenge_method: 'S256',
    });
    for (const resource of resources) query.append('resource', resource);
    const refused = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${query.toString()}`,
      headers: { cookie: defined(jar.header()) },
    });
    const { rows } = await app.dbPool.query<{ data: unknown }>(
      `SELECT data FROM events
        WHERE type = 'urn:qauth:event:authorization.failed:v1-rc.0' ORDER BY seq DESC LIMIT 1`
    );
    expect(rows[0]?.data, refused.body).toMatchObject({
      error: 'invalid_target',
      reason: 'consent_step_unshowable',
    });
    // The client learns it at its redirect URI, before anyone is asked (#1714).
    expect(refused.statusCode, refused.body).toBe(302);
    const told = new URL(String(refused.headers['location']));
    expect(told.href.split('?')[0]).toBe(agentOf('lead').redirectUri);
    expect(told.searchParams.get('error')).toBe('invalid_target');
    // One resource fewer fits: 3 of them, the type and its 16.
    const { params } = await approve(app, jar, 'lead', resources.slice(1));
    expect(params['audience']).toEqual(['lead', ...types]);
  });

  it('gives a code no type added to the list since the consent step, and none taken off it', async () => {
    const types = ['reviewer', 'tester', 'writer'].map((id) => agentType(id));
    await seeded([LEAD(['reviewer', 'tester']), ...types]);
    const { params, form } = await approve(app, jar, 'lead', [NOTES]);
    expect(params['audience']).toEqual(['lead', 'reviewer', 'tester']);

    await seeded([LEAD(['tester', 'writer']), ...types], '--sync');
    const granted = await redeemed(app, 'lead', form);
    expect(granted.aud).toEqual([NOTES, 'lead', 'tester']);

    // Nor does a refresh bring it: the family never had it.
    const refreshed = await redeemed(app, 'lead', granted.refresh);
    expect(refreshed.aud).toEqual([NOTES, 'lead', 'tester']);
  });

  it('gives the next refresh no type added to the list since the consent, and none taken off it', async () => {
    const types = ['reviewer', 'tester', 'writer'].map((id) => agentType(id));
    await seeded([LEAD(['reviewer', 'tester']), ...types]);
    const { form } = await approve(app, jar, 'lead', [NOTES]);
    const granted = await redeemed(app, 'lead', form);
    expect(granted.aud).toEqual([NOTES, 'lead', 'reviewer', 'tester']);

    await seeded([LEAD(['tester', 'writer']), ...types], '--sync');
    const refreshed = await redeemed(app, 'lead', granted.refresh);
    expect(refreshed.aud).toEqual([NOTES, 'lead', 'tester']);

    // Given back, it is there again: the person allowed it.
    await seeded([LEAD(['reviewer', 'tester', 'writer']), ...types], '--sync');
    const again = await redeemed(app, 'lead', refreshed.refresh);
    expect(again.aud).toEqual([NOTES, 'lead', 'reviewer', 'tester']);
  });

  describe('a realm file with a bad list', () => {
    const SEVENTEEN = Array.from({ length: 17 }, (_, i) => `type-${i}`);

    it.each<[string, () => Record<string, unknown>[], string]>([
      [
        'that names a client that is no agent type',
        () => [LEAD(['notes-app']), ORDINARY],
        '/clients/0/spawn_allowlist/0',
      ],
      [
        'that names an agent client without a mode',
        () => [
          LEAD(['drafter']),
          agentType('drafter', { max_agent_mode: undefined }),
        ],
        '/clients/0/spawn_allowlist/0',
      ],
      [
        'that names an agent type of another realm',
        () => [LEAD(['elsewhere'])],
        '/clients/0/spawn_allowlist/0',
      ],
      [
        'that names a type twice',
        () => [LEAD(['reviewer', 'reviewer']), agentType('reviewer')],
        '/clients/0/spawn_allowlist/1',
      ],
      [
        'of 17 entries',
        () => [LEAD(SEVENTEEN), ...SEVENTEEN.map((id) => agentType(id))],
        '/clients/0/spawn_allowlist',
      ],
      [
        'on an ordinary client',
        () => [
          { ...ORDINARY, spawn_allowlist: ['reviewer'] },
          agentType('reviewer'),
        ],
        '/clients/0/spawn_allowlist',
      ],
    ])('is refused whole %s', async (_case, clients, pointer) => {
      const { realm } = await app.repositories.realms.createWithPrimaryHost(
        {
          name: 'another-realm',
          issuer: 'https://another.example.com',
          enabled: true,
        },
        'another.example.com'
      );
      await app.repositories.oauthClients.create({
        realmId: realm.id,
        clientId: 'elsewhere',
        clientSecretHash: 'unused',
        name: 'Elsewhere',
        redirectUris: [],
        isAgent: true,
        maxAgentMode: 'readonly',
      });
      const before = await storedClients(app);

      const { code, stderr } = await seed(clients());

      expect(code).not.toBe(0);
      expect(stderr).toContain(`${pointer}: `);
      expect(await storedClients(app)).toBe(before);
    });

    it.each<[string, string[]]>([
      ['skips', []],
      ['converges', ['--sync']],
    ])(
      'is refused whole for an entry of a client the realm holds, which the run %s',
      async (_case, flags) => {
        await seeded([agentType('lead')]);
        const before = await storedClients(app);

        const { code, stderr } = await seed(
          [agentType('reviewer'), LEAD(['reviewer', 'nobody'])],
          ...flags
        );

        expect(code).not.toBe(0);
        expect(stderr).toContain('/clients/1/spawn_allowlist/1: ');
        expect(await storedClients(app)).toBe(before);
      }
    );
  });

  it('takes no list, no registered rights (#1701) and no resource to report about (#1678) from a dynamic registration, a metadata document or the developer API', async () => {
    const NOTES = 'https://notes.example.com/api';
    await seeded([
      agentType('reviewer'),
      {
        client_id: 'notes-api',
        name: 'Notes API',
        token_endpoint_auth_method: 'private_key_jwt',
        jwks: clientJwks(key),
        grant_types: ['client_credentials'],
        event_audiences: [NOTES],
      },
    ]);
    // The seed manifest writes it.
    expect(await operatorGave(app, 'notes-api')).toMatchObject({
      event_audiences: [NOTES],
    });
    const rights = { git: { actions: ['contents:write'] } };
    const claimed = {
      spawn_allowlist: ['reviewer'],
      spawnAllowlist: ['reviewer'],
      registered_rights: rights,
      registeredRights: rights,
      event_audiences: [NOTES],
      eventAudiences: [NOTES],
    };
    const NOTHING = {
      spawn_allowlist: [],
      registered_rights: {},
      event_audiences: null,
    };

    const registered = await app.inject({
      method: 'POST',
      url: '/oauth/register',
      payload: {
        client_name: 'Claims to start others',
        redirect_uris: ['https://dcr.example.com/callback'],
        is_agent: true,
        ...claimed,
      },
    });
    expect(registered.statusCode, registered.body).toBe(201);
    expect(registered.body).not.toContain('reviewer');
    expect(registered.body).not.toContain('contents:write');
    expect(registered.body).not.toContain(NOTES);
    expect(
      await operatorGave(
        app,
        registered.json<{ client_id: string }>().client_id
      )
    ).toEqual(NOTHING);

    const documentUrl = 'https://cimd.example.com/oauth/client.json';
    egressGet.mockResolvedValue({
      status: 200,
      body: JSON.stringify({
        client_id: documentUrl,
        client_name: 'Claims to start others',
        redirect_uris: ['https://cimd.example.com/callback'],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        is_agent: true,
        ...claimed,
      }),
      headers: { 'content-type': 'application/json' },
    });
    const authorized = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: documentUrl,
        redirect_uri: 'https://cimd.example.com/callback',
        scope: 'openid',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
      }).toString()}`,
      headers: { cookie: defined(jar.header()) },
    });
    interactionIdOf(authorized, 'the request of the CIMD client');
    expect(await operatorGave(app, documentUrl)).toEqual(NOTHING);

    const userId = await registerPasswordAccount(app, 'developer@example.test');
    const authorization = `Bearer ${await developerPortalToken(app, userId)}`;
    const created = await app.inject({
      method: 'POST',
      url: '/api/clients',
      headers: { authorization },
      payload: {
        name: 'Claims to start others',
        redirectUris: ['https://dev.example.com/callback'],
        ...claimed,
      },
    });
    expect(created.statusCode, created.body).toBe(201);
    const { id, clientId } = created.json<{ id: string; clientId: string }>();
    expect(await operatorGave(app, clientId)).toEqual(NOTHING);
    const changed = await app.inject({
      method: 'PATCH',
      url: `/api/clients/${id}`,
      headers: { authorization },
      payload: { name: 'Renamed', ...claimed },
    });
    expect(changed.statusCode, changed.body).toBe(200);
    expect(await operatorGave(app, clientId)).toEqual(NOTHING);
  });
});
