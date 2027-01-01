import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  type DpopTestKey,
  dpopTestKey,
  sendWithDpopNonce,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import type { TestApprovalFactor } from '../testing/approval-factor';
import {
  ACCESS_TOKEN,
  AUTHORITY_TREE_CASE_ENVIRONMENT,
  type CaseClient,
  FOREIGN_ISSUER,
  FOREIGN_RESOURCE,
  ID_JAG,
  memberOf,
  post as postAs,
  redeemCode,
  TOKEN_EXCHANGE,
} from '../testing/authority-tree-cases';
import {
  CLIENT_AUTHENTICATION_TYP,
  type ClientAssertionClaims,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * AGENT TYPES WHILE THE AUTHORITY TREE IS ON (ADR-014 §1, §3 and §4(e), ADR-015
 * Decision 4, #1673, #1691), end to end against real Postgres and Redis: an agent
 * type authenticates by a strict client assertion and nothing else, uses only
 * the grants of a tree, is stored no other way, and with its tokens bound to a
 * DPoP key, by any of the three paths that write one, and is named at boot when
 * it was. An agent client without a mode and every ordinary client are left as
 * they are, and with the switch off every client is. The proof an agent type
 * owes at the token endpoint is in `agent-type-dpop.integration.test.ts`.
 *
 * `agent-type.flow.test.ts` walks the flow's graph on the routes. Locally the
 * suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

type NewClient = Parameters<
  FastifyInstance['repositories']['oauthClients']['create']
>[0];

const EMAIL = 'agent-owner@example.test';
const SECRET = 'agent-types-secret-of-sufficient-length-42';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';
/** Every grant a client may be registered with. */
const EVERY_GRANT = [
  'authorization_code',
  'refresh_token',
  'client_credentials',
  TOKEN_EXCHANGE,
  JWT_BEARER,
  DEVICE_CODE,
] as const;
const STRICT: ClientAssertionClaims = { typ: CLIENT_AUTHENTICATION_TYP };
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const MERGE_PATCH = 'application/merge-patch+json';
/** Who runs the seed command. */
const OPERATOR = Object.freeze({
  name: 'seed-operator',
  uid: 4343,
  loginUid: 1000,
  sudoUser: null,
  host: 'db-host-1',
});
/** pino's numeric level for `warn`. */
const PINO_WARN_LEVEL = 40;

interface LogLine {
  readonly level: number;
  readonly msg: string;
  readonly [member: string]: unknown;
}

describe('agent types and the Authority Tree (#1673, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let key: ClientAssertionKey;
  let dpopKey: DpopTestKey;
  let test: TestApprovalFactor;
  let log: LogLine[] = [];
  let realm: { id: string; issuer: string };

  beforeAll(async () => {
    key = await clientAssertionKey();
    dpopKey = await dpopTestKey();
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    for (const name of [
      ...Object.keys(AUTHORITY_TREE_CASE_ENVIRONMENT),
      'AUTHORITY_TREE_ENABLED',
      'DPOP_ENABLED',
    ])
      delete process.env[name];
  });

  beforeEach((context) => {
    if (!dockerUp) context.skip();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** Boot the server afresh on the suite's database, recording its log from the first line on. */
  async function boot(authorityTree: boolean): Promise<void> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    await booted?.close();
    booted = undefined;
    const lines: LogLine[] = [];
    log = lines;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        ...AUTHORITY_TREE_CASE_ENVIRONMENT,
        INTROSPECT_RATE_LIMIT: '10000',
        INTROSPECT_CLIENT_RATE_LIMIT: '10000',
        DEVICE_AUTHORIZATION_RATE_LIMIT: '10000',
        ...(authorityTree ? { AUTHORITY_TREE_ENABLED: 'true' } : {}),
      },
      {
        adminListener: async () => ({}),
        logStream: {
          write: (line) => void lines.push(JSON.parse(line) as LogLine),
        },
      }
    );
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
  }

  /** An empty database and its default realm, for the test that follows. */
  async function reset(): Promise<void> {
    await resetE2eState(server());
    const found = await server().repositories.realms.findByName(E2E_REALM_NAME);
    if (!found?.issuer) throw new Error('default realm missing');
    realm = { id: found.id, issuer: found.issuer };
  }

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /** A client that signs with `key`: an agent type that lists every grant, unless `settings` say otherwise. */
  async function store(
    clientId: string,
    settings: Partial<NewClient> = {}
  ): Promise<{ id: string }> {
    return server().repositories.oauthClients.create({
      realmId: realm.id,
      clientId,
      clientSecretHash: await server().passwordHasher.hashPassword(SECRET),
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(key),
      name: clientId,
      redirectUris: [`https://${clientId}.example.com/callback`],
      scopes: ['openid', 'email', 'read:notes'],
      grantTypes: [...EVERY_GRANT],
      isAgent: true,
      maxAgentMode: 'readonly',
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
      ...settings,
    });
  }

  function post(
    url: string,
    form: Readonly<Record<string, string>>,
    headers: Readonly<Record<string, string>> = {}
  ): Promise<LightMyRequestResponse> {
    return server().inject({
      method: 'POST',
      url,
      headers: { ...FORM, ...headers },
      payload: new URLSearchParams(form).toString(),
    });
  }

  const assertionOf = (clientId: string, claims = STRICT) =>
    clientAssertionFields(key, clientId, realm.issuer, claims);

  /** A refresh with a token no one was given: `invalid_grant` once the client is authenticated. */
  const refresh = (
    credential: Readonly<Record<string, string>>,
    headers: Readonly<Record<string, string>> = {}
  ) =>
    post(
      '/oauth/token',
      {
        grant_type: 'refresh_token',
        refresh_token: randomBytes(32).toString('hex'),
        ...credential,
      },
      headers
    );

  /** {@link refresh} by the agent type `clientId` with all it owes: a strict assertion, and a proof with a nonce (#1691). */
  const refreshWithProof = (clientId: string) =>
    sendWithDpopNonce(
      dpopKey,
      { method: 'POST', url: `${realm.issuer}/oauth/token` },
      async (headers) => refresh(await assertionOf(clientId), headers)
    );

  const basic = (clientId: string) => ({
    authorization: `Basic ${Buffer.from(`${clientId}:${SECRET}`).toString('base64')}`,
  });

  /** The bare refusal of a client that did not authenticate. */
  function expectInvalidClient(response: LightMyRequestResponse): void {
    expect(response.statusCode, response.body).toBe(401);
    expect(response.json()).toEqual({ error: 'invalid_client' });
  }

  /** Past client authentication: the refresh token itself is what is refused. */
  function expectAuthenticated(response: LightMyRequestResponse): void {
    expect(response.statusCode, response.body).toBe(400);
    expect(response.json()).toMatchObject({ error: 'invalid_grant' });
  }

  describe('with AUTHORITY_TREE_ENABLED=true', () => {
    beforeAll(async () => {
      if (dockerUp) await boot(true);
    }, 240_000);

    beforeEach(async () => {
      if (dockerUp) await reset();
    });

    it('takes the strict assertion of an agent type at the token endpoint, and no looser one', async () => {
      await store('worker');
      const tokenEndpoint = `${realm.issuer}/oauth/token`;
      for (const claims of [
        {},
        { typ: 'JWT' },
        { ...STRICT, withoutIssuedAt: true },
        { ...STRICT, lifetimeSeconds: 61 },
        { ...STRICT, audience: tokenEndpoint },
        { ...STRICT, audience: [realm.issuer, tokenEndpoint] },
      ] satisfies ClientAssertionClaims[]) {
        expectInvalidClient(await refresh(await assertionOf('worker', claims)));
      }
      expectAuthenticated(await refreshWithProof('worker'));

      // Recorded as every client that did not authenticate is.
      const { rows } = await server().dbPool.query<{ data: unknown }>(
        `SELECT data FROM events
          WHERE realm_id = $1 AND type = 'urn:qauth:event:token.request_failed:v1-rc.0'
            AND data->>'error' = 'invalid_client'`,
        [realm.id]
      );
      expect(rows).toHaveLength(6);
      expect(rows[0]?.data).toMatchObject({
        reason: 'client_authentication_failed',
      });
    });

    it('refuses an untyped assertion at introspection and at revocation too', async () => {
      await store('worker');
      for (const url of ['/oauth/introspect', '/oauth/revoke']) {
        const ask = async (claims: ClientAssertionClaims) =>
          post(url, {
            token: 'no-token-of-the-realm',
            ...(await assertionOf('worker', claims)),
          });
        expectInvalidClient(await ask({}));
        expect((await ask(STRICT)).statusCode, url).toBe(200);
      }
    });

    it.each(['client_secret_basic', 'client_secret_post'] as const)(
      'refuses the right secret of an agent type stored with %s, and hashes nothing',
      async (tokenEndpointAuthMethod) => {
        await store('worker', { tokenEndpointAuthMethod });
        const verify = vi.spyOn(server().passwordHasher, 'verifyPassword');
        expectInvalidClient(await refresh({}, basic('worker')));
        expectInvalidClient(
          await refresh({ client_id: 'worker', client_secret: SECRET })
        );
        expect(verify).not.toHaveBeenCalled();
      }
    );

    it('refuses an agent type stored as a public client that names itself alone', async () => {
      await store('worker', { tokenEndpointAuthMethod: 'none', jwks: null });
      expectInvalidClient(await refresh({ client_id: 'worker' }));
    });

    it('refuses the grants no tree uses though the row lists them, and starts no device authorization', async () => {
      await store('worker');
      for (const form of [
        { grant_type: 'client_credentials', scope: 'read:notes' },
        { grant_type: JWT_BEARER, assertion: 'a.b.c' },
        { grant_type: DEVICE_CODE, device_code: 'a-device-code' },
      ] as Record<string, string>[]) {
        const refused = await post('/oauth/token', {
          ...form,
          ...(await assertionOf('worker')),
        });
        expect(refused.statusCode, form['grant_type']).toBe(400);
        expect(refused.json()).toEqual({ error: 'unauthorized_client' });
      }
      const device = await post('/oauth/device_authorization', {
        scope: 'read:notes',
        ...(await assertionOf('worker')),
      });
      expect(device.statusCode, device.body).toBe(400);
      expect(device.json()).toMatchObject({ error: 'unauthorized_client' });
    });

    it('refuses an agent type an ID-JAG, and gives one to an agent client without a mode', async () => {
      const userId = await registerPasswordAccount(server(), EMAIL);
      const jar = await signInWithPassword(server(), EMAIL);
      const exchanged = async (clientId: string, settings = {}) => {
        const client: CaseClient = {
          id: clientId,
          secret: SECRET,
          redirectUri: `https://${clientId}.example.com/callback`,
          scopes: ['openid', 'email', 'read:notes'],
          key,
          dpopKey,
        };
        const { id } = await store(clientId, {
          idJagTargets: [FOREIGN_ISSUER, FOREIGN_RESOURCE],
          ...settings,
        });
        await server().repositories.oauthConsents.upsertGrant(
          realm.id,
          userId,
          id,
          [...client.scopes]
        );
        const code = await redeemCode(server(), client, jar);
        return postAs(server(), '/oauth/token', client, {
          grant_type: TOKEN_EXCHANGE,
          subject_token: memberOf(code, 'access_token'),
          subject_token_type: ACCESS_TOKEN,
          requested_token_type: ID_JAG,
          audience: FOREIGN_ISSUER,
          resource: FOREIGN_RESOURCE,
          scope: 'read:notes',
        });
      };

      const ofAgentType = await exchanged('worker');
      expect(ofAgentType.status, ofAgentType.body).toBe(400);
      expect(JSON.parse(ofAgentType.body)).toMatchObject({
        error: 'invalid_request',
      });
      const ofAgent = await exchanged('notes', { maxAgentMode: null });
      expect(ofAgent.status, ofAgent.body).toBe(200);
      expect(JSON.parse(ofAgent.body)).toMatchObject({
        issued_token_type: ID_JAG,
      });
    });

    it('answers an agent type 503 with Retry-After while Redis keeps no assertion, and an ordinary client as before', async () => {
      await store('worker');
      await store('portal', { isAgent: false, maxAgentMode: null });
      const [ofAgentType, ofOrdinary] = [
        await assertionOf('worker'),
        await assertionOf('portal'),
      ];
      const { redis } = server();
      const set = redis.set.bind(redis) as (
        ...args: unknown[]
      ) => Promise<unknown>;
      const failing = vi.spyOn(redis, 'set').mockImplementation((async (
        ...args: unknown[]
      ) => {
        if (args.includes('NX')) throw new Error('Connection is closed.');
        return set(...args);
      }) as never);

      const unavailable = await refresh(ofAgentType);
      expect(failing).toHaveBeenCalled();
      expect(unavailable.statusCode, unavailable.body).toBe(503);
      expect(unavailable.headers['retry-after']).toMatch(/^[1-9][0-9]*$/);
      expect(unavailable.json()).toEqual({ error: 'temporarily_unavailable' });
      expectInvalidClient(await refresh(ofOrdinary));
    });

    it.each([
      ['an ordinary client', { isAgent: false, maxAgentMode: null }],
      ['an agent client without a mode', { maxAgentMode: null }],
    ])(
      'authenticates %s as before, by an untyped assertion and by a secret',
      async (_who, settings) => {
        await store('signs', settings);
        expectAuthenticated(
          await refresh(await assertionOf('signs', { lifetimeSeconds: 300 }))
        );
        await store('knows', {
          ...settings,
          tokenEndpointAuthMethod: 'client_secret_basic',
          jwks: null,
        });
        expectAuthenticated(await refresh({}, basic('knows')));
        const own = await post(
          '/oauth/token',
          { grant_type: 'client_credentials', scope: 'read:notes' },
          basic('knows')
        );
        expect(own.statusCode, own.body).toBe(200);
      }
    );
  });

  /* ------------------------------------------------------------------------ */
  /*                    The three paths that write an agent type              */
  /* ------------------------------------------------------------------------ */

  /** An agent type the tree refuses, as each path is given it, and the member it is refused at. */
  const BREAKING = [
    [
      'a secret',
      {
        settings: { tokenEndpointAuthMethod: 'client_secret_basic' },
        entry: { token_endpoint_auth_method: 'client_secret_basic' },
        at: 'tokenEndpointAuthMethod',
        member: 'token_endpoint_auth_method',
      },
    ],
    [
      'client_credentials',
      {
        settings: { grantTypes: ['authorization_code', 'client_credentials'] },
        entry: { grant_types: ['authorization_code', 'client_credentials'] },
        at: 'grantTypes',
        member: 'grant_types',
      },
    ],
    [
      'tokens bound to no key',
      {
        settings: { dpopBoundAccessTokens: false },
        entry: { dpop_bound_access_tokens: false },
        at: 'dpopBoundAccessTokens',
        member: 'dpop_bound_access_tokens',
      },
    ],
  ] as const;

  const clientsPath = () => `/admin/v1-rc.0/realms/${realm.id}/clients`;

  interface Admin {
    readonly token: string;
    readonly approver: { readonly realmId: string; readonly accountId: string };
  }

  async function securityAdmin(): Promise<Admin> {
    const userId = (
      await server().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await server().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'security-admin' },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(server(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: API_FAMILY_AUDIENCES.admin,
      scope: ADMIN_SCOPE_LIST.join(' '),
    });
    return { token, approver: { realmId: realm.id, accountId: userId } };
  }

  /** A call of the admin API as `by`. */
  async function admin(
    by: Admin,
    method: 'GET' | 'POST' | 'PATCH',
    path: string,
    payload?: unknown,
    headers: Readonly<Record<string, string>> = {}
  ): Promise<LightMyRequestResponse> {
    if (booted?.admin === undefined)
      throw new Error('admin listener not booted');
    return booted.admin.inject({
      method,
      url: path,
      headers: {
        ...(await adminCallHeaders(by.token, method, path)),
        ...(payload === undefined
          ? {}
          : { 'content-type': 'application/json' }),
        ...headers,
      },
      ...(payload === undefined ? {} : { payload: JSON.stringify(payload) }),
    });
  }

  /** The header of an approval of `operation` that `by` filed and gave. */
  async function approved(
    by: Admin,
    operation: string,
    params: Readonly<Record<string, string>>,
    body: unknown
  ): Promise<Record<string, string>> {
    const filed = await admin(
      by,
      'POST',
      `/admin/v1-rc.0/realms/${realm.id}/approvals`,
      { operation, params, body, reason: 'Agreed on in ticket OPS-1673.' }
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId: realm.id,
      approvalId,
      approver: by.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      server(),
      test.factor,
      decision
    );
    await engine.completeApproval(server(), test.factor, {
      ...decision,
      response: test.answer(challenge, by.approver),
    });
    return { 'qauth-approval': approvalId };
  }

  /** A new agent type as `clients.create` takes one. */
  const newAgentType = (settings: Readonly<Record<string, unknown>>) => ({
    name: 'Worker',
    isAgent: true,
    maxAgentMode: 'readonly',
    tokenEndpointAuthMethod: 'private_key_jwt',
    jwksUri: 'https://worker.example.com/jwks.json',
    grantTypes: ['authorization_code', 'refresh_token'],
    redirectUris: ['https://worker.example.com/callback'],
    ...settings,
  });

  /** What `clients.create` answers to an agent type with `settings`. */
  async function create(settings: Readonly<Record<string, unknown>>) {
    const by = await securityAdmin();
    const body = newAgentType(settings);
    return admin(
      by,
      'POST',
      clientsPath(),
      body,
      await approved(by, 'clients.create', {}, body)
    );
  }

  /** `clients.update` of a stored agent type that breaks no rule, but for `stored`, by `settings`, as `by`. */
  async function update(
    by: Admin,
    settings: Readonly<Record<string, unknown>>,
    approve: boolean,
    stored: Partial<NewClient> = {}
  ) {
    const { id } = await store('stored', {
      grantTypes: ['authorization_code', 'refresh_token'],
      dpopBoundAccessTokens: true,
      ...stored,
    });
    const path = `${clientsPath()}/${id}`;
    const etag = String((await admin(by, 'GET', path)).headers['etag']);
    return admin(by, 'PATCH', path, settings, {
      'content-type': MERGE_PATCH,
      'if-match': etag,
      ...(approve
        ? await approved(by, 'clients.update', { clientId: id }, settings)
        : {}),
    });
  }

  /** A realm file whose one client, `clientId`, is an agent type with `entry`. */
  const realmFile = (
    clientId: 'imported' | 'seeded',
    entry: Readonly<Record<string, unknown>>
  ) => ({
    format: 'urn:qauth:realm-file:v1-rc.0',
    realm: E2E_REALM_NAME,
    clients: [
      {
        client_id: clientId,
        name: clientId,
        is_agent: true,
        max_agent_mode: 'readonly',
        token_endpoint_auth_method: 'private_key_jwt',
        jwks_uri: `https://${clientId}.example.com/jwks.json`,
        grant_types: ['authorization_code', 'refresh_token'],
        redirect_uris: [`https://${clientId}.example.com/callback`],
        ...entry,
      },
    ],
  });

  /**
   * The apply of an import of `entry`, with the digest its dry run answered.
   * The dry run plans any client the format takes; the apply makes the checks
   * of `clients.create`, before it asks for an approval.
   */
  async function importClient(
    entry: Readonly<Record<string, unknown>>,
    approve: boolean
  ) {
    const by = await securityAdmin();
    const imports = `/admin/v1-rc.0/realms/${realm.id}/imports`;
    const file = realmFile('imported', entry);
    const planned = await admin(by, 'POST', imports, {
      mode: 'dry-run',
      prune: false,
      file,
    });
    expect(planned.statusCode, planned.body).toBe(200);
    const { digest } = planned.json<{ digest: string }>();
    const body = { mode: 'apply', prune: false, file, planDigest: digest };
    return admin(by, 'POST', `${imports}/apply`, body, {
      'if-match': `"${digest}"`,
      ...(approve ? await approved(by, 'realms.imports.apply', {}, body) : {}),
    });
  }

  /** The seed command on `entry`, with the switch of the server in its environment. */
  async function seed(
    entry: Readonly<Record<string, unknown>>,
    authorityTree: boolean
  ) {
    if (!infra) throw new Error('infrastructure not started');
    const { runSeedProcess } =
      await import('./helpers/seed-oauth-clients-command');
    const dir = mkdtempSync(join(tmpdir(), 'qauth-agent-types-'));
    const manifest = join(dir, 'manifest.json');
    writeFileSync(manifest, JSON.stringify(realmFile('seeded', entry)));
    const err: string[] = [];
    try {
      const code = await runSeedProcess(
        [`--manifest=${manifest}`],
        {
          DATABASE_URL: infra.postgres.connectionString,
          AUTHORITY_TREE_ENABLED: String(authorityTree),
        },
        { out: () => undefined, err: (line) => err.push(line) },
        { operator: () => OPERATOR }
      );
      return { code, stderr: err.join('\n') };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  const storedAs = (clientId: 'imported' | 'seeded') =>
    server().repositories.oauthClients.findByClientId(realm.id, clientId);

  describe('an agent type is written', () => {
    describe('with AUTHORITY_TREE_ENABLED=true', () => {
      beforeAll(async () => {
        if (dockerUp) await boot(true);
      }, 240_000);

      beforeEach(async () => {
        if (dockerUp) await reset();
      });

      it.each(BREAKING)(
        'by no path with %s, and each names the member',
        async (_what, { settings, entry, at, member }) => {
          const created = await create(settings);
          expect(created.statusCode, created.body).toBe(422);
          expect(created.body).toContain(`/${at}`);

          const updated = await update(await securityAdmin(), settings, false);
          expect(updated.statusCode, updated.body).toBe(422);
          expect(updated.body).toContain(`/${at}`);

          const imported = await importClient(entry, false);
          expect(imported.statusCode, imported.body).toBe(422);
          expect(imported.body).toContain(`/file/clients/0/${member}`);
          expect(await storedAs('imported')).toBeUndefined();

          const seeded = await seed(entry, true);
          expect(seeded.code).toBe(1);
          expect(seeded.stderr).toContain(`seeded: /clients/0/${member}: `);
          expect(await storedAs('seeded')).toBeUndefined();
        }
      );

      // None of them names whether its tokens are bound to a key (#1691).
      it('by each path when it breaks no rule, with its tokens bound to a DPoP key', async () => {
        const created = await create({});
        expect(created.statusCode, created.body).toBe(201);
        expect(created.json()).toMatchObject({ dpopBoundAccessTokens: true });

        const updated = await update(
          await securityAdmin(),
          { maxAgentMode: 'readonly' },
          true,
          { maxAgentMode: null, dpopBoundAccessTokens: false }
        );
        expect(updated.statusCode, updated.body).toBe(200);
        expect(updated.json()).toMatchObject({ dpopBoundAccessTokens: true });

        const imported = await importClient({}, true);
        expect(imported.statusCode, imported.body).toBe(200);
        const seeded = await seed({}, true);
        expect(seeded.code, seeded.stderr).toBe(0);
        for (const clientId of ['imported', 'seeded'] as const)
          expect(await storedAs(clientId)).toMatchObject({
            maxAgentMode: 'readonly',
            dpopBoundAccessTokens: true,
          });
      });

      it('with another key though it was stored unbound before, and is bound then', async () => {
        const jwksUri = 'https://stored.example.com/new-jwks.json';
        const updated = await update(
          await securityAdmin(),
          { jwks: null, jwksUri },
          true,
          { dpopBoundAccessTokens: false }
        );
        expect(updated.statusCode, updated.body).toBe(200);
        expect(updated.json()).toMatchObject({
          jwksUri,
          dpopBoundAccessTokens: true,
        });
      });
    });

    describe('with the switch off', () => {
      beforeAll(async () => {
        if (dockerUp) await boot(false);
      }, 240_000);

      beforeEach(async () => {
        if (dockerUp) await reset();
      });

      it.each(BREAKING)(
        'by each path with %s, as before',
        async (_what, { settings, entry }) => {
          const created = await create(settings);
          expect(created.statusCode, created.body).toBe(201);

          const updated = await update(await securityAdmin(), settings, true);
          expect(updated.statusCode, updated.body).toBe(200);

          const imported = await importClient(entry, true);
          expect(imported.statusCode, imported.body).toBe(200);
          const seeded = await seed(entry, false);
          expect(seeded.code, seeded.stderr).toBe(0);
          for (const clientId of ['imported', 'seeded'] as const)
            expect(await storedAs(clientId)).toMatchObject({
              maxAgentMode: 'readonly',
              dpopBoundAccessTokens: false,
            });
        }
      );
    });
  });

  /* ------------------------------------------------------------------------ */
  /*                              What a boot says                            */
  /* ------------------------------------------------------------------------ */

  it('names three stored agent types that break the rules at a boot with the switch on, and counts them at one with it off', async () => {
    await boot(false);
    await reset();
    await store('with-a-secret', {
      tokenEndpointAuthMethod: 'client_secret_basic',
      grantTypes: ['authorization_code'],
      dpopBoundAccessTokens: true,
    });
    await store('machine', {
      grantTypes: ['client_credentials'],
      dpopBoundAccessTokens: true,
    });
    await store('unbound', { grantTypes: ['authorization_code'] });
    await store('ready', {
      grantTypes: ['authorization_code'],
      dpopBoundAccessTokens: true,
    });
    // The rules for agent types say nothing of an agent client without a mode.
    await store('notes', { maxAgentMode: null });
    const saidAtBoot = () =>
      log.filter(({ msg }) => msg.includes('AUTHORITY_TREE_ENABLED'));

    await boot(true);
    const named = saidAtBoot();
    expect(named.map(({ level }) => level)).toEqual([
      PINO_WARN_LEVEL,
      PINO_WARN_LEVEL,
      PINO_WARN_LEVEL,
    ]);
    expect(
      named
        .map(({ realm: of, clientId, problems }) => ({
          of,
          clientId,
          problems,
        }))
        .sort((a, b) => String(a.clientId).localeCompare(String(b.clientId)))
    ).toEqual([
      {
        of: E2E_REALM_NAME,
        clientId: 'machine',
        problems: ['agent-type-grants'],
      },
      {
        of: E2E_REALM_NAME,
        clientId: 'unbound',
        problems: ['agent-type-dpop'],
      },
      {
        of: E2E_REALM_NAME,
        clientId: 'with-a-secret',
        problems: ['agent-type-auth-method'],
      },
    ]);
    // It started all the same.
    expect(
      (await server().inject({ method: 'GET', url: '/health' })).statusCode
    ).toBe(200);

    await boot(false);
    expect(saidAtBoot()).toEqual([
      expect.objectContaining({
        clients: 3,
        msg: expect.stringContaining('would stop 3 agent client(s)'),
      }),
    ]);
  }, 360_000);
});
