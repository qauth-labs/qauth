import { createHash, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import {
  ACCOUNT_API_AUDIENCE,
  ACCOUNT_API_PREFIX,
} from '@qauth-labs/shared-account-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { SignJWT } from 'jose';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  AGENT,
  API,
  APP,
  approve,
  createTreeWorld,
  exchangeForm,
  idJagForm,
  ledgerKinds,
  OWNER_EMAIL,
  PARTNER_ISSUER,
  PARTNER_RESOURCE,
  post,
  recordedReason,
  refreshForm,
  refreshRowOf,
  setAudience,
  type Tokens,
  tokensOf,
  TREE_SETTINGS,
  type TreeClient,
  type TreeWorld,
} from '../testing/authority-trees';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  createFakeIdJagIssuer,
  type FakeIdJagIssuer,
} from '../testing/fake-id-jag-issuer';
import { buildMmdb } from '../testing/mmdb-writer';
import { decideDeviceAuthorization } from './helpers/device-authorization';

/**
 * THE AUTHORITY TREE ON AN AGENT'S TOKENS (ADR-014 §1, ADR-015 Decision 2,
 * #1679), end to end against a real Postgres and Redis.
 *
 * With `AUTHORITY_TREE_ENABLED` on, a person's approval of an agent starts a
 * tree. The access token of its code carries the tree's `tree_id`, and so does
 * every access token a refresh or an exchange makes of it. No other token has
 * one. A refresh of a tree's family issues no audience the approval's grant did
 * not. With the switch off no tree starts and none goes on.
 *
 * The account's owner is told of each new tree an approval starts, by one mail
 * and one entry of the security log (#1688), and of nothing that goes on in it.
 *
 * What a deployment is answered that never had the switch on is
 * `authority-tree-off.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

// What the server fetches: the documents of a CIMD client and of the identity
// provider, answered here.
const { egressGet } = vi.hoisted(() => ({ egressGet: vi.fn() }));
vi.mock('./helpers/egress-get', () => ({ egressGet }));

/** The person's browser, at an address the suite's location database places in Berlin. */
const FIREFOX_IN_BERLIN = {
  remoteAddress: '192.0.2.10',
  headers: {
    'user-agent':
      'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0',
  },
};
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';

const OTHER_API = 'https://api.example.com/tasks';
const LATER_API = 'https://api.example.com/later';
const IDP = 'https://idp.example.com';

/** The settings the suite needs beside the trees' and the harness's. */
const SETTINGS = { ...TREE_SETTINGS, ID_JAG_TRUSTED_ISSUERS: IDP };

/** A client whose metadata document says what it is. */
const CIMD: TreeClient = {
  id: 'https://cimd.example.com/oauth/client.json',
  redirectUri: 'https://cimd.example.com/callback',
  scopes: ['openid'],
};

const treeOf = (tokens: Tokens): unknown =>
  decodeJwtClaims(tokens.access_token)['tree_id'];

const audienceOf = (tokens: Tokens): unknown =>
  decodeJwtClaims(tokens.access_token)['aud'];

/** A notice of a new agent grant, and what the realm's mail service did with it. */
interface AgentNotice {
  readonly to: string;
  readonly mail: EngineMail;
  readonly switchedOff: boolean;
}

/** The notices of new agent grants `app` hands to its mail service from now on, in order. */
function agentNoticesOf(app: FastifyInstance): AgentNotice[] {
  const notices: AgentNotice[] = [];
  const { emailService } = app;
  const original = emailService.sendEngineMail.bind(emailService);
  emailService.sendEngineMail = async (realm, to, mail, context) => {
    const result = await original(realm, to, mail, context);
    if (mail.template === 'new_agent_grant')
      notices.push({ to, mail, switchedOff: result.switchedOff === true });
    return result;
  };
  return notices;
}

/** The consents in the person's security log, newest first, as the account API lists them. */
async function loggedConsents(
  app: FastifyInstance,
  { realm, userId }: TreeWorld
): Promise<Record<string, unknown>[]> {
  const token = await signTestAccessToken(
    app,
    { id: realm.id },
    {
      sub: userId,
      clientId: 'account-console',
      aud: ACCOUNT_API_AUDIENCE,
      scope: 'qauth:account:read',
      amr: ['pwd'],
      authTime: Math.floor(Date.now() / 1000) * 1000,
    }
  );
  const response = await app.inject({
    method: 'GET',
    url: `${ACCOUNT_API_PREFIX}/security-log?kind=consent_granted&limit=50`,
    headers: { authorization: `Bearer ${token}` },
  });
  expect(response.statusCode, response.body).toBe(200);
  return response.json<{ items: Record<string, unknown>[] }>().items;
}

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
let locationDir: string | undefined;
let locationDb = '';

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  locationDir = await mkdtemp(join(tmpdir(), 'authority-tree-location-'));
  locationDb = join(locationDir, 'city.mmdb');
  await writeFile(
    locationDb,
    buildMmdb({
      ipVersion: 6,
      entries: [
        {
          network: '192.0.2.0/24',
          data: {
            country: { iso_code: 'DE', names: { en: 'Germany' } },
            subdivisions: [{ iso_code: 'BE', names: { en: 'Berlin' } }],
          },
        },
      ],
    })
  );
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  if (locationDir !== undefined)
    await rm(locationDir, { recursive: true, force: true });
  for (const name of [
    ...Object.keys(SETTINGS),
    'AUTHORITY_TREE_ENABLED',
    'DEVICE_LOCATION_DB_PATH',
  ])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
  egressGet.mockReset();
});

/** A server on the suite's database, with the switch on or off. */
function boot(on: boolean): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...SETTINGS,
    DEVICE_LOCATION_DB_PATH: locationDb,
    AUTHORITY_TREE_ENABLED: String(on),
  });
}

describe('with AUTHORITY_TREE_ENABLED=true (#1679, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;
  let notices: AgentNotice[];

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
    notices = agentNoticesOf(app);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
    notices.length = 0;
  });

  it('puts one tree_id on the access tokens of the code, the refresh and the exchange, and none on the ID token', async () => {
    const granted = await approve(app, world, AGENT);
    const treeId = treeOf(granted);
    expect(treeId).toMatch(UUID);
    expect(decodeJwtClaims(defined(granted.id_token))).not.toHaveProperty(
      'tree_id'
    );

    const refreshed = await tokensOf(app, AGENT, refreshForm(granted));
    const delegated = await tokensOf(app, AGENT, exchangeForm(refreshed));
    // And on what comes of a delegated token.
    const again = await tokensOf(app, AGENT, exchangeForm(delegated));
    expect([refreshed, delegated, again].map(treeOf)).toEqual([
      treeId,
      treeId,
      treeId,
    ]);

    // Both rows of the family hold the tree and what the approval's grant issued.
    for (const tokens of [granted, refreshed]) {
      expect(await refreshRowOf(app, tokens)).toMatchObject({
        tree_id: treeId,
        granted_aud: [AGENT.id, API],
      });
    }
  });

  it('tells the owner of a new tree once, by mail and in the security log, and of nothing that goes on in it (#1688)', async () => {
    const granted = await approve(app, world, AGENT, {
      from: FIREFOX_IN_BERLIN,
    });

    await expect.poll(() => notices.length, { timeout: 5_000 }).toBe(1);
    // The browser the person approved it in, and not the agent's own server.
    expect(notices[0]).toEqual({
      to: OWNER_EMAIL,
      mail: {
        template: 'new_agent_grant',
        agent: { name: AGENT.id },
        approvedAt: expect.any(String),
        remembered: true,
        device: 'Firefox on Linux',
        location: { country: 'DE', region: 'Berlin' },
      },
      switchedOff: false,
    });
    const told = JSON.stringify(notices[0]);
    for (const left of [
      String(treeOf(granted)),
      'read:notes',
      FIREFOX_IN_BERLIN.remoteAddress,
    ])
      expect(told).not.toContain(left);
    const entry = {
      kind: 'consent_granted',
      newAgentGrant: true,
      initiator: 'user',
      client: { client_id: AGENT.id },
      device: { label: 'Firefox on Linux' },
      location: { country: 'DE', region: 'Berlin' },
    };
    const first = await loggedConsents(app, world);
    expect(first).toHaveLength(1);
    expect(first[0]).toMatchObject(entry);
    expect(JSON.stringify(first)).not.toContain(String(treeOf(granted)));

    // The tree goes on by a refresh and grows by an exchange, and an exchange
    // of an ordinary app's token starts one of its own.
    const refreshed = await tokensOf(app, AGENT, refreshForm(granted));
    await tokensOf(app, AGENT, exchangeForm(refreshed));
    const ordinary = await approve(app, world, APP);
    expect(treeOf(await tokensOf(app, AGENT, exchangeForm(ordinary)))).toMatch(
      UUID
    );
    // Another approval is the next the owner is told of.
    await approve(app, world, AGENT, { remember: false });

    await expect.poll(() => notices.length, { timeout: 5_000 }).toBe(2);
    expect(notices[1]?.mail).toMatchObject({ remembered: false });
    const marks = (await loggedConsents(app, world)).map(
      (item) => item['newAgentGrant']
    );
    expect(marks).toEqual([true, undefined, true]);
  });

  it('sends no mail while the realm has the notice switched off, and the security log still has the entry (#1688)', async () => {
    const { realm } = world;
    const { version } = defined(await app.policyStore.get(realm.id));
    await app.policyStore.update(
      realm.id,
      { notices: { newAgentGrant: false } },
      { expectedVersion: version }
    );
    app.realmHostCache.clear();

    await approve(app, world, AGENT);

    await expect.poll(() => notices.length, { timeout: 5_000 }).toBe(1);
    expect(notices[0]?.switchedOff).toBe(true);
    expect(await loggedConsents(app, world)).toMatchObject([
      { client: { client_id: AGENT.id }, newAgentGrant: true },
    ]);
  });

  it('starts another tree at each approval of one agent by one person', async () => {
    const first = treeOf(await approve(app, world, AGENT));
    const second = treeOf(await approve(app, world, AGENT));

    expect(first).toMatch(UUID);
    expect(second).toMatch(UUID);
    expect(second).not.toBe(first);
  });

  it('starts a tree for an approval that gives no refresh token', async () => {
    const granted = await approve(app, world, AGENT, { remember: false });

    expect(granted).not.toHaveProperty('refresh_token');
    expect(treeOf(granted)).toMatch(UUID);
  });

  it('gives no tree to a family of an agent that has none, and leaves its audience open', async () => {
    const granted = await approve(app, world, AGENT);
    // As a family that started before the switch was on.
    await app.dbPool.query(
      'UPDATE refresh_tokens SET tree_id = NULL, granted_aud = NULL'
    );
    await setAudience(app, [AGENT.id, API, LATER_API]);

    const refreshed = await tokensOf(app, AGENT, refreshForm(granted));

    expect(treeOf(refreshed)).toBeUndefined();
    expect(audienceOf(refreshed)).toEqual([AGENT.id, API, LATER_API]);
    expect(await refreshRowOf(app, refreshed)).toMatchObject({
      tree_id: null,
      granted_aud: null,
    });
  });

  /** Serve the metadata document of the CIMD client, which says what `isAgent` gives at each fetch. */
  function serveDocument(isAgent: () => boolean): void {
    egressGet.mockImplementation(async (_fastify: unknown, url: string) => {
      expect(url).toBe(CIMD.id);
      return {
        status: 200,
        body: JSON.stringify({
          client_id: CIMD.id,
          client_name: 'Changing client',
          redirect_uris: [CIMD.redirectUri],
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
          ...(isAgent() ? { is_agent: true } : {}),
        }),
        headers: {
          'content-type': 'application/json',
          'cache-control': 'no-store',
        },
      };
    });
  }

  /** What the CIMD client's document said at its last fetch. */
  async function storedAsAgent(): Promise<boolean | undefined> {
    const { rows } = await app.dbPool.query<{ is_agent: boolean }>(
      'SELECT is_agent FROM oauth_clients WHERE client_id = $1',
      [CIMD.id]
    );
    return rows[0]?.is_agent;
  }

  it('starts a tree for a client whose metadata document drops is_agent after the consent, and keeps it', async () => {
    let isAgent = true;
    serveDocument(() => isAgent);

    const granted = await approve(app, world, CIMD, {
      beforeRedeeming: () => {
        isAgent = false;
      },
    });

    expect(await storedAsAgent()).toBe(false);
    const treeId = treeOf(granted);
    expect(treeId).toMatch(UUID);
    expect(await refreshRowOf(app, granted)).toMatchObject({
      tree_id: treeId,
      granted_aud: [audienceOf(granted)].flat(),
    });

    isAgent = true;
    const refreshed = await tokensOf(app, CIMD, refreshForm(granted));
    expect(await storedAsAgent()).toBe(true);
    expect(treeOf(refreshed)).toBe(treeId);
  });

  it('gives no tree to the family of a client whose metadata document says is_agent only since the consent', async () => {
    let isAgent = false;
    serveDocument(() => isAgent);
    const granted = await approve(app, world, CIMD);
    expect(treeOf(granted)).toBeUndefined();
    expect(await storedAsAgent()).toBe(false);

    isAgent = true;
    const refreshed = await tokensOf(app, CIMD, refreshForm(granted));

    expect(await storedAsAgent()).toBe(true);
    expect(treeOf(refreshed)).toBeUndefined();
    expect(await refreshRowOf(app, refreshed)).toMatchObject({ tree_id: null });
  });

  it('starts a new tree at each exchange of a token of an ordinary client', async () => {
    const granted = await approve(app, world, APP);
    expect(treeOf(granted)).toBeUndefined();

    const first = treeOf(await tokensOf(app, AGENT, exchangeForm(granted)));
    const second = treeOf(await tokensOf(app, AGENT, exchangeForm(granted)));

    expect(first).toMatch(UUID);
    expect(second).toMatch(UUID);
    expect(second).not.toBe(first);
  });

  it('leaves tree_id off what an agent gets by the grants that start no tree', async () => {
    const { realm, userId } = world;
    // The consent it leaves covers the device's grant below.
    const inATree = await approve(app, world, AGENT);
    expect(treeOf(inATree)).toMatch(UUID);

    const own = await tokensOf(app, AGENT, {
      grant_type: 'client_credentials',
      scope: 'read:notes',
    });
    expect(decodeJwtClaims(own.access_token)).toMatchObject({ sub: AGENT.id });
    expect(treeOf(own)).toBeUndefined();

    const device = await approvedDevice(realm.id, userId);
    expect(decodeJwtClaims(device.access_token)).toMatchObject({ sub: userId });
    expect(treeOf(device)).toBeUndefined();
    expect(
      treeOf(await tokensOf(app, AGENT, refreshForm(device)))
    ).toBeUndefined();

    const assertion = await tokensOf(app, AGENT, idJagForm(inATree));
    const claims = decodeJwtClaims(assertion.access_token);
    expect(claims).toMatchObject({ aud: PARTNER_ISSUER, sub: userId });
    expect(claims).not.toHaveProperty('tree_id');

    const idp = await createFakeIdJagIssuer(IDP);
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );
    const redeemed = await tokensOf(app, AGENT, {
      grant_type: JWT_BEARER,
      assertion: await idJagOf(idp, realm, userId),
    });
    expect(decodeJwtClaims(redeemed.access_token)).toMatchObject({
      sub: userId,
      aud: PARTNER_RESOURCE,
    });
    expect(treeOf(redeemed)).toBeUndefined();

    // Of all of these the ledger has the approval's own token and the ID-JAG
    // that was made from it (#1686).
    expect(await ledgerKinds(app)).toEqual(['id-jag', 'root']);
  });

  it('refuses an ID-JAG that carries authorization_details, also of the type an agent may ask for (#1695)', async () => {
    const { realm, userId } = world;
    const idp = await createFakeIdJagIssuer(IDP);
    egressGet.mockImplementation((_fastify: unknown, url: string) =>
      idp.fetch(url)
    );
    const refused = await post(app, AGENT, {
      grant_type: JWT_BEARER,
      assertion: await idJagOf(idp, realm, userId, {
        authorization_details: [{ type: AGENT_TASK_TYPE, purpose: 'Look' }],
      }),
    });

    expect(refused.statusCode, refused.body).toBe(400);
    expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
    expect(await recordedReason(app)).toBe('unsupported_constraint');
  });

  /** The tokens of a device the person approved for the agent, as the code-entry page records it. */
  async function approvedDevice(
    realmId: string,
    userId: string
  ): Promise<Tokens> {
    const started = await post(
      app,
      AGENT,
      { scope: AGENT.scopes.join(' ') },
      { url: '/oauth/device_authorization' }
    );
    expect(started.statusCode, started.body).toBe(200);
    const { device_code: deviceCode } = started.json<{ device_code: string }>();
    const client = defined(
      await app.repositories.oauthClients.findByClientId(realmId, AGENT.id)
    );
    const grantId = randomUUID();
    await app.repositories.authorizationCodes.create({
      id: grantId,
      code: randomUUID(),
      issuedVia: 'device_authorization',
      oauthClientId: client.id,
      userId,
      redirectUri: null,
      codeChallenge: null,
      codeChallengeMethod: null,
      scopes: [...AGENT.scopes],
      remembered: true,
      agentClient: true,
      expiresAt: Date.now() + 600_000,
    });
    expect(
      await decideDeviceAuthorization(
        app.redis,
        realmId,
        createHash('sha256').update(deviceCode).digest('hex'),
        {
          kind: 'approved',
          approval: {
            grantId,
            userId,
            authTime: Date.now(),
            amr: ['pwd'],
            upstream: null,
            assuranceLevel: null,
            sessionExpiresAt: null,
            remembered: true,
            agentClient: true,
          },
        }
      )
    ).toBe('decided');
    return tokensOf(app, AGENT, {
      grant_type: DEVICE_CODE,
      device_code: deviceCode,
    });
  }

  /** An assertion of the identity provider for the agent, about a subject linked to `userId`. */
  async function idJagOf(
    idp: FakeIdJagIssuer,
    realm: TreeWorld['realm'],
    userId: string,
    more: Readonly<Record<string, unknown>> = {}
  ): Promise<string> {
    const subject = 'directory-person-1';
    expect(
      await app.db.transaction((tx) =>
        app.repositories.userCredentials.linkIdJagSubject(
          realm.id,
          userId,
          IDP,
          subject,
          tx
        )
      )
    ).toBeDefined();
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({
      jti: `tree-${randomUUID()}`,
      iss: IDP,
      sub: subject,
      aud: realm.issuer,
      client_id: AGENT.id,
      resource: PARTNER_RESOURCE,
      scope: 'read:notes',
      iat: now,
      exp: now + 120,
      ...more,
    })
      .setProtectedHeader({
        alg: 'EdDSA',
        typ: 'oauth-id-jag+jwt',
        kid: idp.kid,
      })
      .sign(idp.privateKey);
  }

  it('issues at a refresh what the consent gave and the client still has, and refuses one with nothing left', async () => {
    await setAudience(app, [AGENT.id, API, OTHER_API]);
    const granted = await approve(app, world, AGENT);
    expect(audienceOf(granted)).toEqual([AGENT.id, API, OTHER_API]);

    // One resource is added to the client, and one is taken from it.
    await setAudience(app, [AGENT.id, LATER_API, OTHER_API]);
    const narrowed = await tokensOf(app, AGENT, refreshForm(granted));
    expect(audienceOf(narrowed)).toEqual([AGENT.id, OTHER_API]);

    await setAudience(app, [LATER_API]);
    const refused = await post(app, AGENT, refreshForm(narrowed));
    expect(refused.statusCode, refused.body).toBe(400);
    expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
    expect(await recordedReason(app)).toBe('audience_not_granted');
    expect(await refreshRowOf(app, narrowed)).toMatchObject({ revoked: false });

    // The resource is back, and so is what the consent gave.
    await setAudience(app, [API]);
    const back = await tokensOf(app, AGENT, refreshForm(narrowed));
    expect(audienceOf(back)).toBe(API);
    expect(treeOf(back)).toBe(treeOf(granted));
  });

  it('issues at a refresh no audience a token mapper adds since the consent', async () => {
    const { realm } = world;
    const agent = defined(
      await app.repositories.oauthClients.findByClientId(realm.id, AGENT.id)
    );
    const mapAudience = async (resource: string) => {
      await app.repositories.protectedResources.create(realm.id, resource, {
        scopes: [],
        anyClient: true,
        clientIds: [],
        accessTokenSigningAlg: null,
      });
      const mapper = await app.repositories.tokenMappers.create(
        realm.id,
        { oauthClientId: agent.id },
        { name: resource, definition: { type: 'audience', resource } }
      );
      expect(mapper.ok).toBe(true);
    };
    await mapAudience(OTHER_API);
    const granted = await approve(app, world, AGENT);
    expect(audienceOf(granted)).toEqual([AGENT.id, API, OTHER_API]);

    await mapAudience(LATER_API);

    const refreshed = await tokensOf(app, AGENT, refreshForm(granted));
    expect(audienceOf(refreshed)).toEqual([AGENT.id, API, OTHER_API]);
    // The next consent gives it.
    expect(audienceOf(await approve(app, world, AGENT))).toEqual(
      expect.arrayContaining([LATER_API])
    );
  });
});

describe('when AUTHORITY_TREE_ENABLED is turned off and on again (#1679, real containers)', () => {
  /** What `use` gives, on a server of its own. */
  async function during<T>(
    on: boolean,
    use: (app: FastifyInstance) => Promise<T>
  ): Promise<T> {
    const server = await boot(on);
    try {
      return await use(server.app);
    } finally {
      await server.close();
    }
  }

  it('tells the owner of no agent grant while it is off (#1688)', async () => {
    let notices: readonly AgentNotice[] | undefined;
    await during(false, async (app) => {
      await resetE2eState(app);
      const world = await createTreeWorld(app);
      notices = agentNoticesOf(app);

      expect(treeOf(await approve(app, world, AGENT))).toBeUndefined();

      const logged = await loggedConsents(app, world);
      expect(logged).toMatchObject([{ client: { client_id: AGENT.id } }]);
      expect(logged[0]).not.toHaveProperty('newAgentGrant');
    });
    // The server waits for its mail as it closes.
    expect(notices).toEqual([]);
  }, 240_000);

  it('ends the trees of before for good, and leaves an ordinary client alone', async () => {
    const before = await during(true, async (app) => {
      await resetE2eState(app);
      const world = await createTreeWorld(app);
      return {
        agent: await approve(app, world, AGENT),
        app: await approve(app, world, APP),
      };
    });
    expect(treeOf(before.agent)).toMatch(UUID);

    const whileOff = await during(false, async (app) => {
      const exchange = await post(app, AGENT, exchangeForm(before.agent));
      expect(exchange.statusCode, exchange.body).toBe(400);
      expect(exchange.json()).toMatchObject({ error: 'invalid_request' });
      expect(await recordedReason(app)).toBe(
        'subject_token_authority_tree_off'
      );

      const refresh = await post(app, AGENT, refreshForm(before.agent));
      expect(refresh.statusCode, refresh.body).toBe(400);
      expect(refresh.json()).toMatchObject({ error: 'invalid_grant' });
      expect(await recordedReason(app)).toBe('authority_tree_off');
      expect(await refreshRowOf(app, before.agent)).toMatchObject({
        revoked: true,
        revoked_reason: 'authority_tree_off',
      });

      // The exchange of an ordinary app's token starts no tree.
      const refreshed = await tokensOf(app, APP, refreshForm(before.app));
      expect(
        treeOf(await tokensOf(app, AGENT, exchangeForm(refreshed)))
      ).toBeUndefined();
      return refreshed;
    });

    await during(true, async (app) => {
      const refresh = await post(app, AGENT, refreshForm(before.agent));
      expect(refresh.statusCode, refresh.body).toBe(400);
      expect(refresh.json()).toMatchObject({ error: 'invalid_grant' });

      expect(
        treeOf(await tokensOf(app, APP, refreshForm(whileOff)))
      ).toBeUndefined();
    });
  }, 240_000);
});
