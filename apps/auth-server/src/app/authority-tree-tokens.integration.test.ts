import { createHash, randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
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

import {
  AGENT,
  API,
  APP,
  approve,
  createTreeWorld,
  exchangeForm,
  idJagForm,
  ledgerKinds,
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

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;

beforeAll(async () => {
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
  egressGet.mockReset();
});

/** A server on the suite's database, with the switch on or off. */
function boot(on: boolean): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });
}

describe('with AUTHORITY_TREE_ENABLED=true (#1679, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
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
    userId: string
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
