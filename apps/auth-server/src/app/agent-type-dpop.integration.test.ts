import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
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
  dpopProof,
  type DpopTestKey,
  dpopTestKey,
} from '../testing/admin-dpop';
import {
  AGENT,
  approve,
  buildTree,
  codeForm,
  createTreeWorld,
  credentialOf,
  exchangeForm,
  ledgerKinds,
  post,
  recordedReason,
  refreshForm,
  registerAgentType,
  tokensOf,
  TREE_SETTINGS,
  type TreeClient,
  type TreeWorld,
} from '../testing/authority-trees';
import { clientAssertionKey } from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  REQUIRED_TEST_ENVIRONMENT,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE KEY AN AGENT TYPE'S TOKENS ARE BOUND TO (ADR-014 §3, ADR-015 Decision 5,
 * #1691), end to end against a real Postgres and Redis. With
 * `AUTHORITY_TREE_ENABLED` on, each token request of an agent type carries a DPoP
 * proof with a nonce, whatever its row says, and its tokens are bound to that key.
 * The one exception is a token it narrows to a single resource that
 * `AGENT_BEARER_LEAF_RESOURCES` lists.
 *
 * How an agent type is stored is in `agent-types.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** The resource that takes only `Bearer`. */
const LISTED = 'https://mcp.example.com/notes';
const OTHER = 'https://api.example.com/tasks';
const TOKEN_URL = `${REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER']}/oauth/token`;
const SETTINGS: Readonly<Record<string, string>> = {
  ...TREE_SETTINGS,
  AGENT_BEARER_LEAF_RESOURCES: LISTED,
};

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** The agent type most tests are about, and a second one that may exchange its tokens. */
let worker: TreeClient;
let reviewer: TreeClient;
let key: DpopTestKey;
let otherKey: DpopTestKey;

beforeAll(async () => {
  const agentType = async (id: string): Promise<TreeClient> => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    scopes: ['openid', 'read:notes'],
    assertionKey: await clientAssertionKey(),
  });
  worker = await agentType('tree-worker');
  reviewer = await agentType('tree-reviewer');
  key = await dpopTestKey();
  otherKey = await dpopTestKey();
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
function boot(on: boolean): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });
}

/** The person and the clients, in an emptied database. */
async function reset(app: FastifyInstance): Promise<TreeWorld> {
  await resetE2eState(app);
  const world = await createTreeWorld(app);
  const audience = [worker.id, reviewer.id, LISTED, OTHER];
  for (const client of [worker, reviewer])
    await registerAgentType(app, world, client, audience);
  return world;
}

/** Hold an answer to a refusal, which carries no token. */
function expectRefusal(
  response: LightMyRequestResponse,
  status: number,
  error: string
): void {
  expect(response.statusCode, response.body).toBe(status);
  const body = response.json<Record<string, unknown>>();
  expect(body).toMatchObject({ error });
  for (const member of ['access_token', 'refresh_token', 'id_token'])
    expect(body).not.toHaveProperty(member);
}

/** The `cnf` of an access token. */
const keyOf = (token: string) => decodeJwtClaims(token)['cnf'];

describe('with AUTHORITY_TREE_ENABLED=true (#1691, real containers)', () => {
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
    world = await reset(app);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('refuses each grant without a proof though the row says false, and binds the token of each with one', async () => {
    const root = await approve(app, world, worker, { key });
    expect(root.token_type).toBe('DPoP');
    expect(keyOf(root.access_token)).toEqual({ jkt: key.thumbprint });

    for (const form of [
      await codeForm(app, world, worker),
      refreshForm(root),
      exchangeForm(root),
    ]) {
      expectRefusal(await post(app, worker, form), 400, 'invalid_dpop_proof');
      expect(await recordedReason(app)).toBe('dpop_missing_proof');

      // It spent nothing: the same grant goes through with a proof.
      const tokens = await tokensOf(app, worker, form, { key });
      expect(tokens.token_type, form['grant_type']).toBe('DPoP');
      expect(keyOf(tokens.access_token)).toEqual({ jkt: key.thumbprint });
    }
  });

  it('asks for a nonce, and takes it in a new proof with a new client assertion, not with the same one', async () => {
    const form = await codeForm(app, world, worker);
    const redeem = async (
      credential: Readonly<Record<string, string>>,
      nonce?: string
    ) =>
      app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          dpop: await dpopProof(key, {
            method: 'POST',
            url: TOKEN_URL,
            claims: { nonce },
          }),
        },
        payload: new URLSearchParams({ ...form, ...credential }).toString(),
      });
    const used = await credentialOf(worker);

    const asked = await redeem(used);
    expectRefusal(asked, 400, 'use_dpop_nonce');
    const nonce = String(asked.headers['dpop-nonce']);
    expect(nonce).toMatch(/^[A-Za-z0-9_-]{43}$/);

    expectRefusal(await redeem(used, nonce), 401, 'invalid_client');

    const redeemed = await redeem(await credentialOf(worker), nonce);
    expect(redeemed.statusCode, redeemed.body).toBe(200);
    expect(redeemed.json()).toMatchObject({ token_type: 'DPoP' });
    expect(redeemed.headers['dpop-nonce']).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('answers a correct request 503 with Retry-After while the store of used proofs fails, and spends nothing', async () => {
    const form = await codeForm(app, world, worker);
    const { redis } = app;
    const set = redis.set.bind(redis) as (
      ...args: unknown[]
    ) => Promise<unknown>;
    const failing = vi.spyOn(redis, 'set').mockImplementation((async (
      ...args: unknown[]
    ) => {
      if (String(args[0]).startsWith('dpop-jti:'))
        throw new Error('Connection is closed.');
      return set(...args);
    }) as never);

    const unavailable = await post(app, worker, form, { key });
    expectRefusal(unavailable, 503, 'temporarily_unavailable');
    expect(unavailable.headers['retry-after']).toMatch(/^[1-9][0-9]*$/);
    expect(await recordedReason(app)).toBe('dpop_replay_store_unavailable');

    failing.mockRestore();
    await tokensOf(app, worker, form, { key });
  });

  it('gives a narrow to the one listed resource as Bearer without cnf, and its row the key and the node of the parent', async () => {
    const { root, leaf } = await buildTree(app, world, {
      root: { client: worker, key },
      leaf: { from: 'root', key, form: { resource: LISTED } },
    });

    expect(leaf.token_type).toBe('Bearer');
    expect(leaf.claims).toMatchObject({
      aud: LISTED,
      tree_id: root.claims['tree_id'],
    });
    expect(leaf.claims).not.toHaveProperty('cnf');
    expect(leaf.row).toMatchObject({
      kind: 'narrow',
      instanceJkt: key.thumbprint,
      nodeId: root.row?.nodeId,
      parentJti: root.claims['jti'],
      parentNodeId: root.row?.nodeId,
      depth: 0,
      aud: [LISTED],
    });
  });

  it.each([
    [
      'the listed resource and one more audience',
      { resource: LISTED, audience: OTHER },
      () => worker,
    ],
    ['a resource that is not listed', { resource: OTHER }, () => worker],
    [
      'the listed resource, by another client',
      { resource: LISTED },
      () => reviewer,
    ],
  ])(
    'keeps a token for %s bound to the key',
    async (_what, form: Readonly<Record<string, string>>, by) => {
      const { token } = await buildTree(app, world, {
        root: { client: worker, key },
        token: { from: 'root', client: by(), key, form },
      });

      expect(token.token_type).toBe('DPoP');
      expect(token.claims['cnf']).toEqual({ jkt: key.thumbprint });
      expect([token.claims['aud']].flat().sort()).toEqual(
        Object.values(form).sort()
      );
    }
  );

  it('exchanges a bearer leaf for nothing: it is not for the agent', async () => {
    const { leaf } = await buildTree(app, world, {
      root: { client: worker, key },
      leaf: { from: 'root', key, form: { resource: LISTED } },
    });

    expectRefusal(
      await post(app, worker, exchangeForm(leaf), { key }),
      400,
      'invalid_request'
    );
    expect(await recordedReason(app)).toBe('subject_token_audience_mismatch');
    expect(await ledgerKinds(app)).toEqual(['narrow', 'root']);
  });

  it('answers the introspection of a bearer leaf as Bearer, without the key and with its place in the tree', async () => {
    const { root, leaf } = await buildTree(app, world, {
      root: { client: worker, key },
      leaf: { from: 'root', key, form: { resource: LISTED } },
    });

    const response = await post(
      app,
      worker,
      { token: leaf.access_token },
      { url: '/oauth/introspect' }
    );

    expect(response.statusCode, response.body).toBe(200);
    const answer = response.json<Record<string, unknown>>();
    expect(answer).toMatchObject({
      active: true,
      token_type: 'Bearer',
      tree_id: root.claims['tree_id'],
      qauth_delegation: {
        node_id: root.row?.nodeId,
        parent_jti: root.claims['jti'],
        depth: 0,
        revoked: false,
        chain: [{ jti: root.claims['jti'], client_id: worker.id }],
      },
    });
    expect(answer).not.toHaveProperty('cnf');
    expect(response.body).not.toContain(key.thumbprint);
  });

  // ADR-015 Decision 5: until an exchange can name a child's key.
  it('refuses a bound subject token under another key and without a proof, and writes no row for either', async () => {
    const { root } = await buildTree(app, world, {
      root: { client: worker, key },
    });

    expectRefusal(
      await post(app, worker, exchangeForm(root), { key: otherKey }),
      400,
      'invalid_request'
    );
    expect(await recordedReason(app)).toBe('subject_token_key_mismatch');
    expectRefusal(
      await post(app, worker, exchangeForm(root)),
      400,
      'invalid_dpop_proof'
    );
    expect(await ledgerKinds(app)).toEqual(['root']);
  });

  it('gives an agent client without a mode a bearer token when it sends no proof', async () => {
    const root = await approve(app, world, AGENT);
    for (const tokens of [
      root,
      await tokensOf(app, AGENT, refreshForm(root)),
      await tokensOf(app, AGENT, exchangeForm(root)),
    ]) {
      expect(tokens.token_type).toBe('Bearer');
      expect(keyOf(tokens.access_token)).toBeUndefined();
    }
  });
});

describe('with AUTHORITY_TREE_ENABLED=false (#1691, real containers)', () => {
  it('asks an agent type for no proof, and binds a token for the listed resource to the key it does prove', async () => {
    const server = await boot(false);
    const { app } = server;
    try {
      const world = await reset(app);
      const without = await approve(app, world, worker);
      expect(without.token_type).toBe('Bearer');

      const { leaf } = await buildTree(app, world, {
        root: { client: worker, key },
        leaf: { from: 'root', key, form: { resource: LISTED } },
      });
      expect(leaf.token_type).toBe('DPoP');
      expect(leaf.claims).toMatchObject({
        aud: LISTED,
        cnf: { jkt: key.thumbprint },
      });
    } finally {
      await server.close();
    }
  }, 240_000);
});
