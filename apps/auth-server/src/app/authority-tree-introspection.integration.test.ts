import { randomBytes } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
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
  AGENT,
  AIDE,
  API,
  APP,
  askAsNode,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  credentialOf,
  denylistIsDown,
  nodeProof,
  type NodeRequest,
  post,
  registerAgentType,
  setAudience,
  TREE_SETTINGS,
  type TreeClient,
  type TreeWorld,
} from '../testing/authority-trees';
import { clientAssertionKey } from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { REDIS_KEYS } from './constants/redis-keys';

/**
 * WHAT INTROSPECTION SAYS OF A TOKEN OF AN AUTHORITY TREE (ADR-014 §2 and §6,
 * #1690), end to end against a real Postgres and Redis: the tree and the node it
 * belongs to, the tokens it comes from and its actors, for a caller that may
 * introspect it; and `{ "active": false }` once its row in the ledger is revoked
 * or gone. And what it says to a node of the tree alone (#1724): the key and the
 * scope of each token above.
 *
 * That every other answer stays as it was is in
 * `authority-tree-off.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const INACTIVE = '{"active":false}';

/** The members an introspection has for a token of a tree alone. */
const TREE_MEMBERS = ['jti', 'tree_id', 'token_use', 'act', 'qauth_delegation'];

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [...Object.keys(TREE_SETTINGS), 'AUTHORITY_TREE_ENABLED'])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** A server on the suite's database, with the switch on or off. */
function boot(on: boolean): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...TREE_SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });
}

/** The body `caller` is answered about `token`: unless it says otherwise, the token's own client. */
async function introspect(
  app: FastifyInstance,
  token: BuiltToken,
  caller: TreeClient = token.client
): Promise<string> {
  const response = await post(
    app,
    caller,
    { token: token.access_token },
    { url: '/oauth/introspect' }
  );
  expect(response.statusCode, response.body).toBe(200);
  return response.body;
}

/** {@link introspect}, for a token that is active. */
async function introspected(
  ...args: Parameters<typeof introspect>
): Promise<Record<string, unknown>> {
  const answer = JSON.parse(await introspect(...args)) as Record<
    string,
    unknown
  >;
  expect(answer).toMatchObject({ active: true });
  return answer;
}

/** What `node` is answered about `token`, which it asks about with a proof of its own. */
const introspectAsNode = async (
  app: FastifyInstance,
  node: BuiltToken,
  token: BuiltToken,
  headers?: NodeRequest['headers']
): Promise<LightMyRequestResponse> =>
  askAsNode(app, node, '/oauth/introspect', {
    form: { token: token.access_token, ...(await credentialOf(node.client)) },
    headers,
  });

/** The entry of `chain` for a token above another. */
const inChain = ({ claims }: BuiltToken) => ({
  jti: claims['jti'],
  client_id: claims['client_id'],
  issued_at: claims['iat'],
});

/** As {@link inChain}, for a node of the tree (#1724). */
const inChainOfNode = (token: BuiltToken) => ({
  ...inChain(token),
  jkt: defined(token.key).thumbprint,
  scope: token.claims['scope'],
});

/** What an active token's answer repeats of its own claims. */
const ownClaims = ({ claims }: BuiltToken) => ({
  jti: claims['jti'],
  tree_id: claims['tree_id'],
  token_use: 'access',
  // No member at all for a token without one: an expected `undefined` would ask
  // for the member.
  ...('act' in claims ? { act: claims['act'] } : {}),
});

describe('with AUTHORITY_TREE_ENABLED=true (#1690, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;
  let key: DpopTestKey;
  let otherKey: DpopTestKey;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
    key = await dpopTestKey();
    otherKey = await dpopTestKey();
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
  });

  /** Why the server refused each introspection so far, as it recorded them. */
  async function recordedRefusals(): Promise<(string | null)[]> {
    const { rows } = await app.dbPool.query<{ reason: string | null }>(
      `SELECT data->>'reason' AS reason FROM events
        WHERE type = 'urn:qauth:event:token.introspection_failed:v1-rc.0' ORDER BY seq`
    );
    return rows.map(({ reason }) => reason);
  }

  /** Change the row of a token in the ledger. */
  async function changeRow(
    { claims }: BuiltToken,
    change: 'SET revoked_at = $2' | 'SET instance_jkt = $2',
    value: unknown
  ): Promise<void> {
    const { rowCount } = await app.dbPool.query(
      `UPDATE agent_token_ledger ${change} WHERE jti = $1`,
      [claims['jti'], value]
    );
    expect(rowCount).toBe(1);
  }

  it('answers a root token with its tree, at depth 0 and with nothing above it', async () => {
    const { root } = await buildTree(app, world, { root: {} });

    // The agent itself, and a resource server the token is for.
    for (const caller of [AGENT, APP]) {
      const answer = await introspected(app, root, caller);
      expect(answer).toEqual(expect.objectContaining(ownClaims(root)));
      expect('act' in answer).toBe('act' in root.claims);
      expect(answer['qauth_delegation']).toEqual({
        node_id: root.row?.nodeId,
        depth: 0,
        revoked: false,
        chain: [],
      });
    }
  });

  it('answers a token two exchanges below the root with both tokens above it, root first', async () => {
    await setAudience(app, [AGENT.id, AIDE.id, API]);
    const { root, child, grandchild } = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
      grandchild: { from: 'child', client: AIDE },
    });

    const answer = await introspected(app, grandchild);

    expect(grandchild.claims).toHaveProperty('act');
    expect(answer).toMatchObject(ownClaims(grandchild));
    expect(answer['act']).toEqual(grandchild.claims['act']);
    expect(answer['qauth_delegation']).toEqual({
      node_id: grandchild.row?.nodeId,
      parent_jti: child.claims['jti'],
      depth: 2,
      revoked: false,
      chain: [inChain(root), inChain(child)],
    });
  });

  it("starts the chain of a refreshed root's child at the refresh", async () => {
    const { refreshed, child, narrowed } = await buildTree(app, world, {
      root: {},
      refreshed: { from: 'root', by: 'refresh' },
      child: { from: 'refreshed', key },
      narrowed: { from: 'child', key },
    });

    expect((await introspected(app, refreshed))['qauth_delegation']).toEqual({
      node_id: refreshed.row?.nodeId,
      depth: 0,
      revoked: false,
      chain: [],
    });
    // One entry for each token, a narrowed one's parent in its own node too.
    expect((await introspected(app, narrowed))['qauth_delegation']).toEqual({
      node_id: child.row?.nodeId,
      parent_jti: child.claims['jti'],
      depth: 1,
      revoked: false,
      chain: [inChain(refreshed), inChain(child)],
    });
  });

  it("names no node's key but the one the token itself is bound to", async () => {
    const tree = await buildTree(app, world, {
      root: {},
      child: { from: 'root', key },
      narrowed: { from: 'child', key },
      other: { from: 'root', key: otherKey },
    });
    // A key for each row, so that one above a token is never the token's own.
    const keys = [key.thumbprint, otherKey.thumbprint];
    for (const token of Object.values(tree)) {
      const planted = randomBytes(32).toString('base64url');
      await changeRow(token, 'SET instance_jkt = $2', planted);
      keys.push(planted);
    }

    for (const token of Object.values(tree)) {
      const body = await introspect(app, token, APP);
      const own = (token.claims['cnf'] as { jkt: string } | undefined)?.jkt;
      expect(JSON.parse(body)).toMatchObject({
        active: true,
        ...(own === undefined ? {} : { cnf: { jkt: own } }),
      });
      for (const jkt of keys)
        expect(body.split(jkt).length - 1, jkt).toBe(jkt === own ? 1 : 0);
    }
  });

  it('answers a token inactive once its row is revoked, with nothing in Redis', async () => {
    const { root, child } = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });
    await introspected(app, child);

    denylistIsDown(app);
    await changeRow(child, 'SET revoked_at = $2', Date.now());

    expect(
      await app.redis.exists(
        REDIS_KEYS.REVOKED_ACCESS_TOKEN(String(child.claims['jti']))
      )
    ).toBe(0);
    expect(await introspect(app, child)).toBe(INACTIVE);
    expect(await recordedRefusals()).toEqual(['authority_tree_token_revoked']);
    await introspected(app, root);
  });

  it('answers a token inactive when the ledger has no row of it', async () => {
    const { child } = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });
    await app.dbPool.query('DELETE FROM agent_token_ledger WHERE jti = $1', [
      child.claims['jti'],
    ]);

    expect(await introspect(app, child)).toBe(INACTIVE);
    expect(await recordedRefusals()).toEqual(['authority_tree_token_unknown']);
  });

  it('answers a caller that may not introspect the token as before, and reads no ledger for it', async () => {
    // For a resource that is not the app's.
    await setAudience(app, [AGENT.id, 'https://api.example.com/tasks']);
    const { root } = await buildTree(app, world, { root: {} });
    denylistIsDown(app);
    await changeRow(root, 'SET revoked_at = $2', Date.now());
    const findPath = vi.spyOn(app.repositories.agentTokenLedger, 'findPath');
    try {
      expect(await introspect(app, root, APP)).toBe(INACTIVE);
      expect(findPath).not.toHaveBeenCalled();
      expect(await recordedRefusals()).toEqual(['client_not_authorized']);

      // Its own client is told by the ledger.
      expect(await introspect(app, root)).toBe(INACTIVE);
      expect(findPath).toHaveBeenCalledTimes(1);
    } finally {
      findPath.mockRestore();
    }
  });

  describe('asked by a node (#1724)', () => {
    /** Starts its own type and `reviewer`. */
    let lead: TreeClient;
    let reviewer: TreeClient;

    beforeAll(async () => {
      const agentType = async (
        id: string,
        spawnAllowlist: readonly string[] = []
      ): Promise<TreeClient> => ({
        id,
        redirectUri: `https://${id}.example.com/callback`,
        scopes: ['openid', 'read:notes'],
        assertionKey: await clientAssertionKey(),
        spawnAllowlist,
      });
      lead = await agentType('lead', ['lead', 'reviewer']);
      reviewer = await agentType('reviewer');
    });

    beforeEach(async () => {
      // The `aud` of a token of `lead` is the API and both types, and that of one of
      // `reviewer` the API and `reviewer`. So `lead` may ask about both, and `reviewer`
      // about its own alone.
      await registerAgentType(app, world, lead, [reviewer.id, API]);
      await registerAgentType(app, world, reviewer, [API]);
    });

    /** A root, two children of its type with fewer scopes, and a child of the first that is of another. */
    const family = async () =>
      buildTree(app, world, {
        root: { client: lead, key: await dpopTestKey() },
        first: {
          from: 'root',
          key: await dpopTestKey(),
          form: { scope: 'read:notes' },
        },
        second: {
          from: 'root',
          key: await dpopTestKey(),
          form: { scope: 'read:notes' },
        },
        grandchild: {
          from: 'first',
          client: reviewer,
          key: await dpopTestKey(),
        },
      });

    /** The chain of an answer about an active token. */
    const chainOf = (response: LightMyRequestResponse): unknown => {
      expect(response.statusCode, response.body).toBe(200);
      const answer = response.json<{
        active: boolean;
        qauth_delegation: { chain: unknown };
      }>();
      expect(answer.active).toBe(true);
      return answer.qauth_delegation.chain;
    };

    it('tells it the key and the scope of each token above its own', async () => {
      const { root, first, grandchild } = await family();

      expect(
        chainOf(await introspectAsNode(app, grandchild, grandchild))
      ).toEqual([inChainOfNode(root), inChainOfNode(first)]);
      expect(root.claims['scope']).toBe('openid read:notes');
      expect(first.claims['scope']).toBe('read:notes');
    });

    it('tells it those of the tokens above another token of its tree, when its type may introspect that one', async () => {
      const { root, first, second, grandchild } = await family();

      expect(chainOf(await introspectAsNode(app, second, first))).toEqual([
        inChainOfNode(root),
      ]);
      // One of another type, whose `aud` its own type is authoritative for.
      expect(chainOf(await introspectAsNode(app, second, grandchild))).toEqual([
        inChainOfNode(root),
        inChainOfNode(first),
      ]);
      // One whose `aud` its type is not authoritative for stays inactive.
      const other = await introspectAsNode(app, grandchild, first);
      expect(other.statusCode).toBe(200);
      expect(other.body).toBe(INACTIVE);
    });

    it('tells a node of another tree of the same type and person neither', async () => {
      const { root, first } = await family();
      const other = await family();
      expect(other.first.claims['sub']).toBe(first.claims['sub']);
      expect(other.first.claims['tree_id']).not.toBe(first.claims['tree_id']);

      for (const node of [other.root, other.first])
        expect(chainOf(await introspectAsNode(app, node, first))).toEqual([
          inChain(root),
        ]);
    });

    it('tells a client of the same type that shows no token of its own neither', async () => {
      const { root, first } = await family();

      expect(
        chainOf(
          await post(
            app,
            lead,
            { token: first.access_token },
            { url: '/oauth/introspect' }
          )
        )
      ).toEqual([inChain(root)]);
    });

    it.each<
      [string, string | null, (node: BuiltToken) => Promise<NodeRequest>]
    >([
      [
        'whose row is revoked',
        'authority_tree_token_revoked',
        async (node) => {
          denylistIsDown(app);
          await changeRow(node, 'SET revoked_at = $2', Date.now());
          return {};
        },
      ],
      [
        'the ledger has no row of',
        'authority_tree_token_unknown',
        async ({ claims }) => {
          await app.dbPool.query(
            'DELETE FROM agent_token_ledger WHERE jti = $1',
            [claims['jti']]
          );
          return {};
        },
      ],
      [
        'with a proof under another key',
        'dpop_key_mismatch',
        async (node) => ({
          headers: {
            dpop: await nodeProof(
              { ...node, key: otherKey },
              '/oauth/introspect'
            ),
          },
        }),
      ],
      [
        'without a proof',
        'dpop_missing_proof',
        async () => ({ headers: { dpop: undefined } }),
      ],
      [
        'as Bearer',
        null,
        async ({ access_token }) => ({
          headers: { authorization: `Bearer ${access_token}` },
        }),
      ],
      [
        'nowhere, and a proof alone',
        null,
        async () => ({ headers: { authorization: undefined } }),
      ],
    ])(
      'refuses a node that shows a token %s, and says nothing of the token it asks about',
      async (_, reason, change) => {
        const { first, second } = await family();
        const { headers } = await change(first);

        const refused = await introspectAsNode(app, first, second, headers);

        expect(refused.statusCode, refused.body).toBe(401);
        // The scheme a node's token takes, whatever the request used.
        expect(refused.headers['www-authenticate']).toMatch(/^DPoP /);
        expect(
          Object.keys(refused.json<object>()).filter(
            (member) => !['error', 'error_description'].includes(member)
          )
        ).toEqual([]);
        for (const claim of ['jti', 'tree_id', 'sub'])
          expect(refused.body).not.toContain(String(second.claims[claim]));
        expect(await recordedRefusals()).toEqual([reason]);
      }
    );
  });
});

describe('with AUTHORITY_TREE_ENABLED turned off again (#1690, real containers)', () => {
  it('answers a token of a tree by the token alone', async () => {
    const before = await boot(true);
    let root: BuiltToken;
    try {
      await resetE2eState(before.app);
      const world = await createTreeWorld(before.app);
      ({ root } = await buildTree(before.app, world, { root: {} }));
    } finally {
      await before.close();
    }
    expect(root.claims).toHaveProperty('tree_id');

    const after = await boot(false);
    try {
      const { app } = after;
      await app.dbPool.query('DELETE FROM agent_token_ledger');
      const answer = await introspected(app, root);
      for (const member of TREE_MEMBERS)
        expect(answer).not.toHaveProperty(member);
      // Nor does it read what a node would prove itself with (#1724).
      const asNode = await introspectAsNode(
        app,
        { ...root, key: await dpopTestKey() },
        root
      );
      expect(asNode.statusCode, asNode.body).toBe(200);
      expect(asNode.json()).toEqual(answer);
    } finally {
      await after.close();
    }
  }, 240_000);
});
