import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  askAsNode,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  credentialOf,
  denylistIsDown,
  ends,
  expectRefusal,
  nodeProof,
  type NodeRequest,
  post,
  refreshForm,
  refreshRowOf,
  registerAgentType,
  standing,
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
import { createAgentDenylistRepairJob } from './jobs/agent-denylist-repair';

/**
 * A NODE ENDS ITSELF OR A NODE BELOW IT (ADR-014 §6, ADR-015 Decisions 3, 4 and 6,
 * #1712), end to end against a real Postgres and Redis: what the program that runs a
 * tree can cut by a `jti` or the `tree_id`, that nobody above, beside or outside a
 * node is cut by it, and that no request without the node's own proof cuts anything.
 *
 * Every answer of the two routes, and every check of who asks, is in
 * `routes/agent/agent.test.ts`. What the walk marks is in
 * `authority-tree-revocation.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const NOTES = 'https://api.example.com/notes';
const SCOPES = ['openid', 'read:notes'];

const KEYS = ['root', 'rotated', 'first', 'second', 'grandchild'] as const;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** Starts its own type and `reviewer`. */
let lead: TreeClient;
let reviewer: TreeClient;
let keys: Record<(typeof KEYS)[number], DpopTestKey>;
let strangerKey: DpopTestKey;

/** A DPoP key for each name. */
const newKeys = async () =>
  Object.fromEntries(
    await Promise.all(KEYS.map(async (name) => [name, await dpopTestKey()]))
  ) as typeof keys;

beforeAll(async () => {
  const agentType = async (
    id: string,
    spawnAllowlist: readonly string[] = []
  ): Promise<TreeClient> => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    scopes: SCOPES,
    assertionKey: await clientAssertionKey(),
    spawnAllowlist,
  });
  lead = await agentType('lead', ['lead', 'reviewer']);
  reviewer = await agentType('reviewer');
  keys = await newKeys();
  strangerKey = await dpopTestKey();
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

const jtiOf = ({ claims }: BuiltToken) => String(claims['jti']);
const treeOf = ({ claims }: BuiltToken) => String(claims['tree_id']);
const tokenPath = (jti: string) => `/agent/v1-rc.0/tokens/${jti}/revoke`;
const treePath = (treeId: string) => `/agent/v1-rc.0/sessions/${treeId}/revoke`;

describe('with AUTHORITY_TREE_ENABLED=true (#1712, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await bootAuthServer({
      ...baseEnvironment(infra, jwt),
      ...TREE_SETTINGS,
      AUTHORITY_TREE_ENABLED: 'true',
    });
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
    for (const type of [lead, reviewer])
      await registerAgentType(app, world, type, [lead.id, reviewer.id, NOTES]);
  });

  /** A root, two children of its type, and a child of the first one that is of another. */
  const family = (under = keys) =>
    buildTree(app, world, {
      root: { client: lead, key: under.root },
      first: { from: 'root', key: under.first },
      second: { from: 'root', key: under.second },
      grandchild: { from: 'first', client: reviewer, key: under.grandchild },
    });
  const WHOLE = {
    active: ['root', 'first', 'second', 'grandchild'],
    denied: [],
  };

  /** Hold an answer to the empty 200 that says nothing. */
  function expectSilence(response: LightMyRequestResponse): void {
    expect(response.statusCode, response.body).toBe(200);
    expect(response.body).toBe('');
  }

  /** Whom each revocation that was recorded names. */
  async function named(): Promise<unknown[]> {
    const { rows } = await app.dbPool.query<{ subject_id: string | null }>(
      `SELECT subject_id FROM events
        WHERE type = 'urn:qauth:event:token.revoked:v1-rc.0' ORDER BY seq`
    );
    return rows.map(({ subject_id }) => subject_id);
  }

  type Member = keyof Awaited<ReturnType<typeof family>>;

  it.each<[Member, Member, Member[]]>([
    ['root', 'first', ['first', 'grandchild']],
    ['root', 'grandchild', ['grandchild']],
    ['first', 'first', ['first', 'grandchild']],
    ['first', 'grandchild', ['grandchild']],
    ['grandchild', 'grandchild', ['grandchild']],
  ])(
    'lets the %s end the %s with everything below it, and leaves the rest',
    async (by, name, ended) => {
      const tree = await family();

      expectSilence(
        await askAsNode(app, tree[by], tokenPath(jtiOf(tree[name])))
      );

      expect(await standing(app, tree)).toEqual({
        active: WHOLE.active.filter((one) => !ended.includes(one as Member)),
        denied: ended,
      });
      expect(await ends(app)).toMatchObject([
        {
          node_id: tree[name].row?.nodeId,
          jti: jtiOf(tree[name]),
          whole_tree: false,
          ended_by: `node:${tree[by].row?.nodeId}`,
          reason: 'node_revocation',
        },
      ]);
      expect(await named()).toEqual([world.userId]);
    }
  );

  it('answers a child that names its parent, its sibling or its tree 200, and changes nothing', async () => {
    const tree = await family();
    const other = await family(await newKeys());

    for (const path of [
      tokenPath(jtiOf(tree.root)),
      tokenPath(jtiOf(tree.second)),
      treePath(treeOf(tree.root)),
      tokenPath(randomUUID()),
      tokenPath('not-a-uuid'),
      // The same place in another tree of the same type and person.
      tokenPath(jtiOf(other.first)),
      tokenPath(jtiOf(other.grandchild)),
      treePath(treeOf(other.root)),
    ])
      expectSilence(await askAsNode(app, tree.first, path));
    // Nor does the root of the one tree reach into the other.
    for (const path of [
      tokenPath(jtiOf(other.root)),
      tokenPath(jtiOf(other.first)),
      treePath(treeOf(other.root)),
    ])
      expectSilence(await askAsNode(app, tree.root, path));

    expect(await standing(app, tree)).toEqual(WHOLE);
    expect(await standing(app, other)).toEqual(WHOLE);
    expect(await ends(app)).toEqual([]);
    expect(new Set(await named())).toEqual(new Set([null]));
  });

  it.each(['its tree_id', 'root', 'refreshed', 'narrowed'] as const)(
    'ends the tree when its root names it by %s, and the next refresh is invalid_grant',
    async (name) => {
      const tree = await buildTree(app, world, {
        root: { client: lead, key: keys.root },
        // The root's node goes on under another key (#1759).
        refreshed: { from: 'root', by: 'refresh', key: keys.rotated },
        narrowed: { from: 'refreshed', key: keys.rotated },
        child: { from: 'refreshed', key: keys.first },
      });

      expectSilence(
        await askAsNode(
          app,
          tree.refreshed,
          name === 'its tree_id'
            ? treePath(treeOf(tree.root))
            : tokenPath(jtiOf(tree[name]))
        )
      );

      expect(await standing(app, tree)).toEqual({
        active: [],
        denied: ['root', 'refreshed', 'narrowed', 'child'],
      });
      expectRefusal(
        await post(app, lead, refreshForm(tree.refreshed), {
          key: keys.rotated,
        }),
        400,
        'invalid_grant'
      );
      expect(await refreshRowOf(app, tree.refreshed)).toMatchObject({
        revoked: true,
        revoked_reason: 'node_revocation',
      });
      expect(await ends(app)).toMatchObject([
        {
          node_id: name === 'its tree_id' ? null : tree.root.row?.nodeId,
          jti: name === 'its tree_id' ? null : jtiOf(tree[name]),
          whole_tree: true,
        },
      ]);
    }
  );

  it.each<
    [string, string, (node: BuiltToken, path: string) => Promise<NodeRequest>]
  >([
    [
      'a proof under another key',
      'invalid_access_token',
      async (node, path) => ({
        headers: { dpop: await nodeProof({ ...node, key: strangerKey }, path) },
      }),
    ],
    [
      'a proof for another path',
      'invalid_dpop_proof',
      async (node) => ({
        headers: { dpop: await nodeProof(node, tokenPath(randomUUID())) },
      }),
    ],
    [
      'a proof without ath',
      'invalid_dpop_proof',
      async (node, path) => ({
        headers: { dpop: await nodeProof(node, path, { ath: undefined }) },
      }),
    ],
    [
      'no proof',
      'invalid_dpop_proof',
      async () => ({ headers: { dpop: undefined } }),
    ],
    [
      'its token sent as Bearer',
      'invalid_access_token',
      async ({ access_token }) => ({
        headers: { authorization: `Bearer ${access_token}` },
      }),
    ],
    [
      'a client secret',
      'invalid_client',
      async () => ({ form: { client_id: lead.id, client_secret: 'secret' } }),
    ],
    [
      'an assertion of another type',
      'invalid_access_token',
      async () => ({ form: { ...(await credentialOf(reviewer)) } }),
    ],
  ])('refuses %s with 401, and ends nothing', async (_, code, change) => {
    const tree = await family();
    const path = tokenPath(jtiOf(tree.grandchild));

    const refused = await askAsNode(
      app,
      tree.first,
      path,
      await change(tree.first, path)
    );

    expect(refused.statusCode, refused.body).toBe(401);
    expect(refused.json()).toMatchObject({ code });
    expect(await standing(app, tree)).toEqual(WHOLE);
    expect(await ends(app)).toEqual([]);
  });

  it('refuses a proof that is sent again, with 401', async () => {
    const tree = await family();
    const nowhere = tokenPath(randomUUID());
    const dpop = await nodeProof(tree.first, nowhere);
    expectSilence(
      await askAsNode(app, tree.first, nowhere, { headers: { dpop } })
    );

    const again = await askAsNode(app, tree.first, nowhere, {
      headers: { dpop },
    });

    expect(again.statusCode, again.body).toBe(401);
    expect(again.json()).toMatchObject({ code: 'invalid_dpop_proof' });
  });

  it('refuses the token of a node that has ended with 401, by the ledger alone', async () => {
    const tree = await family();
    denylistIsDown(app);
    const unavailable = await askAsNode(
      app,
      tree.root,
      tokenPath(jtiOf(tree.first))
    );
    expect(unavailable.statusCode, unavailable.body).toBe(503);

    const refused = await askAsNode(
      app,
      tree.first,
      tokenPath(jtiOf(tree.first))
    );

    expect(refused.statusCode, refused.body).toBe(401);
    expect(refused.json()).toMatchObject({ code: 'invalid_access_token' });
    expect(await ends(app)).toHaveLength(1);
  });

  it("refuses the person's own account API token with 401, as Bearer and bound to a key", async () => {
    const tree = await family();
    const path = tokenPath(jtiOf(tree.first));
    const claims = {
      sub: world.userId,
      clientId: 'account-console',
      aud: 'urn:qauth:aud:account:v1-rc.1',
      scope: 'qauth:account:read qauth:account:write',
    };
    const bearer = await signTestAccessToken(app, world.realm, claims);
    const bound = await signTestAccessToken(app, world.realm, {
      ...claims,
      cnf: { jkt: keys.root.thumbprint },
    });

    for (const refused of [
      await askAsNode(app, tree.root, path, {
        headers: { authorization: `Bearer ${bearer}`, dpop: undefined },
      }),
      await askAsNode(app, { ...tree.root, access_token: bound }, path),
    ]) {
      expect(refused.statusCode, refused.body).toBe(401);
      expect(refused.json()).toMatchObject({ code: 'invalid_access_token' });
    }
    expect(await standing(app, tree)).toEqual(WHOLE);
    expect(await ends(app)).toEqual([]);
  });

  it('answers 503 with Retry-After while Redis takes no entry of the denylist, and the job fills it once Redis is back', async () => {
    const tree = await family();
    const redisIsBack = denylistIsDown(app);

    const unavailable = await askAsNode(
      app,
      tree.root,
      tokenPath(jtiOf(tree.first))
    );

    expect(unavailable.statusCode, unavailable.body).toBe(503);
    expect(unavailable.headers['retry-after']).toBe('5');
    expect(await standing(app, tree)).toEqual({
      active: ['root', 'second'],
      denied: [],
    });

    redisIsBack();
    await createAgentDenylistRepairJob(app).run({
      signal: new AbortController().signal,
      now: () => Date.now(),
      log: app.log,
    });
    expect((await standing(app, tree)).denied).toEqual(['first', 'grandchild']);
  });

  /** The minute is over: its counts have expired. */
  async function nextMinute(): Promise<void> {
    await app.redis.del(...(await app.redis.keys('fastify-rate-limit-*')));
  }

  it.each<[string, number, (node: BuiltToken, call: number) => NodeRequest]>([
    // Without a client: the count of the address is made before anything is read.
    ['an address', 60, () => ({ form: {} })],
    ['the nodes of a client in a tree', 30, () => ({})],
  ])(
    'answers a call past the limit of %s 429 and ends nothing, and the same call in the next minute ends the node',
    async (_, limit, request) => {
      const tree = await family();
      const nowhere = tokenPath(randomUUID());
      const before = await Promise.all(
        Array.from({ length: limit }, (_call, call) =>
          askAsNode(app, tree.root, nowhere, request(tree.root, call))
        )
      );
      for (const { statusCode } of before)
        expect([200, 401]).toContain(statusCode);
      const path = tokenPath(jtiOf(tree.first));

      const over = await askAsNode(app, tree.root, path);

      expect(over.statusCode, over.body).toBe(429);
      const wait = Number(over.headers['retry-after']);
      expect(wait).toBeGreaterThan(0);
      expect(wait).toBeLessThanOrEqual(60);
      expect(await standing(app, tree)).toEqual(WHOLE);
      expect(await ends(app)).toEqual([]);

      await nextMinute();
      expectSilence(await askAsNode(app, tree.root, path));
      expect((await standing(app, tree)).denied).toEqual([
        'first',
        'grandchild',
      ]);
    }
  );
});
