import { randomUUID } from 'node:crypto';

import * as contract from '@qauth-labs/shared-account-contract';
import {
  componentValidator,
  describeErrors,
} from '@qauth-labs/shared-account-contract/src/testing/schema-validator';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  AIDE,
  API,
  APP,
  approve,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  denylistIsDown,
  expectRefusal,
  post,
  refreshForm,
  refreshRowOf,
  setAudience,
  TREE_SETTINGS,
  type TreeWorld,
} from '../testing/authority-trees';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { otherCredentials } from '../testing/owner-credentials';

/**
 * A PERSON'S AGENT SESSIONS ON THE ACCOUNT API (#1713; ADR-014 §2 and §6, ADR-015
 * Decisions 3 and 6), against a real Postgres and Redis, over trees made as agents
 * make them. One case per acceptance criterion:
 *
 * - a root, a node and a leaf token of the person's own tree are 401 on each route, and
 *   so is every other credential of theirs that is no token of the account API (#1787);
 * - another person's tree is 404 to a read, and to an end a foreign, an unknown and an
 *   ended id are the same 200 with a count of 0;
 * - a tree of three levels reads back with its parents, and the renewals and the narrower
 *   tokens of a node are tokens of that node; of 25 tokens the newest 20 are shown, and
 *   all of them are listed over two pages;
 * - the end of a child takes its grandchild and leaves its sibling;
 * - each works with a sign-in that is hours old, and refuses an act chain;
 * - while the denylist cannot be written an end is 503, every token is inactive all the
 *   same, and the same call later is 200 with a count of 0;
 * - with the switch off, each route answers like a path that does not exist.
 *
 * What the end of every session at once (#1727) ends, and what it refuses afterwards, is
 * in `account-agent-sessions-revoke-all.integration.test.ts`. What an admin's own
 * act-chain token is answered is in
 * `admin-act-chain-tokens.integration.test.ts`, the queries are in the database library's
 * `agent-tree-reads.integration.test.ts`, and every answer of the two ends in
 * `routes/account/agent-sessions.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const SESSIONS = `${contract.ACCOUNT_API_PREFIX}/agent-sessions`;
const TOKENS = `${contract.ACCOUNT_API_PREFIX}/agent-tokens`;
const SOME_ID = '0b9f7d4e-5c1a-4f7e-9d2b-3a6c8e1f0a42';
const NOTHING = { endedNodes: 0, lastTokenExpiresAt: null };
const HOUR_MS = 3_600_000;

/** The six routes, each on the tree, the node and the token it names. */
const routesOf = (treeId: string, nodeId: string, jti: string) =>
  [
    ['GET', SESSIONS],
    ['GET', `${SESSIONS}/${treeId}`],
    ['GET', `${SESSIONS}/${treeId}/nodes/${nodeId}/tokens`],
    ['POST', `${SESSIONS}/${treeId}/revoke`],
    ['POST', `${TOKENS}/${jti}/revoke`],
    ['POST', `${SESSIONS}/revoke-all`],
  ] as const;

interface SessionNode {
  readonly nodeId: string;
  readonly parentNodeId: string | null;
  readonly depth: number;
  readonly state: string;
  readonly tokens: readonly { readonly jti: string; readonly kind: string }[];
  readonly tokenCount: number;
}
interface SessionDetail {
  readonly session: Record<string, unknown>;
  readonly nodes: readonly SessionNode[];
  readonly nodeCount: number;
  readonly nextCursor: string | null;
}
interface TokenPage {
  readonly items: readonly { readonly jti: string }[];
  readonly nextCursor: string | null;
}

const components = componentValidator(contract.ACCOUNT_OPENAPI);

/** The body of a 200, held to the contract's schema `name`. */
function answered<Body>(response: LightMyRequestResponse, name: string): Body {
  expect(response.statusCode, response.body).toBe(200);
  const body = response.json<Body>();
  const validate = components.schema(name);
  expect(validate(body), describeErrors(validate)).toBe(true);
  return body;
}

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

/** An account token of `userId`, of a sign-in eight hours ago. */
const accountToken = (
  app: FastifyInstance,
  { realm }: Pick<TreeWorld, 'realm'>,
  userId: string,
  claims: { act?: { sub: string }; treeId?: string } = {}
): Promise<string> =>
  signTestAccessToken(app, realm, {
    sub: userId,
    clientId: 'account-console',
    aud: contract.ACCOUNT_API_AUDIENCE,
    scope: 'qauth:account:read qauth:account:write',
    authTime: Math.floor((Date.now() - 8 * HOUR_MS) / 1000) * 1000,
    amr: ['pwd'],
    ...claims,
  });

const call = (
  app: FastifyInstance,
  bearer: string,
  method: 'GET' | 'POST',
  url: string
): Promise<LightMyRequestResponse> =>
  app.inject({ method, url, headers: { authorization: `Bearer ${bearer}` } });

describe('with AUTHORITY_TREE_ENABLED=true (#1713, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;
  let key: DpopTestKey;
  /** The person's own token. */
  let bearer: string;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
    key = await dpopTestKey();
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
    bearer = await accountToken(app, world, world.userId);
  });

  const row = (token: BuiltToken) => defined(token.row);
  const jtiOf = (token: BuiltToken) => row(token).jti;
  const nodeOf = (token: BuiltToken) => row(token).nodeId;
  const treeOf = (token: BuiltToken) => row(token).treeId;

  const read = async (treeId: string, query = '') =>
    answered<SessionDetail>(
      await call(app, bearer, 'GET', `${SESSIONS}/${treeId}${query}`),
      'AgentSessionDetail'
    );
  const end = async (url: string, by = bearer) =>
    answered<{ endedNodes: number; lastTokenExpiresAt: string | null }>(
      await call(app, by, 'POST', `${url}/revoke`),
      'AgentSessionEnd'
    );

  /** A root, two children, and a child of the first one that is of another agent. */
  async function family() {
    await setAudience(app, [AGENT.id, AIDE.id, API]);
    return buildTree(app, world, {
      root: {},
      first: { from: 'root' },
      second: { from: 'root' },
      grandchild: { from: 'first', client: AIDE },
    });
  }

  /** Which of `tokens` introspection has active, by name. */
  async function active<Name extends string>(
    tokens: Readonly<Record<Name, BuiltToken>>
  ): Promise<string[]> {
    const names: string[] = [];
    for (const [name, token] of Object.entries<BuiltToken>(tokens)) {
      const response = await post(
        app,
        token.client,
        { token: token.access_token },
        { url: '/oauth/introspect' }
      );
      expect(response.statusCode, response.body).toBe(200);
      if (response.json<{ active: boolean }>().active) names.push(name);
    }
    return names;
  }

  /** The data of the events that an end recorded about the person, in order. */
  async function endEvents(): Promise<unknown[]> {
    const { rows } = await app.dbPool.query<{ data: unknown }>(
      `SELECT data FROM events
        WHERE type = 'urn:qauth:event:user.agent_session_ended:v1-rc.0'
          AND subject_id = $1 ORDER BY seq`,
      [world.userId]
    );
    return rows.map(({ data }) => data);
  }

  it('refuses a root, a node and a leaf token of the person’s own tree on each route', async () => {
    const tree = await buildTree(app, world, {
      root: {},
      node: { from: 'root', key },
      leaf: { from: 'node', key, form: { scope: 'read:notes' } },
    });
    const treeId = treeOf(tree.root);
    const refused = [
      ...Object.values(tree).map(({ access_token }) => access_token),
      // One that has all an account token has, but for the tree it is of.
      await accountToken(app, world, world.userId, { treeId }),
      await accountToken(app, world, world.userId, {
        treeId,
        act: { sub: AGENT.id },
      }),
    ];
    for (const [method, url] of routesOf(
      treeId,
      nodeOf(tree.root),
      jtiOf(tree.node)
    )) {
      for (const token of refused) {
        const response = await call(app, token, method, url);
        expect(response.statusCode, `${method} ${url}`).toBe(401);
        expect(response.json()).toMatchObject({ code: 'invalid_access_token' });
      }
    }
    expect(await active(tree)).toEqual(['root', 'node', 'leaf']);
  });

  it('refuses every other credential of the person on each route, and ends nothing', async () => {
    const tree = await family();
    const tokens = await approve(app, world, APP);
    const real = (what: string, bearer: string | undefined) => ({
      what,
      bearer: defined(bearer),
      status: 401,
      code: 'invalid_access_token',
      on: undefined,
    });
    // `world` has the client that the signed ones name once the person's own is signed.
    const credentials = [
      real('the access token of an app', tokens.access_token),
      real('the ID token of an app', tokens.id_token),
      real('the refresh token of an app', tokens.refresh_token),
      ...(await otherCredentials(app.jwtUtils, world.realm, {
        userId: world.userId,
        clientId: 'account-console',
      })),
    ];
    for (const [method, url] of routesOf(
      treeOf(tree.root),
      nodeOf(tree.root),
      jtiOf(tree.first)
    )) {
      for (const { what, bearer: sent, status, code, on } of credentials) {
        if (on !== undefined && on !== method) continue;
        const response = await call(app, sent, method, url);
        expect(response.statusCode, `${method} ${url}: ${what}`).toBe(status);
        expect(response.json(), what).toMatchObject({ code });
      }
    }
    expect(await active(tree)).toEqual(Object.keys(tree));
    expect(await endEvents()).toEqual([]);
  });

  it('is 404 to a read of another person, whose end of it counts 0 like one of an unknown and of an ended id', async () => {
    const tree = await family();
    const treeId = treeOf(tree.root);
    const other = await accountToken(
      app,
      world,
      await registerPasswordAccount(app, 'somebody-else@example.test')
    );
    for (const url of [
      `${SESSIONS}/${treeId}`,
      `${SESSIONS}/${randomUUID()}`,
      `${SESSIONS}/${treeId}/nodes/${nodeOf(tree.root)}/tokens`,
    ]) {
      const response = await call(app, other, 'GET', url);
      expect(response.statusCode, url).toBe(404);
      expect(response.json()).toMatchObject({ code: 'not_found' });
    }
    expect(
      answered(await call(app, other, 'GET', SESSIONS), 'AgentSessionPage')
    ).toEqual({ items: [], nextCursor: null });

    const answers = [
      await end(`${SESSIONS}/${treeId}`, other),
      await end(`${TOKENS}/${jtiOf(tree.root)}`, other),
      await end(`${SESSIONS}/${randomUUID()}`),
      await end(`${TOKENS}/${randomUUID()}`),
    ];
    expect(await active(tree)).toEqual(Object.keys(tree));
    expect(await endEvents()).toEqual([]);

    expect(await end(`${SESSIONS}/${treeId}`)).toMatchObject({ endedNodes: 4 });
    answers.push(
      await end(`${SESSIONS}/${treeId}`),
      await end(`${TOKENS}/${jtiOf(tree.first)}`)
    );
    expect(answers).toEqual(answers.map(() => NOTHING));
    expect(await endEvents()).toHaveLength(1);
  });

  it('reads back a tree of three levels, with the renewals and the narrower tokens of a node in that node', async () => {
    await setAudience(app, [AGENT.id, AIDE.id, API]);
    const tree = await buildTree(app, world, {
      root: {},
      lead: { from: 'root' },
      helper: { from: 'lead', client: AIDE },
      worker: { from: 'root', key },
      renewed1: { from: 'root', key },
      renewed2: { from: 'root', key },
      renewed3: { from: 'root', key },
      leaf1: { from: 'worker', key },
      leaf2: { from: 'worker', key, form: { scope: 'read:notes' } },
    });

    const { session, nodes, nodeCount, nextCursor } = await read(
      treeOf(tree.root)
    );

    expect(session).toMatchObject({
      agentType: { client_id: AGENT.id },
      agent: null,
      sessionRef: null,
      state: 'live',
      liveNodes: 4,
      endedAt: null,
      // The realm sets no `sso_max_lifespan`.
      refreshFamily: { endsAt: null },
    });
    expect([nodeCount, nextCursor]).toEqual([4, null]);
    expect(nodes.map(({ depth }) => depth)).toEqual([0, 1, 1, 2]);
    const parents = Object.fromEntries(
      nodes.map(({ nodeId, parentNodeId }) => [nodeId, parentNodeId])
    );
    expect(parents).toEqual({
      [nodeOf(tree.root)]: null,
      [nodeOf(tree.lead)]: nodeOf(tree.root),
      [nodeOf(tree.worker)]: nodeOf(tree.root),
      [nodeOf(tree.helper)]: nodeOf(tree.lead),
    });
    const worker = nodes.find(({ nodeId }) => nodeId === nodeOf(tree.worker));
    expect(worker).toMatchObject({
      keyThumbprint: key.thumbprint,
      state: 'live',
      tokenCount: 6,
    });
    expect(new Set(defined(worker).tokens.map(({ jti }) => jti))).toEqual(
      new Set(
        [
          tree.worker,
          tree.renewed1,
          tree.renewed2,
          tree.renewed3,
          tree.leaf1,
          tree.leaf2,
        ].map(jtiOf)
      )
    );
    expect(
      answered<{ items: unknown[] }>(
        await call(app, bearer, 'GET', SESSIONS),
        'AgentSessionPage'
      ).items
    ).toEqual([session]);
  });

  it('shows the 20 newest of a node’s 25 tokens, and lists them all over two pages', async () => {
    const { root } = await buildTree(app, world, { root: {} });
    const first = row(root);
    const newest = [first.jti];
    for (let n = 1; n < 25; n++) {
      const jti = randomUUID();
      // As a refresh a second later writes it.
      await app.repositories.agentTokenLedger.insert({
        ...first,
        jti,
        kind: 'refresh',
        sessionRef: null,
        originJti: null,
        originClientId: null,
        issuedAt: first.issuedAt + n * 1000,
      });
      newest.unshift(jti);
    }

    const { nodes } = await read(first.treeId);
    expect(nodes).toHaveLength(1);
    expect(nodes[0]).toMatchObject({ tokenCount: 25 });
    expect(nodes[0]?.tokens.map(({ jti }) => jti)).toEqual(newest.slice(0, 20));

    const url = `${SESSIONS}/${first.treeId}/nodes/${first.nodeId}/tokens`;
    const page = async (query = '') =>
      answered<TokenPage>(
        await call(app, bearer, 'GET', `${url}${query}`),
        'AgentTokenPage'
      );
    const one = await page();
    const two = await page(`?cursor=${one.nextCursor}`);
    expect([one.items.length, two.items.length]).toEqual([20, 5]);
    expect(two.nextCursor).toBeNull();
    expect([...one.items, ...two.items].map(({ jti }) => jti)).toEqual(newest);
  });

  it('ends a child with its grandchild, and leaves the root and the sibling', async () => {
    const tree = await family();

    const ended = await end(`${TOKENS}/${jtiOf(tree.first)}`);

    expect(ended.endedNodes).toBe(2);
    expect(Date.parse(defined(ended.lastTokenExpiresAt ?? undefined))).toBe(
      Math.max(row(tree.first).expiresAt, row(tree.grandchild).expiresAt)
    );
    expect(await active(tree)).toEqual(['root', 'second']);
    const { session, nodes } = await read(treeOf(tree.root));
    expect(session).toMatchObject({ state: 'live', liveNodes: 2 });
    const byNode = new Map(nodes.map((node) => [node.nodeId, node]));
    for (const token of [tree.first, tree.grandchild])
      expect(byNode.get(nodeOf(token))).toMatchObject({
        state: 'ended',
        endedBy: { type: 'user' },
        endReason: 'owner_revocation',
      });
    expect(await endEvents()).toEqual([
      { treeId: treeOf(tree.root), wholeSession: false, endedNodes: 2 },
    ]);
  });

  it('ends a whole session with its refresh token', async () => {
    const tree = await family();

    expect(await end(`${SESSIONS}/${treeOf(tree.root)}`)).toMatchObject({
      endedNodes: 4,
    });

    expect(await active(tree)).toEqual([]);
    expect(await refreshRowOf(app, tree.root)).toMatchObject({
      revoked: true,
      revoked_reason: 'owner_revocation',
    });
    expectRefusal(
      await post(app, AGENT, refreshForm(tree.root)),
      400,
      'invalid_grant'
    );
    expect((await read(treeOf(tree.root))).session).toMatchObject({
      state: 'ended',
      liveNodes: 0,
      refreshFamily: null,
    });
    expect(await endEvents()).toEqual([
      { treeId: treeOf(tree.root), wholeSession: true, endedNodes: 4 },
    ]);
  });

  it('asks for no fresh sign-in on any route, and refuses an act chain on each', async () => {
    const tree = await family();
    const routes = routesOf(
      treeOf(tree.root),
      nodeOf(tree.root),
      jtiOf(tree.first)
    );
    const delegated = await accountToken(app, world, world.userId, {
      act: { sub: 'somebody' },
    });
    for (const [method, url] of routes) {
      const response = await call(app, delegated, method, url);
      expect(response.statusCode, `${method} ${url}`).toBe(403);
      expect(response.json()).toMatchObject({
        code: 'delegated_token_refused',
      });
    }
    expect(await active(tree)).toEqual(Object.keys(tree));
    for (const [method, url] of routes) {
      const response = await call(app, bearer, method, url);
      expect(response.statusCode, `${method} ${url}: ${response.body}`).toBe(
        200
      );
    }
  });

  it('answers 503 while the denylist cannot be written, with every token inactive all the same, and 0 once it can', async () => {
    const tree = await family();
    const url = `${SESSIONS}/${treeOf(tree.root)}`;
    const redisIsBack = denylistIsDown(app);

    const unavailable = await call(app, bearer, 'POST', `${url}/revoke`);

    expect(unavailable.statusCode, unavailable.body).toBe(503);
    expect(unavailable.headers['retry-after']).toBe('5');
    expect(unavailable.json()).toMatchObject({ code: 'service_unavailable' });
    expect(await active(tree)).toEqual([]);

    redisIsBack();
    expect(await end(url)).toEqual(NOTHING);
    for (const token of Object.values(tree))
      expect(
        await app.redis.exists(`revoked-access-token:${jtiOf(token)}`)
      ).toBe(1);
    expect(await endEvents()).toHaveLength(1);
  });
});

describe('with AUTHORITY_TREE_ENABLED=false (#1713, real containers)', () => {
  let server: BootedAuthServer | undefined;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(false);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  it('answers each route like a path that does not exist', async () => {
    const { app } = defined(server);
    await resetE2eState(app);
    const world = await createTreeWorld(app);
    const bearer = await accountToken(app, world, world.userId);
    /** An answer without what differs between two requests of any path. */
    const withoutRequest = (response: LightMyRequestResponse, url: string) => {
      const { trace_id: _trace, ...rest } =
        response.json<Record<string, unknown>>();
      return JSON.parse(
        JSON.stringify({ status: response.statusCode, ...rest }).replaceAll(
          url,
          '<the path>'
        )
      ) as unknown;
    };
    for (const [method, url] of routesOf(SOME_ID, SOME_ID, SOME_ID)) {
      const nowhere = url.replace('/agent-', '/nothing-');
      const answer = await call(app, bearer, method, url);
      const unknown = await call(app, bearer, method, nowhere);
      expect(answer.statusCode, `${method} ${url}`).toBe(404);
      expect(withoutRequest(answer, url)).toEqual(
        withoutRequest(unknown, nowhere)
      );
    }
  });
});
