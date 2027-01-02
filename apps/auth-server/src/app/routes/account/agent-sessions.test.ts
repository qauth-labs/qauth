import { generateKeyPairSync, randomUUID } from 'node:crypto';

import { jwtPlugin } from '@qauth-labs/fastify-plugin-jwt';
import {
  createTestSigner,
  type TestSigner,
} from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import * as contract from '@qauth-labs/shared-account-contract';
import {
  componentValidator,
  describeErrors,
} from '@qauth-labs/shared-account-contract/src/testing/schema-validator';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import Fastify, { type FastifyInstance, type RouteOptions } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  expectTypeOf,
  it,
  vi,
} from 'vitest';

vi.mock('../../../config/env', () => ({
  env: { NODE_ENV: 'test', AUTHORITY_TREE_ENABLED: true },
}));

import { failOnce } from '../../../testing/flow-faults';
import { httpAnswer } from '../../../testing/http-answer';
import { type LedgerRow, memoryLedger } from '../../../testing/memory-ledger';
import { otherCredentials } from '../../../testing/owner-credentials';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { API_FAMILY_AUDIENCES } from '../../api-conventions/families';
import {
  type AgentSessionNode,
  NEWEST_TOKENS,
} from '../../helpers/account-agent-sessions';
import { tokenRealm } from '../../helpers/realm-url';
import { requestRealm } from '../../helpers/request-realm';
import errorHandler from '../../plugins/error-handler';
import { registerAccountAgentSessionRoutes } from './agent-sessions';

/**
 * The account API's agent sessions (#1713) behind the real token guard and the real
 * error handler, over a ledger and a denylist kept in memory: what each route
 * answers, in the words of the contract, and what an end records, with the walks of
 * the flow that draws it. The SQL is in the database library's
 * `agent-tree-reads.integration.test.ts`, and the same routes on a booted server in
 * `account-agent-sessions.integration.test.ts`.
 */

const DAY = 86_400;
const REALM = testRealm({
  id: 'aaaaaaaa-0000-4000-8000-00000000000a',
  issuer: 'https://auth.test.example.com',
  ssoMaxLifespan: 30 * DAY,
});
const ADA = '11111111-1111-4111-8111-111111111111';
const BOB = '22222222-2222-4222-8222-222222222222';
const PREFIX = contract.ACCOUNT_API_PREFIX;
const MINUTE = 60_000;
const KEY = 'k'.repeat(43);
const TASK = {
  type: 'https://schemas.qauth.dev/agent-task/v1-rc.0' as const,
  purpose: 'Open the <b>release</b> PR',
  locations: ['https://git.example.com/acme/widgets'],
  actions: ['contents:read'],
};

interface StoredEvent {
  readonly type: string;
  readonly data: Record<string, unknown>;
  readonly subject?: { readonly id: string };
}

let app: FastifyInstance;
let signer: TestSigner;
let store: ReturnType<typeof memoryLedger>;
let events: StoredEvent[];
/** The denylist: the key of each token on it. */
let denylist: Set<string>;
/** Whether the cache takes writes. */
let cacheIsUp: boolean;
/** Whether it says if a token is revoked. */
let cacheAnswers: boolean;
/** The refresh families of Ada's agents that are in no session. */
let familiesOutside: number;
/** When each person last ended everything, in epoch ms. */
let endedEverythingAt: Map<string, number>;
const routes: RouteOptions[] = [];

beforeEach(async () => {
  store = memoryLedger();
  events = [];
  denylist = new Set();
  cacheIsUp = true;
  cacheAnswers = true;
  familiesOutside = 0;
  endedEverythingAt = new Map();
  routes.length = 0;
  signer = createTestSigner();
  await signer.addRealm({
    id: REALM.id,
    issuer: String(REALM.issuer),
    ed25519PrivateKey: generateKeyPairSync('ed25519')
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString(),
  });
  app = Fastify({ logger: false });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  const recordEvent = async (event: StoredEvent) => {
    events.push(event);
    return 'event-id';
  };
  app.decorate('repositories', {
    agentTokenLedger: store.ledger,
    refreshTokens: {
      lockForRevocation: async () => undefined,
      lockClientsForRevocation: async () => undefined,
      revokeAgentFamiliesOutsideTrees: async (userId: string) => {
        const revoked = userId === ADA ? familiesOutside : 0;
        familiesOutside -= revoked;
        return revoked;
      },
    },
    users: {
      lockForAgentSessionsRevoked: async () => undefined,
      recordAgentSessionsRevoked: async (
        _realmId: string,
        id: string,
        at: number
      ) => void endedEverythingAt.set(id, at),
      findById: async (_realmId: string, id: string) => ({
        id,
        realmId: REALM.id,
        enabled: true,
      }),
    },
    oauthClients: {
      findByClientId: async (_realmId: string, clientId: string) =>
        clientId === 'deleted-agent'
          ? undefined
          : {
              clientId,
              name: `The ${clientId}`,
              enabled: true,
              createdAt: 0,
              provisionedByOperator: true,
              tokenEndpointAuthMethod:
                clientId === 'browser-agent' ? 'none' : 'private_key_jwt',
              redirectUris: ['https://agent.example.com/callback'],
            },
    },
    events: {
      emit: (_tx: unknown, event: StoredEvent) => recordEvent(event),
      emitInOwnTransaction: recordEvent,
    },
  } as never);
  app.decorate('db', {
    // What a transaction that fails wrote is gone.
    transaction: async (work: (tx: object) => Promise<unknown>) => {
      const before = store.rows.map((row) => ({ ...row }));
      const recorded = events.length;
      const times = new Map(endedEverythingAt);
      try {
        return await work({});
      } catch (error) {
        store.rows.splice(0, store.rows.length, ...before);
        events.length = recorded;
        endedEverythingAt = times;
        throw error;
      }
    },
  } as never);
  app.decorate('redis', {
    pipeline: () => {
      const keys: string[] = [];
      return {
        setex: (key: string) => keys.push(key),
        exec: async () => {
          if (!cacheIsUp) throw new Error('Connection is closed.');
          for (const key of keys) denylist.add(key.split(':').at(-1) ?? '');
          return keys.map(() => [null, 'OK']);
        },
      };
    },
  } as never);
  supplyRequestRealm(app, REALM);
  await app.register(jwtPlugin, {
    signer: signer.signer,
    requestRealm: (request) => tokenRealm(requestRealm(request)),
    isTokenRevoked: async () => {
      if (!cacheAnswers) throw new Error('Connection is closed.');
      return false;
    },
    accessTokenLifespan: 900,
    refreshTokenLifespan: 86_400,
  });
  await app.register(errorHandler);
  await app.register(
    async (scope) => {
      scope.addHook('onRoute', (route) => void routes.push(route));
      // As the account module does for every route of the family.
      scope.addHook('onSend', async (_request, reply) => {
        reply.header('Cache-Control', 'no-store');
      });
      registerAccountAgentSessionRoutes(scope);
    },
    { prefix: PREFIX }
  );
  await app.ready();
});

afterEach(async () => {
  vi.restoreAllMocks();
  await app.close();
});

/** An account token of a sign-in eight hours ago. */
const token = (
  userId = ADA,
  claims: { act?: { sub: string }; treeId?: string } = {}
): Promise<string> =>
  app.jwtUtils.signAccessToken(tokenRealm(REALM), {
    sub: userId,
    clientId: 'account-console',
    aud: API_FAMILY_AUDIENCES.account,
    scope: 'qauth:account:read qauth:account:write',
    authTime: (Math.floor(Date.now() / 1000) - 8 * 3600) * 1000,
    amr: ['pwd'],
    ...claims,
  });

const call = async (method: 'GET' | 'POST', path: string, bearer?: string) =>
  app.inject({
    method,
    url: `${PREFIX}${path}`,
    headers: { authorization: `Bearer ${bearer ?? (await token())}` },
  });

const components = componentValidator(contract.ACCOUNT_OPENAPI);

/** The answer of a call that succeeds, held to the schema the contract gives it. */
async function answered<Body = Record<string, unknown>>(
  operationId: string,
  path: string,
  bearer?: string
): Promise<Body> {
  const { method, success } = contract.operationNamed(operationId);
  const response = await call(method === 'get' ? 'GET' : 'POST', path, bearer);
  expect(response.statusCode, response.body).toBe(success.status);
  const body = response.json<Body>();
  const validate = components.schema(String(success.schema));
  expect(validate(body), describeErrors(validate)).toBe(true);
  return body;
}

interface SessionPage {
  readonly items: readonly Record<string, unknown>[];
  readonly nextCursor: string | null;
}
interface SessionDetail {
  readonly session: Record<string, unknown>;
  readonly nodes: readonly (Record<string, unknown> & {
    readonly nodeId: string;
    readonly tokens: readonly { readonly jti: string }[];
  })[];
  readonly nodeCount: number;
  readonly nextCursor: string | null;
}

const listed = (query = '', bearer?: string) =>
  answered<SessionPage>(
    'account.agentSessions.list',
    `/agent-sessions${query}`,
    bearer
  );
const read = (treeId: string, query = '') =>
  answered<SessionDetail>(
    'account.agentSessions.get',
    `/agent-sessions/${treeId}${query}`
  );
const endedSession = (treeId: string, bearer?: string) =>
  answered(
    'account.agentSessions.revoke',
    `/agent-sessions/${treeId}/revoke`,
    bearer
  );
const endedEverything = (bearer?: string) =>
  answered(
    'account.agentSessions.revokeAll',
    '/agent-sessions/revoke-all',
    bearer
  );
const endedNode = (jti: string, bearer?: string) =>
  answered('account.agentTokens.revoke', `/agent-tokens/${jti}/revoke`, bearer);

/** Write a row of a tree, a live one of Ada's unless it says otherwise. */
async function mint(
  row: Partial<LedgerRow> & Pick<LedgerRow, 'treeId' | 'nodeId' | 'kind'>
): Promise<LedgerRow> {
  return store.ledger.insert({
    jti: randomUUID(),
    realmId: REALM.id,
    userId: ADA,
    clientId: 'lead-agent',
    scope: ['read:notes'],
    aud: ['https://api.example.com'],
    depth: 0,
    issuedAt: Date.now() - MINUTE,
    expiresAt: Date.now() + 5 * MINUTE,
    ...row,
  });
}

/** A root, a child that was renewed, and a child of that one. */
async function family(rest: Partial<LedgerRow> = {}) {
  const treeId = randomUUID();
  const [lead, reviewer, helper] = [randomUUID(), randomUUID(), randomUUID()];
  const root = await mint({
    treeId,
    nodeId: lead,
    kind: 'root',
    sessionRef: 'run <7>',
    agentId: randomUUID(),
    authorizationDetails: [TASK],
    issuedAt: Date.now() - 3 * MINUTE,
    ...rest,
  });
  const spawned = {
    treeId,
    nodeId: reviewer,
    kind: 'spawn',
    clientId: 'reviewer-agent',
    parentNodeId: lead,
    instanceJkt: KEY,
    depth: 1,
    ...rest,
  } as const;
  const child = await mint({ ...spawned, issuedAt: Date.now() - 2 * MINUTE });
  const renewed = await mint(spawned);
  const grandchild = await mint({
    treeId,
    nodeId: helper,
    kind: 'spawn',
    clientId: 'deleted-agent',
    parentNodeId: reviewer,
    depth: 2,
    ...rest,
  });
  return { treeId, lead, reviewer, helper, root, child, renewed, grandchild };
}

/** The six routes, on a session and one of its tokens. */
const ROUTES = ({ treeId, lead, root }: Awaited<ReturnType<typeof family>>) =>
  [
    ['GET', '/agent-sessions'],
    ['GET', `/agent-sessions/${treeId}`],
    ['GET', `/agent-sessions/${treeId}/nodes/${lead}/tokens`],
    ['POST', `/agent-sessions/${treeId}/revoke`],
    ['POST', `/agent-tokens/${root.jti}/revoke`],
    ['POST', '/agent-sessions/revoke-all'],
  ] as const;

const NOTHING = { endedNodes: 0, lastTokenExpiresAt: null };

const ended = () => store.rows.filter((row) => row.revokedAt !== null);

const at = (ms: number) => new Date(ms).toISOString();

describe('the contract', () => {
  it('has every route, with its rules and as experimental', () => {
    const served = routes
      .filter((route) => route.method !== 'HEAD')
      .map((route) => {
        const schema = route.schema as unknown as Record<string, unknown>;
        return {
          id: schema['operationId'],
          method: String(route.method).toLowerCase(),
          path: route.url.slice(PREFIX.length).replace(/:(\w+)/g, '{$1}'),
          stability: schema['x-qauth-stability'],
          class: schema['x-qauth-class'],
          permission: schema['x-qauth-permission'],
          freshAuthentication: schema['x-qauth-fresh-authentication'],
          actChain: schema['x-qauth-act-chain'],
          // With the other calls of the sign-in, but for the emergency stop.
          counted: route.config?.countedByPlugin,
          uncountedForPerson: route.config?.uncountedForPerson === true,
        };
      });
    const specified = contract.ACCOUNT_OPERATIONS.filter(
      (operation) => operation.tag === 'Agent sessions'
    ).map((operation) => ({
      id: operation.id,
      method: operation.method,
      path: operation.path,
      stability: contract.operationStability(operation),
      class: operation.class,
      permission: operation.permission,
      freshAuthentication: operation.freshAuthentication,
      actChain: operation.actChain,
      counted: true,
      uncountedForPerson: operation.id === 'account.agentSessions.revokeAll',
    }));
    const byId = (a: { id: unknown }, b: { id: unknown }) =>
      String(a.id).localeCompare(String(b.id));
    expect(served.sort(byId)).toEqual(specified.sort(byId));
    expect(served).toHaveLength(6);
    expect(NEWEST_TOKENS).toBe(contract.AGENT_NODE_NEWEST_TOKENS);
  });
});

describe('the list of sessions', () => {
  it('has the live ones first, each with its type, its agent and its refresh family', async () => {
    const ran = await family({ expiresAt: Date.now() - 1000 });
    const live = await family({ issuedAt: Date.now() - 60 * MINUTE });
    const started = Date.now() - DAY * 1000;
    store.families.set(live.treeId, {
      createdAt: started,
      sessionExpiresAt: null,
      tokenExpiresAt: Date.now() + DAY * 1000,
    });

    const { items, nextCursor } = await listed();

    expect(nextCursor).toBeNull();
    expect(items).toMatchObject([
      {
        treeId: live.treeId,
        agentType: {
          client_id: 'lead-agent',
          client: { declaredName: 'The lead-agent' },
        },
        agent: { handle: 'release-bot', displayName: 'Release bot' },
        sessionRef: 'run <7>',
        state: 'live',
        liveNodes: 3,
        startedAt: at(live.root.issuedAt),
        endedAt: null,
        refreshFamily: { endsAt: at(started + 30 * DAY * 1000) },
      },
      {
        treeId: ran.treeId,
        state: 'expired',
        liveNodes: 0,
        endedAt: at(ran.root.expiresAt),
        refreshFamily: null,
      },
    ]);
  });

  it('says that a refresh family has no end where nothing sets one, and the end of its token where that of a browser’s client is all it has', async () => {
    const tokenExpiresAt = Date.now() + 7 * DAY * 1000;
    const limit = REALM.ssoMaxLifespan;
    const endOf = async (clientId: string, ssoMaxLifespan: number | null) => {
      const { treeId } = await family({ clientId });
      store.families.set(treeId, {
        createdAt: Date.now(),
        sessionExpiresAt: null,
        tokenExpiresAt,
      });
      REALM.ssoMaxLifespan = ssoMaxLifespan;
      const { items } = await listed();
      REALM.ssoMaxLifespan = limit;
      return items.find((item) => item['treeId'] === treeId)?.['refreshFamily'];
    };

    expect(await endOf('lead-agent', null)).toEqual({ endsAt: null });
    for (const ssoMaxLifespan of [null, 90 * DAY])
      expect(await endOf('browser-agent', ssoMaxLifespan)).toEqual({
        endsAt: at(tokenExpiresAt),
      });
  });

  it('goes on from the live ones to the others over pages, and holds nobody else’s', async () => {
    const ran = await family({ expiresAt: Date.now() - 1000 });
    const live = await family({ issuedAt: Date.now() - 60 * MINUTE });
    const first = await listed('?limit=1');
    expect(first.items).toMatchObject([{ treeId: live.treeId }]);
    const second = await listed(`?limit=1&cursor=${first.nextCursor}`);
    expect(second.items).toMatchObject([{ treeId: ran.treeId }]);
    expect(second.nextCursor).toBeNull();

    expect(await listed('', await token(BOB))).toEqual({
      items: [],
      nextCursor: null,
    });
  });
});

describe('one session', () => {
  it('has its nodes with their parents, by depth and then by start', async () => {
    const tree = await family();

    const { session, nodes, nodeCount, nextCursor } = await read(tree.treeId);

    expect(session).toMatchObject({ treeId: tree.treeId, state: 'live' });
    expect([nodeCount, nextCursor]).toEqual([3, null]);
    expect(nodes).toMatchObject([
      {
        nodeId: tree.lead,
        parentNodeId: null,
        keyThumbprint: null,
        depth: 0,
        scopes: ['read:notes'],
        authorizationDetails: [TASK],
        tokenCount: 1,
      },
      {
        nodeId: tree.reviewer,
        parentNodeId: tree.lead,
        agentType: { client_id: 'reviewer-agent' },
        keyThumbprint: KEY,
        depth: 1,
        state: 'live',
        authorizationDetails: [],
        startedAt: at(tree.child.issuedAt),
        endedAt: null,
        endedBy: null,
        endReason: null,
        tokens: [
          {
            jti: tree.renewed.jti,
            kind: 'spawn',
            audience: ['https://api.example.com'],
            issuedAt: at(tree.renewed.issuedAt),
            expiresAt: at(tree.renewed.expiresAt),
          },
          { jti: tree.child.jti },
        ],
        tokenCount: 2,
      },
      // Its client is gone: what is left of the type is its id.
      { nodeId: tree.helper, agentType: { client_id: 'deleted-agent' } },
    ]);
    expect(nodes[2]?.['agentType']).toEqual({ client_id: 'deleted-agent' });
  });

  it('gives its nodes over pages, with how many there are on each', async () => {
    const { treeId, lead, reviewer, helper } = await family();
    const first = await read(treeId, '?limit=2');
    expect(first.nodes.map(({ nodeId }) => nodeId)).toEqual([lead, reviewer]);
    expect(first.nodeCount).toBe(3);
    const second = await read(treeId, `?limit=2&cursor=${first.nextCursor}`);
    expect(second.nodes.map(({ nodeId }) => nodeId)).toEqual([helper]);
    expect([second.nodeCount, second.nextCursor]).toEqual([3, null]);

    // A cursor is of one session.
    const other = await family();
    const foreign = await call(
      'GET',
      `/agent-sessions/${other.treeId}?cursor=${first.nextCursor}`
    );
    expect(foreign.statusCode).toBe(400);
    expect(foreign.json()).toMatchObject({ code: 'invalid_cursor' });
  });

  it('says who ended a node and why, and never which admin', async () => {
    const { treeId, lead, reviewer, helper } = await family();
    const marks = new Map<string, string>([
      [lead, 'admin:99999999-9999-4999-8999-999999999999'],
      [reviewer, 'client:reviewer-agent'],
      [helper, `node:${reviewer}`],
    ]);
    for (const row of store.rows)
      Object.assign(row, {
        revokedAt: Date.now(),
        revokedBy: marks.get(row.nodeId),
        revokeReason: 'client_revocation',
      });

    const { session, nodes } = await read(treeId);

    expect(session).toMatchObject({ state: 'ended', liveNodes: 0 });
    expect(nodes.map(({ endedBy }) => endedBy)).toEqual([
      { type: 'admin' },
      { type: 'client', client_id: 'reviewer-agent' },
      { type: 'node', nodeId: reviewer },
    ]);
    expect(nodes[0]).toMatchObject({
      state: 'ended',
      endReason: 'client_revocation',
    });
  });

  it('says that the end of the root’s grant ended it, and of which kind (#1711)', async () => {
    const { treeId } = await family();
    for (const row of store.rows)
      Object.assign(row, {
        revokedAt: Date.now(),
        revokedBy: 'system',
        revokeReason: 'consent_revoked',
      });

    const { session, nodes } = await read(treeId);

    expect(session).toMatchObject({ state: 'ended', liveNodes: 0 });
    for (const node of nodes)
      expect(node).toMatchObject({
        endedBy: { type: 'system' },
        endReason: 'consent_revoked',
      });
  });

  it('has every reason of the ledger in the contract', () => {
    // A reason the ledger gets is a type error here until the contract names it.
    expectTypeOf<
      (typeof contract.AGENT_SESSION_END_REASONS)[number]
    >().toEqualTypeOf<NonNullable<AgentSessionNode['endReason']>>();
    expect(contract.ACCOUNT_OPENAPI).toHaveProperty(
      'components.schemas.AgentNode.properties.endReason.x-extensible-enum',
      [...contract.AGENT_SESSION_END_REASONS]
    );
  });

  it('shows the 20 newest of 25 tokens of a node, and lists them all over two pages', async () => {
    const { treeId, lead, root } = await family();
    const newer: (typeof root.jti)[] = [root.jti];
    for (let n = 1; n < 25; n++) {
      const { jti } = await mint({
        treeId,
        nodeId: lead,
        kind: 'refresh',
        issuedAt: root.issuedAt + n * 1000,
      });
      newer.unshift(jti);
    }

    const { nodes } = await read(treeId);
    expect(nodes[0]?.tokens.map(({ jti }) => jti)).toEqual(newer.slice(0, 20));
    expect(nodes[0]).toMatchObject({ tokenCount: 25 });

    const path = `/agent-sessions/${treeId}/nodes/${lead}/tokens`;
    const page = (query = '') =>
      answered<SessionPage>(
        'account.agentSessions.nodeTokens.list',
        `${path}${query}`
      );
    const first = await page();
    const second = await page(`?cursor=${first.nextCursor}`);
    expect(second.nextCursor).toBeNull();
    expect([first.items.length, second.items.length]).toEqual([20, 5]);
    expect([...first.items, ...second.items].map(({ jti }) => jti)).toEqual(
      newer
    );
  });
});

describe('who reaches a session', () => {
  it('is the person it acts for alone: to a read of anybody else it does not exist', async () => {
    const tree = await family();
    const bob = await token(BOB);
    for (const path of [
      `/agent-sessions/${tree.treeId}`,
      `/agent-sessions/${randomUUID()}`,
      `/agent-sessions/${tree.treeId}/nodes/${tree.lead}/tokens`,
    ]) {
      const response = await call('GET', path, bob);
      expect(response.statusCode, path).toBe(404);
      expect(response.json()).toMatchObject({ code: 'not_found' });
    }
    // Nor does a node of another session of hers.
    const other = await family();
    const response = await call(
      'GET',
      `/agent-sessions/${tree.treeId}/nodes/${other.lead}/tokens`
    );
    expect(response.statusCode).toBe(404);
  });

  it('is no agent and no admin: a token of a tree is 401, and one with an act chain 403, on every route', async () => {
    const tree = await family();
    const { treeId } = tree;
    for (const [method, path] of ROUTES(tree)) {
      for (const [bearer, status, code] of [
        [await token(ADA, { treeId }), 401, 'invalid_access_token'],
        [
          await token(ADA, { treeId, act: { sub: 'lead-agent' } }),
          401,
          'invalid_access_token',
        ],
        [
          await token(ADA, { act: { sub: 'somebody' } }),
          403,
          'delegated_token_refused',
        ],
      ] as const) {
        const response = await call(method, path, bearer);
        expect(response.statusCode, `${method} ${path}`).toBe(status);
        expect(response.json()).toMatchObject({ code });
      }
    }
    expect(ended()).toEqual([]);
  });

  it('is nobody with another credential of the person, on every route (#1787)', async () => {
    const tree = await family();
    const credentials = await otherCredentials(
      app.jwtUtils,
      tokenRealm(REALM),
      { userId: ADA, clientId: 'account-console' }
    );
    for (const [method, path] of ROUTES(tree)) {
      for (const { what, bearer, status, code, on = method } of credentials) {
        if (on !== method) continue;
        const response = await call(method, path, bearer);
        expect(response.statusCode, `${method} ${path}: ${what}`).toBe(status);
        expect(response.json(), what).toMatchObject({ code });
      }
    }
    expect(ended()).toEqual([]);
    expect(events).toEqual([]);
  });
});

describe('an end', () => {
  it('of a token takes its node with everything below, leaves the rest, and is recorded with a count and no token', async () => {
    const tree = await family();
    const sibling = await mint({
      treeId: tree.treeId,
      nodeId: randomUUID(),
      kind: 'spawn',
      parentNodeId: tree.lead,
      depth: 1,
    });

    // By the first token of the node, which has another one since.
    expect(await endedNode(tree.child.jti)).toEqual({
      endedNodes: 2,
      lastTokenExpiresAt: at(
        Math.max(tree.renewed.expiresAt, tree.grandchild.expiresAt)
      ),
    });

    const gone = [tree.child, tree.renewed, tree.grandchild].map(
      ({ jti }) => jti
    );
    expect(ended().map(({ jti }) => jti)).toEqual(gone);
    expect(denylist).toEqual(new Set(gone));
    expect(gone).not.toContain(sibling.jti);
    expect(ended()[0]).toMatchObject({
      revokedBy: `user:${ADA}`,
      revokeReason: 'owner_revocation',
    });
    expect(events).toMatchObject([
      {
        type: 'urn:qauth:event:user.agent_session_ended:v1-rc.0',
        subject: { id: ADA },
        data: { treeId: tree.treeId, wholeSession: false, endedNodes: 2 },
      },
    ]);
    expect(JSON.stringify(events)).not.toContain(tree.child.jti);
  });

  it('of a token of the root is the end of the whole session', async () => {
    const tree = await family();
    expect(await endedNode(tree.root.jti)).toMatchObject({ endedNodes: 3 });
    expect(ended()).toHaveLength(store.rows.length);
    expect(events).toMatchObject([{ data: { wholeSession: true } }]);
  });

  it('counts only what had not ended, and gives no time when no token was still valid', async () => {
    const tree = await family();
    await endedNode(tree.grandchild.jti);
    expect(await endedSession(tree.treeId)).toMatchObject({ endedNodes: 2 });

    // Nothing of it works, but its refresh token does: the end is one all the same.
    const idle = await family({ expiresAt: Date.now() - 1000 });
    store.families.set(idle.treeId, {
      createdAt: Date.now(),
      sessionExpiresAt: null,
      tokenExpiresAt: Date.now() + DAY * 1000,
    });
    expect(await endedSession(idle.treeId)).toEqual({
      endedNodes: 3,
      lastTokenExpiresAt: null,
    });
  });

  it('answers a foreign, an unknown and an ended id alike, and records nothing', async () => {
    const tree = await family();
    const bob = await token(BOB);
    const answers = [
      await endedSession(tree.treeId, bob),
      await endedNode(tree.child.jti, bob),
      await endedSession(randomUUID()),
      await endedNode(randomUUID()),
    ];
    expect(ended()).toEqual([]);
    expect(denylist.size).toBe(0);
    expect(events).toEqual([]);

    await endedSession(tree.treeId);
    events = [];
    answers.push(
      await endedSession(tree.treeId),
      await endedNode(tree.child.jti)
    );
    expect(answers).toEqual(answers.map(() => NOTHING));
    expect(events).toEqual([]);
  });

  it('takes an id in capital letters, and refuses what is none', async () => {
    const tree = await family();
    const upper = tree.treeId.toUpperCase();
    expect((await read(upper)).session).toMatchObject({ treeId: tree.treeId });
    expect(await endedSession(upper)).toMatchObject({ endedNodes: 3 });
    expect(
      (await call('POST', '/agent-tokens/some-token/revoke')).json()
    ).toMatchObject({ code: 'validation_error' });
  });
});

describe('the end of every session (#1727)', () => {
  const ALL_NOTHING = { endedSessions: 0, ...NOTHING };
  const ENDED_ALL = 'urn:qauth:event:user.agent_sessions_ended:v1-rc.0';

  it('takes every live session of the person and no other, keeps the time, and is one event with counts and no token', async () => {
    const first = await family();
    const second = await family({ expiresAt: Date.now() + 9 * MINUTE });
    await endedNode(second.grandchild.jti);
    const ranOut = await family({ expiresAt: Date.now() - MINUTE });
    const bobs = await family({ userId: BOB });
    familiesOutside = 1;
    events = [];
    denylist.clear();
    const before = Date.now();

    expect(await endedEverything()).toEqual({
      endedSessions: 2,
      endedNodes: 5,
      lastTokenExpiresAt: at(second.root.expiresAt),
    });

    const treesOf = (rows: readonly LedgerRow[]) =>
      new Set(rows.map(({ treeId }) => treeId));
    expect(treesOf(ended())).toEqual(new Set([first.treeId, second.treeId]));
    expect(treesOf(store.rows.filter((row) => row.revokedAt === null))).toEqual(
      new Set([ranOut.treeId, bobs.treeId])
    );
    // The token that had ended before is there again.
    expect(denylist).toEqual(new Set(ended().map(({ jti }) => jti)));
    expect(endedEverythingAt.get(ADA)).toBeGreaterThanOrEqual(before);
    expect(events).toMatchObject([
      {
        type: ENDED_ALL,
        subject: { id: ADA },
        data: { endedSessions: 2, endedNodes: 5, endedRefreshFamilies: 1 },
      },
    ]);
    for (const { jti, treeId } of store.rows) {
      expect(JSON.stringify(events)).not.toContain(jti);
      expect(JSON.stringify(events)).not.toContain(treeId);
    }
  });

  it('keeps the time also when nothing was live, and records only an end of something', async () => {
    expect(await endedEverything()).toEqual(ALL_NOTHING);
    expect(endedEverythingAt.has(ADA)).toBe(true);
    expect(events).toEqual([]);

    familiesOutside = 2;
    expect(await endedEverything()).toEqual(ALL_NOTHING);
    expect(events).toMatchObject([
      { data: { endedSessions: 0, endedNodes: 0, endedRefreshFamilies: 2 } },
    ]);
  });

  it('answers 503, and has ended nothing, while the cache does not say whether the token is revoked', async () => {
    await family();
    const bearer = await token();
    cacheAnswers = false;

    const unchecked = await call('POST', '/agent-sessions/revoke-all', bearer);
    expect(unchecked.statusCode, unchecked.body).toBe(503);
    expect(unchecked.headers['retry-after']).toBe('5');
    expect(unchecked.json()).toMatchObject({ code: 'service_unavailable' });
    expect(ended()).toEqual([]);
    expect(endedEverythingAt.size).toBe(0);
    // A refusal stays one.
    const noToken = await call('POST', '/agent-sessions/revoke-all', 'none');
    expect(noToken.statusCode).toBe(401);

    cacheAnswers = true;
    expect(await endedEverything()).toMatchObject({ endedSessions: 1 });
  });

  it('holds one connection for a person, however many calls of theirs come together', async () => {
    await family();
    const bearers = { ada: await token(), bob: await token(BOB) };
    const transactions = vi.spyOn(app.db, 'transaction');
    let free: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      free = resolve;
    });
    const waits = vi
      .spyOn(app.repositories.users, 'lockForAgentSessionsRevoked')
      .mockImplementationOnce(() => held);

    const calls = Array.from({ length: 10 }, () =>
      call('POST', '/agent-sessions/revoke-all', bearers.ada)
    );
    await vi.waitFor(() => expect(waits).toHaveBeenCalledTimes(1));
    // Nobody else waits for her.
    const bobs = await call('POST', '/agent-sessions/revoke-all', bearers.bob);
    expect(bobs.json()).toEqual(ALL_NOTHING);
    expect(transactions).toHaveBeenCalledTimes(2);

    free();
    const answers = (await Promise.all(calls)).map((answer) => answer.json());
    expect(answers.filter(({ endedSessions }) => endedSessions === 1)).toEqual([
      expect.objectContaining({ endedNodes: 3 }),
    ]);
    expect(answers.filter(({ endedSessions }) => endedSessions === 0)).toEqual(
      Array.from({ length: 9 }, () => ALL_NOTHING)
    );
    expect(transactions).toHaveBeenCalledTimes(3);
    expect(events).toHaveLength(1);
  });

  const { id, walk } = flowWalks('authority-tree/end-all-agent-sessions');

  describe(id, () => {
    const walked = (
      given: Readonly<Record<string, string>>,
      ends: string,
      bearer?: string,
      walkEvents: readonly string[] = ['END_ALL']
    ) =>
      walk({ given, events: walkEvents, ends }, async () =>
        httpAnswer(await call('POST', '/agent-sessions/revoke-all', bearer))
      );

    it('ends the sessions, an agent in none, and nothing a second time', async () => {
      await family();
      await walked({ live: 'sessions' }, 'ended.sessions');
      familiesOutside = 1;
      await walked({ live: 'outside' }, 'ended.outside');
      await walked({ live: 'nothing' }, 'nothing_ended.none_live');
    });

    it('ends nothing for an agent’s token and for an admin’s', async () => {
      const { treeId } = await family();
      await walked(
        { token: 'ofTree' },
        'invalid_access_token.of_tree',
        await token(ADA, { treeId })
      );
      await walked(
        { token: 'delegated' },
        'delegated_token_refused.act_chain',
        await token(ADA, { act: { sub: 'admin' } })
      );
      expect(ended()).toEqual([]);
      expect(endedEverythingAt.size).toBe(0);
    });

    it('answers 503 once all has ended and the cache takes no write, and counts of 0 when asked again', async () => {
      await family();
      await family();
      cacheIsUp = false;
      await walked({}, 'service_unavailable.token_denylist', undefined, [
        'END_ALL',
        'DONE',
        'FAIL.unavailable',
      ]);
      expect(ended()).toHaveLength(store.rows.length);
      expect(endedEverythingAt.has(ADA)).toBe(true);
      expect(denylist.size).toBe(0);

      cacheIsUp = true;
      await walked({ live: 'nothing' }, 'nothing_ended.none_live');
      expect(denylist.size).toBe(store.rows.length);
      expect(events).toHaveLength(1);
    });

    it('ends nothing and keeps no time while the database fails', async () => {
      await family();
      const fault = failOnce(store.ledger, 'endTreesOf');
      await walked({}, 'server_error.store', undefined, [
        'END_ALL',
        'FAIL.server',
      ]);
      expect(fault.failed()).toBe(true);
      expect(ended()).toEqual([]);
      expect(endedEverythingAt.size).toBe(0);
      expect(events).toEqual([]);
    });
  });
});

describe('the walks of the flow', () => {
  const { id, walk } = flowWalks('authority-tree/end-agent-session');
  type Given = Readonly<Record<string, string | boolean>>;

  describe(id, () => {
    let tree: Awaited<ReturnType<typeof family>>;

    beforeEach(async () => {
      tree = await family();
    });

    const walked = (
      given: Given,
      ends: string,
      run: () => ReturnType<typeof call>,
      walkEvents: readonly string[] = ['END']
    ) =>
      walk({ given, events: walkEvents, ends }, async () =>
        httpAnswer(await run())
      );
    const end = (path: string, bearer?: string) => call('POST', path, bearer);
    const session = () => `/agent-sessions/${tree.treeId}/revoke`;
    const node = (jti = tree.child.jti) => `/agent-tokens/${jti}/revoke`;

    it('ends a session, a node and the root’s node, and nothing a second time', async () => {
      await walked({ names: 'nodeToken' }, 'ended.node', () => end(node()));
      await walked(
        { names: 'nodeToken', endedBefore: true },
        'nothing_ended.before',
        () => end(node())
      );
      await walked({}, 'ended.session', () => end(session()));
      await walked({ endedBefore: true }, 'nothing_ended.before', () =>
        end(session())
      );
      tree = await family();
      await walked({ names: 'rootToken' }, 'ended.session', () =>
        end(node(tree.root.jti))
      );
    });

    it('ends nothing for an agent’s token, for an admin’s, and for what is not theirs', async () => {
      await walked(
        { token: 'ofTree' },
        'invalid_access_token.of_tree',
        async () => end(session(), await token(ADA, { treeId: tree.treeId }))
      );
      await walked(
        { token: 'delegated' },
        'delegated_token_refused.act_chain',
        async () => end(session(), await token(ADA, { act: { sub: 'admin' } }))
      );
      for (const [names, path] of [
        ['session', session()],
        ['nodeToken', node()],
        ['rootToken', node(tree.root.jti)],
      ] as const)
        await walked(
          { names, whose: 'notTheirs' },
          'nothing_ended.not_theirs',
          async () => end(path, await token(BOB))
        );
      expect(ended()).toEqual([]);
    });

    it('answers 503 once it has ended and the cache takes no write, and a count of 0 when asked again', async () => {
      cacheIsUp = false;
      await walked(
        {},
        'service_unavailable.token_denylist',
        () => end(session()),
        ['END', 'DONE', 'DONE', 'FAIL.unavailable']
      );
      expect(ended()).toHaveLength(store.rows.length);
      expect(denylist.size).toBe(0);
      cacheIsUp = true;
      await walked({ endedBefore: true }, 'nothing_ended.before', () =>
        end(session())
      );
      expect(denylist.size).toBe(store.rows.length);
      expect(events).toHaveLength(1);
    });

    it('ends nothing while the ledger fails', async () => {
      for (const [method, passed] of [
        ['findByJti', []],
        ['endTree', ['DONE']],
      ] as const) {
        const fault = failOnce(store.ledger, method);
        await walked(
          { names: 'nodeToken' },
          'server_error.store',
          () => end(node()),
          ['END', ...passed, 'FAIL.server']
        );
        expect(fault.failed(), method).toBe(true);
      }
      expect(ended()).toEqual([]);
      expect(events).toEqual([]);
    });
  });
});
