import { randomBytes } from 'node:crypto';

import formbody from '@fastify/formbody';
import {
  createDpopService,
  createHmacDpopNonceSource,
  type DpopRedisClient,
} from '@qauth-labs/fastify-plugin-dpop';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks, type WalkPlan } from '@qauth-labs/shared-testing/flow-walk';
import { AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { decodeJwt, UnsecuredJWT } from 'jose';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

const { ENV } = vi.hoisted(() => ({
  ENV: {
    AUTHORITY_TREE_ENABLED: true,
    AGENT_BEARER_LEAF_RESOURCES: [],
    AGENT_RESOURCE_REVOCATION_WINDOWS: [],
    AGENT_TREE_MAX_LIVE_NODES: 200,
    ID_JAG_ENABLED: false,
    TOKEN_RATE_LIMIT: 60,
    TOKEN_RATE_LIMIT_LENIENT: 60,
    TOKEN_RATE_WINDOW: 60,
    FIRST_PARTY_BACKEND_PEERS: [],
  },
}));
vi.mock('../../../config/env', () => ({ env: ENV }));
vi.mock('../../helpers/user-events', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../helpers/user-events')>();
  const { checkedEmitUserEvent } = await import('../../../testing/user-events');
  return {
    ...actual,
    emitUserEvent: vi.fn(checkedEmitUserEvent(actual.userEventFor)),
  };
});
vi.mock('../../helpers/timing', () => ({
  ensureMinimumResponseTime: vi.fn().mockResolvedValue(undefined),
}));
vi.mock('../../helpers/grant-access-tokens', () => ({
  recordDelegatedAccessToken: vi.fn(async () => undefined),
}));

import {
  dpopProof,
  type DpopTestKey,
  dpopTestKey,
} from '../../../testing/admin-dpop';
import {
  CLIENT_AUTHENTICATION_TYP,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../../../testing/client-assertion';
import { clientSecretsStub } from '../../../testing/client-secrets';
import { httpAnswer } from '../../../testing/http-answer';
import { createMemoryInteractionRedis } from '../../../testing/interaction-redis';
import { memoryLedger } from '../../../testing/memory-ledger';
import { testPolicyStore } from '../../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import {
  spawnAssertion,
  type SpawnAssertionParts,
} from '../../../testing/spawn-assertion';
import { emitUserEvent } from '../../helpers/user-events';
import errorHandler from '../../plugins/error-handler';
import tokenRoute from './token';

/**
 * The walks of `authority-tree.spawn` (#1694) on the real token route, its ledger
 * and its stores held in memory: how an agent starts another under a key of its
 * own, what refuses it, in which order, and what a refusal leaves behind. And those
 * of `authority-tree.agent-task-part` (#1710): what the child, or a narrower token
 * of the agent itself, may do of what the agent may.
 * `spawn-assertion.integration.test.ts` and
 * `agent-task-part.integration.test.ts` make the same requests to a booted server,
 * where the locks are real.
 *
 * With them the exits of `core.token-exchange` that only an agent type of a server
 * with the tree on meets (#1700), and which actors a token names after each way to
 * get it.
 */

const { id, walk } = flowWalks('authority-tree/spawn');
const part = flowWalks('authority-tree/agent-task-part');
const exchange = flowWalks('core/token-exchange');

const REALM = testRealm({ id: 'realm-1' });
const ISSUER = REALM.issuer as string;
const USER = '0199f9a0-11aa-7b22-8c33-4d44e55f6601';
const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
const NOTES = 'https://api.example.com/notes';
const TASKS = 'https://api.example.com/tasks';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const AUD = ['lead', 'reviewer', 'tester', NOTES, TASKS];

type Form = Readonly<Record<string, string | readonly string[]>>;

let app: FastifyInstance;
let clientKey: ClientAssertionKey;
let leadKey: DpopTestKey;
let childKey: DpopTestKey;
let otherKey: DpopTestKey;
const nonces = createHmacDpopNonceSource({ secret: randomBytes(32) });
let clients: Map<string, Record<string, unknown>>;
let store: ReturnType<typeof memoryLedger>;
let redis: ReturnType<typeof createMemoryInteractionRedis>;
/** What the token signed last says; the ledger reads its claims from it. */
const signAccessToken = vi.fn(
  async (_realm: unknown, claims: Record<string, unknown>) =>
    signed({
      client_id: claims['clientId'],
      aud: claims['aud'],
      scope: claims['scope'],
      tree_id: claims['treeId'],
      cnf: claims['cnf'],
      act: claims['act'],
      authorization_details: claims['authorizationDetails'],
    })
);

/** A token as the routes read one: its claims, and no signature. */
function signed(claims: Record<string, unknown>): string {
  const now = Math.floor(Date.now() / 1000);
  return new UnsecuredJWT({
    sub: USER,
    token_use: 'access',
    jti: crypto.randomUUID(),
    iat: now,
    exp: now + 600,
    ...claims,
  }).encode();
}

/** An actor as the tree names an agent (ADR-014 §3), with the one before it. */
const actor = (sub: string, before?: object) => ({
  iss: ISSUER,
  sub,
  sub_profile: 'ai_agent',
  ...(before && { act: before }),
});

const agentType = (clientId: string, spawnAllowlist: string[] = []) => ({
  id: `row-${clientId}`,
  clientId,
  enabled: true,
  suspended: false,
  isAgent: true,
  maxAgentMode: 'exec',
  tokenEndpointAuthMethod: 'private_key_jwt',
  jwks: clientJwks(clientKey),
  jwksUri: null,
  audience: null,
  dynamicRegisteredAt: null,
  metadata: null,
  grantTypes: ['urn:ietf:params:oauth:grant-type:token-exchange'],
  scopes: ['read:notes', 'write:notes'],
  spawnAllowlist,
  registeredRights: { git: { actions: ['read', 'write'] } },
});

beforeAll(async () => {
  clientKey = await clientAssertionKey();
  [leadKey, childKey, otherKey] = await Promise.all([
    dpopTestKey(),
    dpopTestKey(),
    dpopTestKey(),
  ]);
});

beforeEach(async () => {
  vi.clearAllMocks();
  Object.assign(ENV, {
    AUTHORITY_TREE_ENABLED: true,
    AGENT_TREE_MAX_LIVE_NODES: 200,
  });
  redis = createMemoryInteractionRedis({ exists: async () => 0 });
  store = memoryLedger();
  clients = new Map(
    [
      agentType('lead', ['lead', 'reviewer']),
      agentType('reviewer'),
      agentType('tester'),
    ].map((row) => [row.clientId, row])
  );
  app = Fastify({ logger: false });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  app.decorate('repositories', {
    agentTokenLedger: store.ledger,
    oauthClientSecrets: clientSecretsStub(),
    oauthClients: {
      findByClientId: vi.fn(async (_realmId: string, clientId: string) =>
        clients.get(clientId)
      ),
      lockForTreeToken: vi.fn(async (_realmId: string, clientId: string) =>
        clients.get(clientId)
      ),
      agentTypesAmong: vi.fn(
        async (_realmId: string, clientIds: readonly string[]) =>
          clientIds
            .filter((clientId) => clients.get(clientId)?.['isAgent'] === true)
            .map((clientId) => ({ clientId, name: clientId }))
      ),
    },
    protectedResources: { listForRequest: vi.fn(async () => []) },
    realmScopes: { listByRealm: vi.fn(async () => []) },
    refreshTokens: { lockForIssue: vi.fn(async () => undefined) },
    tokenMappers: { listForToken: vi.fn(async () => []) },
    users: { findById: vi.fn(async () => ({ id: USER, enabled: true })) },
  } as never);
  app.decorate('db', {
    // What a transaction that fails wrote is gone.
    transaction: async (work: (tx: object) => Promise<unknown>) => {
      const before = [...store.rows];
      try {
        return await work({});
      } catch (error) {
        store.rows.splice(0, store.rows.length, ...before);
        throw error;
      }
    },
  } as never);
  app.decorate('metrics', { tokensIssued: { inc: vi.fn() } } as never);
  app.decorate(
    'dpop',
    createDpopService(redis as unknown as DpopRedisClient, {
      baseUrl: ISSUER,
      nonces: () => nonces,
    })
  );
  app.decorate('redis', redis as never);
  app.decorate('jwtUtils', {
    verifyOwnAccessToken: vi.fn(async (_realm: unknown, token: string) => {
      const { client_id, tree_id, ...claims } = decodeJwt(token);
      return { ...claims, clientId: client_id, treeId: tree_id };
    }),
    signAccessToken,
    isHybridSigningEnabled: () => false,
    getAccessTokenLifespan: () => 900,
    getRefreshTokenLifespan: () => 3600,
  } as never);
  app.decorate('policyStore', testPolicyStore() as never);
  supplyRequestRealm(app, REALM);
  await app.register(errorHandler);
  await app.register(formbody);
  await app.register(tokenRoute);
});

afterEach(async () => {
  await app.close();
});

/** An agent of the tree, with its token and its key. */
interface Agent {
  readonly clientId: string;
  readonly token: string;
  readonly key: DpopTestKey;
}

/** The root of the tree, a lead, as the code grant leaves it. */
async function root(claims: Record<string, unknown> = {}): Promise<Agent> {
  const token = signed({
    client_id: 'lead',
    aud: AUD,
    scope: 'read:notes write:notes',
    tree_id: TREE,
    cnf: { jkt: leadKey.thumbprint },
    act: actor('lead'),
    ...claims,
  });
  const { jti, iat, exp } = decodeJwt(token);
  await store.ledger.insert({
    jti: String(jti),
    treeId: TREE,
    nodeId: crypto.randomUUID(),
    realmId: REALM.id,
    userId: USER,
    kind: 'root',
    clientId: 'lead',
    instanceJkt: leadKey.thumbprint,
    scope: [],
    aud: AUD,
    authorizationDetails: claims['authorization_details'] as never,
    depth: 0,
    issuedAt: Number(iat) * 1000,
    expiresAt: Number(exp) * 1000,
  });
  return { clientId: 'lead', token, key: leadKey };
}

interface Request {
  readonly child?: string;
  /** The key of the child. */
  readonly under?: DpopTestKey;
  /** What its assertion says otherwise; `null` sends none. */
  readonly parts?: SpawnAssertionParts | null;
  /** What the form has beside the exchange and the assertion, or in place of them. */
  readonly form?: Form;
}

/** The form by which `parent` starts an agent. */
async function spawnForm(
  parent: Agent,
  { child = 'reviewer', under = childKey, parts = {}, form }: Request = {}
): Promise<Form> {
  return {
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    subject_token: parent.token,
    subject_token_type: ACCESS_TOKEN,
    ...(parts === null
      ? {}
      : {
          spawn_assertion: await spawnAssertion(
            {
              parent,
              child: { clientId: child, thumbprint: under.thumbprint },
              issuer: ISSUER,
              scope: 'read:notes write:notes',
            },
            parts
          ),
        }),
    ...form,
  };
}

/** What the token endpoint answers `form` of the agent type `child`, under `under`. */
async function send(
  form: Form,
  { child = 'reviewer', under = childKey }: Request = {}
) {
  const payload = new URLSearchParams();
  for (const [name, value] of Object.entries({
    ...form,
    ...(await clientAssertionFields(clientKey, child, ISSUER, {
      typ: CLIENT_AUTHENTICATION_TYP,
    })),
  }))
    for (const one of [value].flat()) payload.append(name, one);
  return httpAnswer(
    await app.inject({
      method: 'POST',
      url: '/token',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        dpop: await dpopProof(under, {
          method: 'POST',
          url: `${ISSUER}/token`,
          claims: { nonce: nonces.current() },
        }),
      },
      payload: payload.toString(),
    })
  );
}

const start = async (parent: Agent, request?: Request) =>
  send(await spawnForm(parent, request), request);

/** An agent `parent` has started. */
async function started(
  parent: Agent,
  { child = 'reviewer', under = childKey }: Request = {}
): Promise<Agent> {
  const answer = await start(parent, { child, under });
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  const { access_token: token } = answer.body as { access_token: string };
  vi.mocked(emitUserEvent).mockClear();
  return { clientId: child, token, key: under };
}

/** The reason of each refusal on record, but of the nonce each request first asks for. */
const reasons = () =>
  vi
    .mocked(emitUserEvent)
    .mock.calls.map(([, , data]) => data as { error?: string; reason?: string })
    .filter(({ error }) => error !== undefined && error !== 'use_dpop_nonce')
    .map(({ reason }) => reason);

const kinds = () => store.rows.map((row) => row.kind);
const used = () =>
  vi
    .mocked(redis.set)
    .mock.calls.filter(([name]) => name.startsWith('spawn-assertion:jti:'));

/** The stores of names that begin with `prefix` do not answer until the function it gives is called. */
function storeIsDown(prefix: string): () => void {
  const set = defined(vi.mocked(redis.set).getMockImplementation());
  vi.mocked(redis.set).mockImplementation(async (name, ...args) => {
    if (name.startsWith(prefix)) throw new Error('Connection is closed.');
    return set(name, ...args);
  });
  return () => vi.mocked(redis.set).mockImplementation(set);
}

const STARTED = ['EXCHANGE_TOKEN', 'DONE', 'DONE', 'DONE'];

describe(`${id}: an agent is started`, () => {
  it('starts one under a key of its own, in the tree of its parent', async () => {
    await walk({ events: STARTED, ends: 'agent_started' }, async () => {
      const lead = await root();
      const answer = await start(lead);

      expect(answer.body).not.toHaveProperty('refresh_token');
      expect(signAccessToken.mock.calls[0]?.[1]).toMatchObject({
        clientId: 'reviewer',
        treeId: TREE,
        // The resources and itself: a reviewer may start no other type (#1700).
        aud: ['reviewer', NOTES, TASKS],
        scope: 'read:notes write:notes',
        cnf: { jkt: childKey.thumbprint },
        act: actor('reviewer', actor('lead')),
        expiresNotAfter: decodeJwt(lead.token).exp,
      });
      expect(store.rows.at(-1)).toMatchObject({
        kind: 'spawn',
        depth: 1,
        parentJti: store.rows[0]?.jti,
        instanceJkt: childKey.thumbprint,
        spawnReceipt: { iss: 'lead', sub: 'reviewer' },
      });
      expect(used()).toHaveLength(1);
      return answer;
    });
  });

  it('gives a child its next token in the node it has', async () => {
    await walk(
      {
        given: { node: 'renewed' },
        events: STARTED,
        ends: 'agent_started.renewed',
      },
      async () => {
        const lead = await root();
        await started(lead);
        const answer = await start(lead);
        const [, first, second] = store.rows;
        expect(second?.nodeId).toBe(first?.nodeId);
        return answer;
      }
    );
  });

  it('starts the root of a new tree from a bound token in none', async () => {
    const lead = await root({ tree_id: undefined });
    const answer = await start(lead);

    expect(answer.status, JSON.stringify(answer.body)).toBe(200);
    expect(store.rows.at(-1)).toMatchObject({
      kind: 'root',
      depth: 0,
      originClientId: 'lead',
      spawnReceipt: { iss: 'lead', sub: 'reviewer' },
    });
  });

  it('gives a request that names no scope and no target those of the assertion', async () => {
    const claims = { scope: 'read:notes', resource: NOTES };
    await start(await root(), { parts: { claims } });
    expect(signAccessToken.mock.calls[0]?.[1]).toMatchObject({
      scope: 'read:notes',
      aud: NOTES,
    });
  });
});

describe(`${id}: the assertion`, () => {
  it.each([
    [{ assertion: 'absent' }, { parts: null }, true],
    [
      { assertion: 'absent' },
      { parts: null, form: { spawn_assertion: '' } },
      true,
    ],
    // Nothing reads it while the tree is off, whatever it is.
    [{ treeOn: false }, {}, false],
    [{ treeOn: false }, { form: { spawn_assertion: ['a', 'b'] } }, false],
  ] as const)(
    'moves no token to another key with %j (RFC 8693 §2.1)',
    async (given, request, on) => {
      ENV.AUTHORITY_TREE_ENABLED = on;
      await walk(
        {
          given,
          events: ['EXCHANGE_TOKEN'],
          ends: 'invalid_request.subject_token_key_mismatch',
        },
        async () => {
          const answer = await start(
            await root(on ? {} : { tree_id: undefined }),
            request
          );
          expect(reasons()).toEqual(['subject_token_key_mismatch']);
          return answer;
        }
      );
    }
  );

  it.each([
    [
      'withActorToken',
      'spawn_assertion_with_actor_token',
      async (): Promise<Request> => ({
        form: {
          actor_token: signed({ client_id: 'lead' }),
          actor_token_type: ACCESS_TOKEN,
        },
      }),
      {},
    ],
    [
      'subjectUnbound',
      'spawn_assertion_subject_token_unbound',
      async (): Promise<Request> => ({}),
      { cnf: undefined },
    ],
    [
      'ownKey',
      'spawn_assertion_under_own_key',
      async (): Promise<Request> => ({ child: 'lead', under: leadKey }),
      {},
    ],
    [
      'refused',
      'spawn_assertion_refused',
      async (): Promise<Request> => ({ parts: { header: { typ: 'JWT' } } }),
      {},
    ],
  ] as const)(
    'takes none that is %s, and records why',
    async (assertion, exit, request, claims) => {
      await walk(
        {
          given: { assertion },
          events: ['EXCHANGE_TOKEN'],
          ends: `invalid_request.${exit}`,
        },
        async () => {
          const lead = await root(claims);
          const answer = await start(lead, await request());
          expect(reasons()).toEqual([
            assertion === 'refused' ? 'spawn_assertion_typ' : exit,
          ]);
          expect(kinds()).toEqual(['root']);
          return answer;
        }
      );
    }
  );

  it('takes one that comes twice, or is too long, for none that holds', async () => {
    const lead = await root();
    for (const spawn_assertion of [
      ['a.b.c', 'a.b.c'],
      `a.${'b'.repeat(8192)}.c`,
    ])
      expect(
        (await start(lead, { parts: null, form: { spawn_assertion } })).body
      ).toMatchObject({ error: 'invalid_request' });
    expect(reasons()).toEqual([
      'spawn_assertion_malformed',
      'spawn_assertion_malformed',
    ]);
  });

  it('takes one once, and a second time leaves no row', async () => {
    await walk(
      {
        given: { assertion: 'used' },
        events: STARTED,
        ends: 'invalid_request.spawn_assertion_used',
      },
      async () => {
        const form = await spawnForm(await root());
        expect((await send(form)).status).toBe(200);
        vi.mocked(emitUserEvent).mockClear();

        const answer = await send(form);

        expect(reasons()).toEqual(['spawn_assertion_replayed']);
        expect(kinds()).toEqual(['root', 'spawn']);
        return answer;
      }
    );
  });

  it('asks to try again while the store of used ones is down, and takes the same one once it is back', async () => {
    await walk(
      {
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE', 'FAIL.unavailable'],
        ends: 'temporarily_unavailable.spawn_assertion_store',
      },
      async () => {
        const form = await spawnForm(await root());
        const back = storeIsDown('spawn-assertion:jti:');

        const answer = await send(form);

        expect(answer.body).not.toHaveProperty('access_token');
        expect(reasons()).toEqual(['spawn_assertion_replay_store_unavailable']);
        expect(kinds()).toEqual(['root']);
        back();
        expect((await send(form)).status).toBe(200);
        return answer;
      }
    );
  });
});

describe(`${id}: the tree`, () => {
  /** What is wrong with the tree, and the request that meets it. */
  const TREES: readonly [
    string,
    string,
    () => Promise<readonly [Agent, Request?]>,
  ][] = [
    [
      'treeEnded',
      'authority_tree_ended',
      async () => {
        const lead = await root();
        defined(store.rows[0]).revokedAt = 1;
        return [lead];
      },
    ],
    [
      'revoked',
      'spawn_node_revoked',
      async () => {
        const lead = await root();
        await started(lead);
        defined(store.rows[1]).revokedAt = 1;
        return [lead];
      },
    ],
    [
      'expired',
      'spawn_node_expired',
      async () => {
        const lead = await root();
        await started(lead);
        defined(store.rows[1]).expiresAt = Date.now() - 1;
        return [lead];
      },
    ],
    [
      'otherClient',
      'spawn_node_of_another_client',
      async () => {
        const lead = await root();
        await started(lead);
        return [lead, { child: 'lead' }];
      },
    ],
    [
      'otherParent',
      'spawn_node_of_another_parent',
      async () => {
        const lead = await root();
        await started(lead);
        return [await started(lead, { child: 'lead', under: otherKey })];
      },
    ],
    [
      'tooDeep',
      'spawn_too_deep',
      async () => {
        let parent = await root();
        for (let depth = 1; depth <= 4; depth++)
          parent = await started(parent, {
            child: 'lead',
            under: await dpopTestKey(),
          });
        return [parent];
      },
    ],
    [
      'treeFull',
      'spawn_too_many_nodes',
      async () => {
        ENV.AGENT_TREE_MAX_LIVE_NODES = 1;
        return [await root()];
      },
    ],
  ];

  it.each(TREES)(
    'takes no agent when it is %s, and leaves the assertion unused',
    async (node, exit, prepare) => {
      await walk(
        {
          given: { node },
          events: ['EXCHANGE_TOKEN', 'DONE'],
          ends: `invalid_request.${exit}`,
        },
        async () => {
          const [parent, request] = await prepare();
          const before = { rows: store.rows.length, used: used().length };

          const answer = await start(parent, request);

          expect(reasons()).toEqual([
            node === 'treeEnded' ? 'subject_token_authority_tree_ended' : exit,
          ]);
          expect(store.rows).toHaveLength(before.rows);
          expect(used()).toHaveLength(before.used);
          return answer;
        }
      );
    }
  );

  it('is asked again before the row is written, and a tree that ended since gives nothing', async () => {
    await walk(
      {
        events: ['EXCHANGE_TOKEN', 'DONE', 'FAIL.treeChanged'],
        ends: 'invalid_request.authority_tree_ended',
      },
      async () => {
        const lead = await root();
        vi.spyOn(store.ledger, 'lockRoot').mockResolvedValueOnce(undefined);

        const answer = await start(lead);

        expect(signAccessToken).toHaveBeenCalledOnce();
        expect(reasons()).toEqual(['subject_token_authority_tree_ended']);
        expect(kinds()).toEqual(['root']);
        expect(used()).toEqual([]);
        return answer;
      }
    );
  });

  it.each([
    ['read', 'findRoot', ['EXCHANGE_TOKEN', 'FAIL.server']],
    ['written', 'insert', ['EXCHANGE_TOKEN', 'DONE', 'FAIL.server']],
  ] as const)(
    'gives nothing when the ledger cannot be %s',
    async (_what, call, events) => {
      await walk({ events, ends: 'server_error.ledger' }, async () => {
        const lead = await root();
        vi.spyOn(store.ledger, call).mockRejectedValueOnce(
          new Error('the database is gone')
        );
        const answer = await start(lead);
        expect(used()).toEqual([]);
        return answer;
      });
    }
  );
});

describe(`${id}: what the operator and the assertion allow`, () => {
  it.each([
    [
      'typeNotListed',
      'actor_unauthorized.spawn_allowlist',
      'agent_type_not_in_spawn_allowlist',
      { child: 'tester' },
    ],
    [
      'widerScope',
      'invalid_scope.wider_than_assertion',
      'scope_exceeds_spawn_assertion',
      {
        parts: { claims: { scope: 'read:notes' } },
        form: { scope: 'write:notes' },
      },
    ],
    [
      'otherTarget',
      'invalid_target.outside_assertion',
      'audience_outside_spawn_assertion',
      { parts: { claims: { resource: NOTES } }, form: { resource: TASKS } },
    ],
    [
      'unlistedType',
      'invalid_target.type_not_startable',
      'audience_outside_spawn_allowlist',
      { form: { audience: 'tester' } },
    ],
  ])(
    'gives nothing for %s, and leaves the assertion unused',
    async (bounds, exit, reason, request) => {
      await walk(
        {
          given: { bounds },
          events: ['EXCHANGE_TOKEN', 'DONE'],
          ends: exit,
        },
        async () => {
          const answer = await start(await root(), request);
          expect(reasons()).toEqual([reason]);
          expect(signAccessToken).not.toHaveBeenCalled();
          expect(used()).toEqual([]);
          return answer;
        }
      );
    }
  );

  // ADR-014 §4, "Errors": one request with a fault of each group, mended one by one.
  it('tells the faults of a request in one order', async () => {
    const lead = await root();
    const wrong: Request = {
      child: 'tester',
      parts: { claims: { scope: 'read:notes', resource: NOTES } },
      form: { scope: 'write:notes', resource: TASKS },
    };
    const error = async (request: Request) =>
      ((await start(lead, request)).body as { error: string }).error;

    ENV.AGENT_TREE_MAX_LIVE_NODES = 1;
    expect(await error({ ...wrong, parts: { header: { typ: 'JWT' } } })).toBe(
      'invalid_request'
    );
    expect(await error(wrong)).toBe('invalid_request');
    ENV.AGENT_TREE_MAX_LIVE_NODES = 200;
    vi.mocked(app.repositories.users.findById).mockResolvedValueOnce(undefined);
    expect(await error(wrong)).toBe('invalid_request');
    expect(await error(wrong)).toBe('actor_unauthorized');
    const listed = { ...wrong, child: 'reviewer' };
    expect(await error(listed)).toBe('invalid_scope');
    expect(await error({ ...listed, form: { resource: TASKS } })).toBe(
      'invalid_target'
    );

    expect(reasons()).toEqual([
      'spawn_assertion_typ',
      'spawn_too_many_nodes',
      'user_not_found',
      'agent_type_not_in_spawn_allowlist',
      'scope_exceeds_spawn_assertion',
      'audience_outside_spawn_assertion',
    ]);
  });

  it('refuses a type the assertion names too, which the child may not start', async () => {
    const parts = { claims: { audience: ['reviewer', 'tester'] } };
    const answer = await start(await root(), { parts });
    expect(answer.body).toMatchObject({ error: 'invalid_target' });
    expect(reasons()).toEqual(['audience_outside_spawn_allowlist']);
  });

  it('gives a child the types of both lists, by name or without one', async () => {
    defined(clients.get('lead'))['spawnAllowlist'] = ['reviewer', 'tester'];
    defined(clients.get('reviewer'))['spawnAllowlist'] = ['tester', 'writer'];
    const lead = await root();
    await start(lead);
    await start(lead, { form: { audience: ['tester', 'reviewer'] } });
    expect(
      signAccessToken.mock.calls.map(([, claims]) => claims['aud'])
    ).toEqual([
      ['reviewer', 'tester', NOTES, TASKS],
      ['tester', 'reviewer'],
    ]);
  });

  // #1787: the `audience` of the lead may name a tester all the same.
  it('starts no type two levels down that the list of the first agent leaves out', async () => {
    defined(clients.get('reviewer'))['spawnAllowlist'] = ['tester'];
    const lead = await root();
    const reviewer = await started(lead);
    expect(decodeJwt(reviewer.token).aud).toEqual(['reviewer', NOTES, TASKS]);

    const named = await start(lead, { form: { audience: 'tester' } });
    expect(named.body).toMatchObject({ error: 'invalid_target' });
    const below = await start(reviewer, { child: 'tester', under: otherKey });
    expect(below.body).toMatchObject({ error: 'invalid_request' });

    expect(reasons()).toEqual([
      'audience_outside_spawn_allowlist',
      'subject_token_audience_mismatch',
    ]);
    expect(kinds()).toEqual(['root', 'spawn']);
  });

  it('tells a chain of four actors before the policy of the two types', async () => {
    const act = ['a', 'b', 'c', 'd'].reduce<object | undefined>(
      (inner, sub) => actor(sub, inner),
      undefined
    );
    const answer = await start(await root({ act }), { child: 'tester' });
    expect(answer.body).toMatchObject({ error: 'invalid_request' });
    expect(reasons()).toEqual(['delegation_too_deep']);
  });
});

describe(`${part.id}: what the new token may do`, () => {
  const type = AGENT_TASK_TYPE;
  const WIDGETS = 'https://git.example.com/acme/widgets';
  const GEARS = 'https://git.example.com/acme/gears';
  /** What the lead may do: all at the first two places, and less at a third. */
  const WIDE = { locations: [WIDGETS, GEARS], actions: ['read', 'write'] };
  const DOCS = { locations: ['https://docs.example.com/'], actions: ['read'] };
  const HELD = [WIDE, DOCS].map((rights) => ({
    type,
    purpose: 'Release',
    ...rights,
  }));
  const ONE = { type, locations: [WIDGETS], actions: ['read'] };
  const leadOf = (details: unknown = HELD) =>
    root({ authorization_details: details });

  /** The exchange by which a child gets a token, or the lead narrows its own, naming `objects`. */
  const naming = (
    exchange: 'child' | 'leaf',
    objects: unknown,
    form: Form = {}
  ): Request =>
    exchange === 'child'
      ? { parts: { claims: { authorization_details: objects } }, form }
      : {
          child: 'lead',
          under: leadKey,
          parts: null,
          form: {
            ...(objects === undefined
              ? {}
              : { authorization_details: JSON.stringify(objects) }),
            ...form,
          },
        };
  const NAMED = ['EXCHANGE_TOKEN', 'DONE'];
  const members = (answer: { readonly body: unknown }) =>
    answer.body as Readonly<Record<string, unknown>>;

  /** Walks the exchange `request` of `lead` makes, and holds a refusal to its reason. */
  async function walked(
    plan: WalkPlan,
    lead: Agent,
    request: Request,
    reason?: string
  ) {
    let answer: Awaited<ReturnType<typeof start>> | undefined;
    await part.walk(plan, async () => {
      answer = await start(lead, request);
      if (reason !== undefined) {
        expect(reasons()).toEqual([reason]);
        expect(signAccessToken).not.toHaveBeenCalled();
        expect(kinds()).toEqual(['root']);
        expect(used()).toEqual([]);
      }
      return answer;
    });
    return members(defined(answer));
  }

  it('gives a child what its parent named, and says which token caused it, in the answer, the claim and the row (RFC 9396 §7, §7.1)', async () => {
    const lead = await leadOf();
    const named = [{ ...ONE, purpose: 'Review the release', task: 'review' }];

    const answer = await walked(
      { events: NAMED, ends: 'child_has_its_task' },
      lead,
      naming('child', named)
    );

    const details = [{ ...named[0], caused_by: decodeJwt(lead.token).jti }];
    expect(answer['authorization_details']).toEqual(details);
    expect(
      decodeJwt(String(answer['access_token']))['authorization_details']
    ).toEqual(details);
    expect(store.rows.at(-1)).toMatchObject({
      kind: 'spawn',
      authorizationDetails: details,
      // What the parent signed, which says nothing of a token that caused it.
      spawnReceipt: { authorization_details: named },
    });
  });

  it('narrows a token to what its agent names, with the caused_by it had', async () => {
    const lead = await leadOf();
    const own = await walked(
      { given: { exchange: 'leaf' }, events: NAMED, ends: 'token_narrowed' },
      lead,
      naming('leaf', [ONE], { resource: NOTES })
    );
    expect(own['authorization_details']).toEqual([ONE]);
    expect(store.rows.at(-1)).toMatchObject({
      kind: 'narrow',
      authorizationDetails: [ONE],
      aud: [NOTES],
    });

    // A leaf of a child, which may narrow it again.
    clients.set('reviewer', agentType('reviewer', ['reviewer']));
    const child = members(await start(lead, naming('child', [ONE])));
    const reviewer = {
      clientId: 'reviewer',
      token: String(child['access_token']),
      key: childKey,
    };
    const leaf = members(
      await start(reviewer, {
        ...naming('leaf', [{ ...ONE, purpose: 'Look' }]),
        child: 'reviewer',
        under: childKey,
      })
    );
    expect(leaf['authorization_details']).toEqual([
      { ...ONE, purpose: 'Look', caused_by: decodeJwt(lead.token).jti },
    ]);
  });

  it.each<['child' | 'leaf', string, Form]>([
    ['child', 'its assertion says none', {}],
    [
      'child',
      'the parameter beside it has no value',
      { authorization_details: '' },
    ],
    ['leaf', 'the request has none', {}],
    ['leaf', 'the parameter has no value', { authorization_details: '' }],
  ])('gives a %s nothing where %s', async (exchange, _why, form) => {
    const answer = await walked(
      {
        given: { exchange, named: 'nowhere' },
        events: ['EXCHANGE_TOKEN'],
        ends: 'token_without_details',
      },
      await leadOf(),
      naming(exchange, undefined, form)
    );
    expect(answer).not.toHaveProperty('authorization_details');
    expect(decodeJwt(String(answer['access_token']))).not.toHaveProperty(
      'authorization_details'
    );
    expect(store.rows.at(-1)?.authorizationDetails).toBeUndefined();
  });

  it('takes the parameter neither beside an assertion nor for an identity assertion', async () => {
    const sent = { authorization_details: JSON.stringify([ONE]) };
    await walked(
      {
        given: { named: 'twice' },
        events: ['EXCHANGE_TOKEN'],
        ends: 'invalid_request.spawn_assertion_with_authorization_details',
      },
      await leadOf(),
      naming('child', [ONE], sent),
      'spawn_assertion_with_authorization_details'
    );
    vi.mocked(emitUserEvent).mockClear();
    store.rows.splice(0);
    await walked(
      {
        given: { exchange: 'leaf', named: 'forIdJag' },
        events: ['EXCHANGE_TOKEN'],
        ends: 'invalid_request.authorization_details_not_taken',
      },
      await leadOf(),
      naming('leaf', [ONE], {
        requested_token_type: 'urn:ietf:params:oauth:token-type:id-jag',
      }),
      'authorization_details_not_taken'
    );
  });

  describe.each(['child', 'leaf'] as const)('refuses a %s', (exchange) => {
    const refused = (
      given: WalkPlan['given'],
      reason: string,
      lead: Agent,
      objects: unknown
    ) =>
      walked(
        {
          given: { exchange, ...given },
          events: NAMED,
          ends: `invalid_authorization_details.${reason}`,
        },
        lead,
        naming(exchange, objects),
        reason
      );

    it.each<[string, unknown]>([
      ['an action the token lacks', [{ ...ONE, actions: ['read', 'delete'] }]],
      ['a place it lacks', [{ ...ONE, locations: [`${WIDGETS}-2`] }]],
      [
        'the place of one object with the action of another',
        [{ type, locations: DOCS.locations, actions: ['write'] }],
      ],
      [
        'the places of two objects',
        [{ type, locations: [WIDGETS, ...DOCS.locations], actions: ['read'] }],
      ],
      [
        'a place with a slash at its end',
        [{ ...ONE, locations: [`${WIDGETS}/`] }],
      ],
      [
        'a place in another case',
        [{ ...ONE, locations: [WIDGETS.replace('acme', 'Acme')] }],
      ],
      [
        'a percent-encoded place',
        [{ ...ONE, locations: [WIDGETS.replace('acme', '%61cme')] }],
      ],
      ['an action in another case', [{ ...ONE, actions: ['Read'] }]],
      [
        'one object too much beside a good one',
        [ONE, { ...ONE, actions: ['x'] }],
      ],
    ])('%s (RFC 9396 §8)', async (_what, objects) => {
      await refused(
        { held: 'byNone' },
        'authorization_details_exceed_subject_token',
        await leadOf(),
        objects
      );
    });

    it('whatever is named of a token that holds nothing, by its row and not by what it says', async () => {
      const lead = await leadOf();
      defined(store.rows[0]).authorizationDetails = null;
      await refused(
        { held: 'byNone' },
        'authorization_details_exceed_subject_token',
        lead,
        [ONE]
      );
    });

    it('whatever is named of a token in no tree', async () => {
      const lead = await root({ tree_id: undefined });
      for (const objects of [[ONE], [{ type, purpose: 'Look' }]]) {
        vi.mocked(emitUserEvent).mockClear();
        await refused(
          { held: 'byNone' },
          'authorization_details_exceed_subject_token',
          lead,
          objects
        );
      }
    });

    it.each<[string, unknown]>([
      ['a caused_by', [{ ...ONE, caused_by: crypto.randomUUID() }]],
      ['a session_ref', [{ ...ONE, session_ref: 'session 7' }]],
      ['another type', [{ ...ONE, type: 'payment_initiation' }]],
      ['an empty list', []],
      ['one object outside a list', ONE],
      ['null', null],
      [
        'more than 4096 bytes',
        Array(8).fill({ ...ONE, locations: ['l'.repeat(500)] }),
      ],
    ])('%s (RFC 9396 §5, §8)', async (_what, objects) => {
      await refused(
        { objects: 'notConforming' },
        'authorization_details_invalid',
        await leadOf(),
        objects
      );
    });

    it('a right its type is not registered for, or not any more, though the token holds it', async () => {
      const type = exchange === 'child' ? 'reviewer' : 'lead';
      const registered = { git: { actions: ['read'] } };
      const lead = await leadOf();
      clients.set(type, {
        ...agentType(type, ['lead', 'reviewer']),
        registeredRights: registered,
      });
      const answer = await refused(
        { rights: 'outside' },
        'outside_registered_rights',
        lead,
        [{ ...ONE, actions: ['read', 'write'] }]
      );
      expect(JSON.stringify(answer)).not.toContain('write');
      // What is left of its rights is given.
      expect((await start(lead, naming(exchange, [ONE]))).status).toBe(200);
    });
  });

  it('refuses a client that is no agent type', async () => {
    clients.set('aide', { ...agentType('aide'), maxAgentMode: null });
    const own = await root({
      client_id: 'aide',
      aud: ['aide'],
      authorization_details: HELD,
    });
    defined(store.rows[0]).clientId = 'aide';
    await walked(
      {
        given: { exchange: 'leaf', asker: 'otherClient' },
        events: NAMED,
        ends: 'invalid_authorization_details.authorization_details_not_agent_type',
      },
      own,
      { ...naming('leaf', [ONE]), child: 'aide' },
      'authorization_details_not_agent_type'
    );
  });

  it('takes no rights that an agent names itself of a token another holds under no key', async () => {
    const lead = await root({ cnf: undefined, authorization_details: HELD });
    defined(store.rows[0]).instanceJkt = null;
    const unsigned = { ...naming('leaf', [ONE]), child: 'reviewer' };
    await walked(
      {
        given: { exchange: 'unsigned' },
        events: NAMED,
        ends: 'invalid_authorization_details.authorization_details_not_narrow',
      },
      lead,
      { ...unsigned, under: childKey },
      'authorization_details_not_narrow'
    );
    // Such an exchange gives a token without any, as before.
    const without = await start(lead, { parts: null });
    expect(without.status, JSON.stringify(without.body)).toBe(200);
    expect(without.body).not.toHaveProperty('authorization_details');
  });

  it('gives nothing when the row of the token cannot be read', async () => {
    await part.walk(
      {
        events: ['EXCHANGE_TOKEN', 'FAIL.server'],
        ends: 'server_error.ledger',
      },
      async () => {
        const lead = await leadOf();
        const find = store.ledger.findByJti;
        // The tree is asked first, and answers.
        vi.spyOn(store.ledger, 'findByJti')
          .mockImplementationOnce(find)
          .mockRejectedValueOnce(new Error('the database is gone'));
        const answer = await start(lead, naming('child', [ONE]));
        expect(kinds()).toEqual(['root']);
        expect(used()).toEqual([]);
        return answer;
      }
    );
  });

  it('reads nothing while the tree is off, whatever it is', async () => {
    ENV.AUTHORITY_TREE_ENABLED = false;
    for (const authorization_details of ['', '[{', JSON.stringify([ONE])])
      await part.walk(
        {
          given: { treeOn: false, exchange: 'leaf' },
          events: ['EXCHANGE_TOKEN'],
          ends: 'exchangeGoesOn',
        },
        async () => {
          const answer = await start(await root({ tree_id: undefined }), {
            ...naming('leaf', undefined, { authorization_details }),
          });
          expect(answer.status, JSON.stringify(answer.body)).toBe(200);
          expect(answer.body).not.toHaveProperty('authorization_details');
        }
      );
  });

  // ADR-014 §4, "Errors": what is invalid_request is told first.
  it('tells a fault of the request, the tree or the person before one of the details', async () => {
    const lead = await leadOf();
    const wrong = naming('child', [{ ...ONE, caused_by: 'x' }]);
    const error = async (request: Request) =>
      members(await start(lead, request))['error'];

    ENV.AGENT_TREE_MAX_LIVE_NODES = 1;
    expect(await error(wrong)).toBe('invalid_request');
    ENV.AGENT_TREE_MAX_LIVE_NODES = 200;
    vi.mocked(app.repositories.users.findById).mockResolvedValueOnce(undefined);
    expect(await error(wrong)).toBe('invalid_request');
    expect(await error({ ...wrong, child: 'tester' })).toBe(
      'actor_unauthorized'
    );
    expect(await error(wrong)).toBe('invalid_authorization_details');
  });
});

describe('the actors of a tree (ADR-014 §4, #1700)', () => {
  /** `agent`'s exchange of its own token under its own key. */
  const narrow = (agent: Agent, form?: Form) =>
    start(agent, {
      child: agent.clientId,
      under: agent.key,
      parts: null,
      form,
    });

  async function narrowed(agent: Agent): Promise<Agent> {
    const answer = await narrow(agent);
    expect(answer.status, JSON.stringify(answer.body)).toBe(200);
    const { access_token: token } = answer.body as { access_token: string };
    vi.mocked(emitUserEvent).mockClear();
    return { ...agent, token };
  }

  /** The `act` of a token, as JSON text. */
  const actors = ({ token }: Agent) => JSON.stringify(decodeJwt(token)['act']);

  it('grow with each other type alone: a narrow and a child of the same type leave them as they are', async () => {
    // A type further down is on the list of each one above it.
    defined(clients.get('lead'))['spawnAllowlist'] = [
      'lead',
      'reviewer',
      'tester',
    ];
    defined(clients.get('reviewer'))['spawnAllowlist'] = ['tester'];
    const lead = await root();
    const teammate = await started(lead, { child: 'lead', under: otherKey });
    const reviewer = await started(teammate);
    const tester = await started(reviewer, {
      child: 'tester',
      under: await dpopTestKey(),
    });

    for (const same of [teammate, await narrowed(lead)])
      expect(actors(same)).toBe(actors(lead));
    expect(actors(await narrowed(reviewer))).toBe(actors(reviewer));
    expect(decodeJwt(tester.token)['act']).toEqual(
      actor('tester', actor('reviewer', actor('lead')))
    );
    expect(store.rows.map(({ kind, depth }) => [kind, depth])).toEqual([
      ['root', 0],
      ['spawn', 1],
      ['spawn', 2],
      ['spawn', 3],
      ['narrow', 0],
      ['narrow', 2],
    ]);
  });

  it('are as many at four leads below a lead, and the fifth is too deep all the same', async () => {
    const lead = await root();
    let last = lead;
    for (let depth = 1; depth <= 4; depth++)
      last = await started(last, { child: 'lead', under: await dpopTestKey() });

    expect(actors(last)).toBe(actors(lead));
    await start(last, { child: 'lead', under: otherKey });
    expect(reasons()).toEqual(['spawn_too_deep']);
  });

  it('keep the audience of a token that is narrowed, its types among it', async () => {
    const lead = await root();
    await narrow(lead);
    await narrow(lead, { audience: ['lead', 'tester'] });
    expect(
      signAccessToken.mock.calls.map(([, claims]) => claims['aud'])
    ).toEqual([AUD, ['lead', 'tester']]);
  });

  it(`${exchange.id}: refuses the ninth narrow in a row, and writes no row`, async () => {
    await exchange.walk(
      {
        given: { subject: 'narrowedTooOften' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE'],
        ends: 'invalid_request.subject_token_narrowed_too_often',
      },
      async () => {
        let last = await root();
        for (let times = 1; times <= 8; times++) last = await narrowed(last);
        const before = store.rows.length;

        const answer = await narrow(last);

        expect(reasons()).toEqual(['narrowed_too_often']);
        expect(store.rows).toHaveLength(before);
        return answer;
      }
    );
  });

  describe(`${exchange.id}: a token in no tree`, () => {
    /** What `reviewer` gets for the token of an ordinary app that names it and a tester, in which it may name `audience`. */
    async function fromAnApp(form?: Form) {
      clients.set('app', {
        ...agentType('app'),
        isAgent: false,
        maxAgentMode: null,
      });
      const token = signed({
        client_id: 'app',
        aud: ['reviewer', 'tester', NOTES],
        scope: 'read:notes',
      });
      return start(
        { clientId: 'app', token, key: otherKey },
        { parts: null, form }
      );
    }

    it('gives an agent type no audience of a type it may not start', async () => {
      await exchange.walk(
        {
          given: { delegation: 'unlistedType' },
          events: ['EXCHANGE_TOKEN', 'DONE', 'DONE'],
          ends: 'invalid_target.type_not_startable',
        },
        async () => {
          const answer = await fromAnApp({ audience: 'tester' });
          expect(reasons()).toEqual(['audience_outside_spawn_allowlist']);
          expect(signAccessToken).not.toHaveBeenCalled();
          return answer;
        }
      );
    });

    it('starts a tree whose root leaves such a type out when nobody named it', async () => {
      expect((await fromAnApp()).status).toBe(200);
      expect(signAccessToken.mock.calls[0]?.[1]).toMatchObject({
        aud: ['reviewer', NOTES],
        act: actor('reviewer'),
      });
      expect(kinds()).toEqual(['root']);
    });

    it('holds an agent type to its list for its own token too, which is no narrow', async () => {
      const lead = await root({ tree_id: undefined });
      await start(lead, { child: 'lead', under: leadKey, parts: null });
      expect(signAccessToken.mock.calls[0]?.[1]).toMatchObject({
        aud: ['lead', 'reviewer', NOTES, TASKS],
      });
    });
  });

  it(`${exchange.id}: refuses an actor token that has actors of its own`, async () => {
    await exchange.walk(
      {
        given: { actor: 'delegated' },
        events: ['EXCHANGE_TOKEN', 'DONE', 'DONE', 'DONE'],
        ends: 'invalid_request.actor_token_delegated',
      },
      async () => {
        const lead = await root();
        const answer = await narrow(lead, {
          actor_token: lead.token,
          actor_token_type: ACCESS_TOKEN,
        });
        expect(reasons()).toEqual(['actor_token_delegated']);
        expect(kinds()).toEqual(['root']);
        return answer;
      }
    );
  });
});
