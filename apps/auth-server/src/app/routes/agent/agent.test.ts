import { generateKeyPairSync, randomUUID } from 'node:crypto';

import formbody from '@fastify/formbody';
import rateLimit from '@fastify/rate-limit';
import {
  createDpopService,
  type DpopRedisClient,
} from '@qauth-labs/fastify-plugin-dpop';
import { jwtPlugin } from '@qauth-labs/fastify-plugin-jwt';
import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { decodeJwt } from 'jose';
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
  ENV: { NODE_ENV: 'test', AUTHORITY_TREE_ENABLED: true },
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
import { failOnce } from '../../../testing/flow-faults';
import { httpAnswer } from '../../../testing/http-answer';
import { createMemoryInteractionRedis } from '../../../testing/interaction-redis';
import { type LedgerRow, memoryLedger } from '../../../testing/memory-ledger';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { API_FAMILY_AUDIENCES } from '../../api-conventions/families';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { tokenRealm } from '../../helpers/realm-url';
import { requestRealm } from '../../helpers/request-realm';
import { emitUserEvent } from '../../helpers/user-events';
import errorHandler from '../../plugins/error-handler';
import agentRoutes, { autoPrefix } from './index';

/**
 * The API of an Authority Tree's nodes (#1712), with the walks of
 * `authority-tree.node-revocation`: real tokens, assertions and proofs, behind the
 * real token guard, the real DPoP verifier and the real error handler, over a ledger
 * and a denylist in memory. What only a database can prove is in
 * `authority-tree-node-revocation.integration.test.ts`.
 */

const { id, walk } = flowWalks('authority-tree/node-revocation');

const ISSUER = 'https://auth.test.example.com';
const REALM = testRealm({
  id: 'aaaaaaaa-0000-4000-8000-00000000000a',
  issuer: ISSUER,
});
const USER = '11111111-1111-4111-8111-111111111111';
const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
const OTHER_TREE = '7f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
const LEAD = 'lead';
const REVIEWER = 'reviewer';

let app: FastifyInstance;
let store: ReturnType<typeof memoryLedger>;
let redis: ReturnType<typeof createMemoryInteractionRedis>;
/** The denylist: the `jti` of each token on it. */
let denylist: Set<string>;
/** Whether the cache takes an entry of the denylist. */
let denylistIsUp: boolean;
/** Whether this process's copy of the denylist of signing keys is current. */
let signingKeysAreCurrent: boolean;
/** The clients of the realm, by `client_id`. */
let clients: Map<string, Record<string, unknown>>;
let user: Record<string, unknown> | undefined;
/** The assertion key of each client. */
const keys: Record<string, ClientAssertionKey> = {};
let strangerKey: DpopTestKey;

beforeAll(async () => {
  for (const client of [LEAD, REVIEWER])
    keys[client] = await clientAssertionKey();
  strangerKey = await dpopTestKey();
});

const agentType = (clientId: string) => ({
  id: `row-${clientId}`,
  clientId,
  enabled: true,
  suspended: false,
  createdAt: 0,
  isAgent: true,
  maxAgentMode: 'exec',
  tokenEndpointAuthMethod: 'private_key_jwt',
  jwks: clientJwks(defined(keys[clientId])),
  jwksUri: null,
  metadata: null,
});

beforeEach(async () => {
  vi.clearAllMocks();
  ENV.AUTHORITY_TREE_ENABLED = true;
  store = memoryLedger();
  denylist = new Set();
  denylistIsUp = true;
  signingKeysAreCurrent = true;
  clients = new Map([LEAD, REVIEWER].map((name) => [name, agentType(name)]));
  user = { id: USER, enabled: true };
  redis = createMemoryInteractionRedis({
    exists: async (key: string) => Number(denylist.has(keyed(key))),
    pipeline: () => {
      const queued: string[] = [];
      return {
        setex: (key: string) => queued.push(key),
        exec: async () =>
          queued.map((key) => {
            if (!denylistIsUp) return [new Error('READONLY'), undefined];
            denylist.add(keyed(key));
            return [null, 'OK'];
          }),
      };
    },
  });
  const signer = createTestSigner();
  await signer.addRealm({
    id: REALM.id,
    issuer: ISSUER,
    ed25519PrivateKey: generateKeyPairSync('ed25519')
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString(),
  });
  app = Fastify({ logger: false });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  app.decorate('repositories', {
    agentTokenLedger: store.ledger,
    oauthClients: {
      findByClientId: async (_realmId: string, clientId: string) =>
        clients.get(clientId),
    },
    refreshTokens: { lockForRevocation: async () => undefined },
    users: { findById: async () => user },
  } as never);
  app.decorate('db', {
    // What a transaction that fails wrote is gone.
    transaction: async (work: (tx: object) => Promise<unknown>) => {
      const before = store.rows.map((row) => ({ ...row }));
      try {
        return await work({});
      } catch (error) {
        store.rows.splice(0, store.rows.length, ...before);
        throw error;
      }
    },
  } as never);
  app.decorate('redis', redis as never);
  app.decorate(
    'dpop',
    createDpopService(redis as unknown as DpopRedisClient, { baseUrl: ISSUER })
  );
  supplyRequestRealm(app, REALM);
  await app.register(jwtPlugin, {
    signer: signer.signer,
    requestRealm: (request) => tokenRealm(requestRealm(request)),
    accessTokenLifespan: 300,
    refreshTokenLifespan: 86_400,
    isTokenRevoked: async (jti) => denylist.has(String(jti)),
    keyDenylist: {
      isCurrent: () => signingKeysAreCurrent,
      isDenied: () => false,
    },
  });
  await app.register(rateLimit, {
    max: 1_000_000,
    timeWindow: 60_000,
    keyGenerator: realmRateLimitKey,
  });
  await app.register(errorHandler);
  await app.register(formbody);
  await app.register(agentRoutes, { prefix: autoPrefix });
  await app.ready();
});

afterEach(async () => {
  vi.restoreAllMocks();
  await app.close();
});

/** The `jti` at the end of a key of the denylist. */
const keyed = (key: string) => defined(key.split(':').at(-1));

interface Held {
  readonly token: string;
  readonly key: DpopTestKey;
  readonly client: string;
  readonly row: LedgerRow;
}

type Claims = Parameters<FastifyInstance['jwtUtils']['signAccessToken']>[1];

/** A token bound to a key, as the token endpoint gives one. */
function signed(
  key: DpopTestKey,
  claims: Partial<Claims> & { readonly treeId?: string } = {}
): Promise<string> {
  const token = {
    sub: USER,
    clientId: LEAD,
    aud: [LEAD],
    treeId: TREE,
    cnf: { jkt: key.thumbprint },
    ...claims,
  };
  return app.jwtUtils.signAccessToken(tokenRealm(REALM), token);
}

/** A token of a tree with its row: in the node of `joins`, or in a new one under `parent`. */
async function mint(
  kind: LedgerRow['kind'],
  {
    joins,
    parent,
    client = joins?.client ?? LEAD,
    treeId = TREE,
    key,
  }: {
    readonly joins?: Held;
    readonly parent?: Held;
    readonly client?: string;
    readonly treeId?: string;
    /** The key it is bound to: that of `joins`, or a new one. */
    readonly key?: DpopTestKey;
  } = {}
): Promise<Held> {
  const held = key ?? joins?.key ?? (await dpopTestKey());
  const token = await signed(held, { clientId: client, treeId });
  const { jti, exp } = decodeJwt(token);
  const row = await store.ledger.insert({
    jti: String(jti),
    treeId,
    nodeId: joins?.row.nodeId ?? randomUUID(),
    realmId: REALM.id,
    userId: USER,
    kind,
    clientId: client,
    instanceJkt: held.thumbprint,
    parentJti: parent?.row.jti,
    parentNodeId: parent?.row.nodeId,
    scope: [],
    aud: [],
    depth: 0,
    issuedAt: Date.now(),
    expiresAt: Number(exp) * 1000,
  });
  return { token, key: held, client, row };
}

/** A root that was refreshed under another key, two children, one renewed, and a grandchild of another type. */
async function family(treeId = TREE) {
  const root = await mint('root', { treeId });
  const refreshed = await mint('refresh', {
    treeId,
    joins: root,
    key: await dpopTestKey(),
  });
  const child = await mint('spawn', { treeId, parent: root });
  const renewed = await mint('spawn', {
    treeId,
    joins: child,
    parent: refreshed,
  });
  const narrowed = await mint('narrow', {
    treeId,
    joins: renewed,
    parent: renewed,
  });
  const grandchild = await mint('spawn', {
    treeId,
    parent: narrowed,
    client: REVIEWER,
  });
  const sibling = await mint('spawn', { treeId, parent: refreshed });
  return { root, refreshed, child, renewed, narrowed, grandchild, sibling };
}

const tokenPath = (jti: string) => `${autoPrefix}/tokens/${jti}/revoke`;
const treePath = (treeId: string) => `${autoPrefix}/sessions/${treeId}/revoke`;
const pathOf = ({ row }: Held) => tokenPath(row.jti);

const assertion = (
  client: string,
  claims: Parameters<typeof clientAssertionFields>[3] = {}
): Promise<Record<string, string>> =>
  clientAssertionFields(defined(keys[client]), client, ISSUER, {
    typ: CLIENT_AUTHENTICATION_TYP,
    ...claims,
  });

const proofOf = (
  { token, key }: Pick<Held, 'token' | 'key'>,
  path: string,
  claims: Readonly<Record<string, unknown>> = {}
) =>
  dpopProof(key, {
    method: 'POST',
    url: `${ISSUER}${path}`,
    accessToken: token,
    claims,
  });

/** What a request says otherwise than the node `by` would. */
interface Otherwise {
  /** The form; a new assertion of the node's type. */
  readonly form?: Readonly<Record<string, string>>;
  /** Headers in place of the node's; `undefined` leaves one out. */
  readonly headers?: Readonly<Record<string, string | undefined>>;
  readonly address?: string;
}

/** What the node `by` is answered at `path`. */
async function ask(
  by: Held,
  path: string,
  { form, headers = {}, address = '192.0.2.1' }: Otherwise = {}
) {
  const sent = {
    'content-type': 'application/x-www-form-urlencoded',
    authorization: `DPoP ${by.token}`,
    dpop: await proofOf(by, path),
    ...headers,
  };
  return httpAnswer(
    await app.inject({
      method: 'POST',
      url: path,
      remoteAddress: address,
      headers: Object.fromEntries(
        Object.entries(sent).filter(
          (header): header is [string, string] => header[1] !== undefined
        )
      ),
      payload: new URLSearchParams(
        form ?? (await assertion(by.client))
      ).toString(),
    })
  );
}

const jtis = (tokens: readonly Held[]) =>
  tokens.map(({ row }) => row.jti).sort();
/** The tokens the ledger has revoked. */
const ended = () =>
  store.rows
    .filter(({ revokedAt }) => revokedAt !== null)
    .map(({ jti }) => jti)
    .sort();
const everything = () => store.rows.map(({ jti }) => jti).sort();
const denied = () => [...denylist].sort();
/** What the events say: of whom a revocation was, or why a request was refused. */
const recorded = () =>
  vi
    .mocked(emitUserEvent)
    .mock.calls.map(([, type, data, options]) =>
      type === 'urn:qauth:event:token.revoked:v1-rc.0'
        ? { userId: options?.userId, clientId: options?.clientId }
        : data
    );
const nothingEnded = () => {
  expect(ended()).toEqual([]);
  expect(denied()).toEqual([]);
};

/** The events of the walk until the node is known. */
const KNOWN = ['ASK', 'DONE', 'DONE', 'DONE'];
const ENDED = [...KNOWN, 'DONE', 'DONE', 'DONE'];

describe(`${id}: what a node may end`, () => {
  it('ends a node below it with everything that one started, whichever token of it is named', async () => {
    for (const name of ['child', 'renewed', 'narrowed'] as const) {
      store.rows.splice(0);
      denylist.clear();
      vi.mocked(emitUserEvent).mockClear();
      await walk(
        { given: { caller: 'root' }, events: ENDED, ends: 'ended.node' },
        async () => {
          const tree = await family();
          const answer = await ask(tree.root, pathOf(tree[name]));

          const { child, renewed, narrowed, grandchild } = tree;
          expect(ended()).toEqual(jtis([child, renewed, narrowed, grandchild]));
          expect(denied()).toEqual(ended());
          expect(recorded()).toEqual([{ userId: USER, clientId: LEAD }]);
          expect(child.row).toMatchObject({
            revokedBy: `node:${tree.root.row.nodeId}`,
            revokeReason: 'node_revocation',
          });
          return answer;
        }
      );
    }
  });

  it('ends one that a node it started started', async () => {
    await walk({ events: ENDED, ends: 'ended.node' }, async () => {
      const tree = await family();
      const answer = await ask(tree.child, pathOf(tree.grandchild));
      expect(ended()).toEqual(jtis([tree.grandchild]));
      return answer;
    });
  });

  it('ends itself, and leaves the one that started it and the one beside it', async () => {
    await walk(
      { given: { names: 'ownNode' }, events: ENDED, ends: 'ended.node' },
      async () => {
        const tree = await family();
        const answer = await ask(tree.renewed, pathOf(tree.child));

        const { child, renewed, narrowed, grandchild } = tree;
        expect(ended()).toEqual(jtis([child, renewed, narrowed, grandchild]));
        return answer;
      }
    );
  });

  it.each([
    [
      'its tree_id',
      'ownTree',
      () => treePath(TREE),
      { nodeId: undefined, jti: undefined },
    ],
    [
      'its tree_id in capitals',
      'ownTree',
      () => treePath(TREE.toUpperCase()),
      { nodeId: undefined, jti: undefined },
    ],
    [
      'the jti of a token of its own node',
      'ownNode',
      ({ refreshed }: Awaited<ReturnType<typeof family>>) => pathOf(refreshed),
      undefined,
    ],
  ] as const)(
    'ends the whole tree for the root that names %s',
    async (_, names, path, ending) => {
      const endTree = vi.spyOn(store.ledger, 'endTree');
      await walk(
        { given: { caller: 'root', names }, events: ENDED, ends: 'ended.tree' },
        async () => {
          const tree = await family();
          const answer = await ask(tree.root, path(tree));
          expect(ended()).toEqual(everything());
          expect(denied()).toEqual(ended());
          expect(recorded()).toEqual([{ userId: USER, clientId: LEAD }]);
          return answer;
        }
      );
      if (ending !== undefined) {
        const [asked] = defined(endTree.mock.calls[0]);
        expect({ nodeId: asked.nodeId, jti: asked.jti }).toEqual(ending);
      }
    }
  );

  it('knows the root by its node, whatever key it proves', async () => {
    const tree = await family();
    expect((await ask(tree.refreshed, treePath(TREE))).status).toBe(200);
    expect(ended()).toEqual(everything());
  });

  it('takes a token that a node narrowed for itself', async () => {
    const tree = await family();
    expect((await ask(tree.narrowed, pathOf(tree.grandchild))).status).toBe(
      200
    );
    expect(ended()).toEqual(jtis([tree.grandchild]));
  });

  it('is answered the same for a node that has ended, and the denylist is written again', async () => {
    await walk(
      {
        given: { caller: 'root', endedBefore: true },
        events: ENDED,
        ends: 'ended.before',
      },
      async () => {
        const tree = await family();
        await ask(tree.root, pathOf(tree.child));
        const first = ended();
        denylist.clear();
        const answer = await ask(tree.root, pathOf(tree.grandchild));

        expect(ended()).toEqual(first);
        expect(denied()).toEqual(first);
        expect(recorded()).toEqual([
          { userId: USER, clientId: LEAD },
          { userId: null, clientId: LEAD },
        ]);
        return answer;
      }
    );
  });

  it('has ended the node although the denylist cannot be written, and a retry writes it', async () => {
    let tree: Awaited<ReturnType<typeof family>> | undefined;
    await walk(
      {
        given: { caller: 'root' },
        events: [...KNOWN, 'DONE', 'DONE', 'FAIL.unavailable'],
        ends: 'temporarily_unavailable.token_denylist',
      },
      async () => {
        tree = await family();
        denylistIsUp = false;
        const answer = await ask(tree.root, pathOf(tree.sibling));
        expect(ended()).toEqual(jtis([tree.sibling]));
        expect(denied()).toEqual([]);
        return answer;
      }
    );
    denylistIsUp = true;
    const { root, sibling } = defined(tree);
    expect((await ask(root, pathOf(sibling))).status).toBe(200);
    expect(denied()).toEqual(jtis([sibling]));
  });
});

describe(`${id}: what a node may not end`, () => {
  type Family = Awaited<ReturnType<typeof family>>;
  it.each<[string, string, (tree: Family, other: Family) => string]>([
    ['the one that started it', 'other', ({ root }) => pathOf(root)],
    [
      'another token of that one',
      'other',
      ({ refreshed }) => pathOf(refreshed),
    ],
    ['the one beside it', 'other', ({ sibling }) => pathOf(sibling)],
    ['its tree', 'ownTree', () => treePath(TREE)],
    ['another tree', 'other', () => treePath(OTHER_TREE)],
    [
      'the same place in another tree',
      'other',
      (_, { child }) => pathOf(child),
    ],
    ['its own tree as a token', 'other', () => tokenPath(TREE)],
    ['an unknown jti', 'other', () => tokenPath(randomUUID())],
    ['a malformed jti', 'other', () => tokenPath('not-a-uuid')],
    ['a jti with a quote in it', 'other', () => tokenPath("'%20or%20true--")],
    ['a malformed tree_id', 'other', () => treePath('not-a-uuid')],
  ])(
    'answers 200 and ends nothing for a child that names %s',
    async (_, names, path) => {
      await walk(
        {
          given: { names },
          events: [...KNOWN, 'DONE', 'DONE'],
          ends: 'nothing_ended.not_its_to_end',
        },
        async () => {
          const tree = await family();
          const other = await family(OTHER_TREE);
          const answer = await ask(tree.child, path(tree, other));
          nothingEnded();
          expect(recorded()).toEqual([{ userId: null, clientId: LEAD }]);
          return answer;
        }
      );
    }
  );

  it('ends nothing of another tree of the same type and person for its root either', async () => {
    const tree = await family();
    const other = await family(OTHER_TREE);
    for (const path of [
      pathOf(other.root),
      pathOf(other.child),
      treePath(OTHER_TREE),
    ])
      expect((await ask(tree.root, path)).status).toBe(200);
    nothingEnded();
  });
});

describe(`${id}: who is no node`, () => {
  /** A request of the child that names the grandchild, which it may end, but for what `change` says. */
  async function refusedRequest(
    change: (
      tree: Awaited<ReturnType<typeof family>>,
      path: string
    ) => Promise<Otherwise & { readonly by?: Held }>
  ) {
    const tree = await family();
    const path = pathOf(tree.grandchild);
    const { by = tree.child, ...otherwise } = await change(tree, path);
    const before = ended();
    const answer = await ask(by, path, otherwise);
    expect(ended()).toEqual(before);
    expect(denied()).toEqual([]);
    return answer;
  }

  it.each<
    [
      string,
      (
        tree: Awaited<ReturnType<typeof family>>
      ) => Promise<Otherwise & { readonly by?: Held }>,
    ]
  >([
    [
      'a client secret in the body',
      async () => ({ form: { client_id: LEAD, client_secret: 'secret' } }),
    ],
    [
      'a client secret in a Basic header',
      async () => ({
        form: {},
        headers: {
          authorization: `Basic ${Buffer.from(`${LEAD}:secret`).toString('base64')}`,
        },
      }),
    ],
    [
      'a client secret beside an assertion',
      async () => ({
        form: { ...(await assertion(LEAD)), client_secret: 'secret' },
      }),
    ],
    ['its client_id alone', async () => ({ form: { client_id: LEAD } })],
    ['no client', async () => ({ form: {} })],
    [
      'half an assertion',
      async () => ({
        form: {
          client_assertion: defined(
            (await assertion(LEAD))['client_assertion']
          ),
        },
      }),
    ],
    [
      'an assertion without its explicit type',
      async () => ({ form: await assertion(LEAD, { typ: 'JWT' }) }),
    ],
    [
      'an assertion that lives five minutes',
      async () => ({ form: await assertion(LEAD, { lifetimeSeconds: 300 }) }),
    ],
    [
      'an assertion for this address and not the issuer',
      async () => ({
        form: await assertion(LEAD, { audience: `${ISSUER}${autoPrefix}` }),
      }),
    ],
    [
      'the assertion of a client that is no agent type',
      async () => {
        clients.set(LEAD, { ...agentType(LEAD), maxAgentMode: null });
        return {};
      },
    ],
    [
      'the assertion of a suspended client',
      async () => {
        clients.set(LEAD, { ...agentType(LEAD), suspended: true });
        return {};
      },
    ],
  ])('lets nobody in with %s', async (_, change) => {
    await walk(
      {
        given: { client: 'unproven' },
        events: ['ASK'],
        ends: 'invalid_client.node',
      },
      async () => {
        const answer = await refusedRequest(change);
        // The bare code: no reason says what is wrong with the client.
        expect(answer.body).not.toHaveProperty('detail');
        expect(recorded()).toEqual([
          { error: 'invalid_client', reason: 'client_authentication_failed' },
        ]);
        return answer;
      }
    );
  });

  it('refuses an assertion that was used before', async () => {
    const form = await assertion(LEAD);
    const tree = await family();
    const path = tokenPath(randomUUID());
    expect((await ask(tree.child, path, { form })).status).toBe(200);
    expect(
      await ask(tree.child, pathOf(tree.grandchild), { form })
    ).toMatchObject({ status: 401, body: { code: 'invalid_client' } });
    nothingEnded();
  });

  it('asks for a token bound to a key where there is none, or one sent as Bearer', async () => {
    await walk(
      {
        given: { token: 'missing' },
        events: ['ASK', 'DONE'],
        ends: 'unauthorized.no_token',
      },
      async () => {
        const answer = await refusedRequest(async () => ({
          headers: { authorization: undefined },
        }));
        expect(answer.headers['WWW-Authenticate']).toMatch(/^DPoP algs="ES256/);
        return answer;
      }
    );
    await walk(
      {
        given: { token: 'bearer' },
        events: ['ASK', 'DONE'],
        ends: 'invalid_access_token.bearer',
      },
      async () => {
        const answer = await refusedRequest(async ({ child }) => ({
          headers: { authorization: `Bearer ${child.token}` },
        }));
        expect(answer.headers['WWW-Authenticate']).toMatch(
          /^DPoP error="invalid_token", .*algs="ES256/
        );
        return answer;
      }
    );
  });

  it('refuses a token of a tree that is bound to no key', async () => {
    const answer = await refusedRequest(async () => ({
      headers: {
        authorization: `DPoP ${await signed(strangerKey, { cnf: undefined })}`,
      },
    }));
    expect(answer).toMatchObject({
      status: 401,
      body: { code: 'invalid_access_token' },
    });
  });

  it.each<
    [
      string,
      string,
      (
        tree: Awaited<ReturnType<typeof family>>
      ) => Promise<Otherwise & { readonly by?: Held }>,
    ]
  >([
    [
      'of another agent type',
      'token_of_another_client',
      async () => ({ form: await assertion(REVIEWER) }),
    ],
    [
      "of the person's own account API",
      'token_of_another_client',
      async ({ child }) => {
        const token = await signed(child.key, {
          clientId: 'account-console',
          aud: API_FAMILY_AUDIENCES.account,
          treeId: undefined,
        });
        return { by: { ...child, token } };
      },
    ],
    [
      'of this type in no tree',
      'authority_tree_token_unknown',
      async ({ child }) => {
        const token = await signed(child.key, { treeId: undefined });
        return { by: { ...child, token } };
      },
    ],
    [
      'the ledger has no row of',
      'authority_tree_token_unknown',
      async ({ child }) => ({
        by: { ...child, token: await signed(child.key) },
      }),
    ],
    [
      'of a node that has ended, while the denylist does not say so',
      'authority_tree_token_revoked',
      async ({ child }) => {
        child.row.revokedAt = Date.now();
        return {};
      },
    ],
    [
      'whose row names another key',
      'authority_tree_key_mismatch',
      async ({ child }) => {
        child.row.instanceJkt = strangerKey.thumbprint;
        return {};
      },
    ],
    [
      'of a person who was disabled',
      'user_disabled',
      async () => {
        user = { id: USER, enabled: false };
        return {};
      },
    ],
    [
      'of a person who is gone',
      'subject_unknown',
      async () => {
        user = undefined;
        return {};
      },
    ],
    [
      'from before its client was suspended',
      'issued_before_client_suspension',
      async () => {
        clients.set(LEAD, { ...agentType(LEAD), notValidBefore: Date.now() });
        return {};
      },
    ],
  ])('refuses a token %s', async (_, reason, change) => {
    await walk(
      {
        given: { token: 'notOfLiveNode' },
        events: KNOWN,
        ends: 'invalid_access_token.no_live_node',
      },
      async () => {
        const answer = await refusedRequest(change);
        expect(recorded()).toEqual([{ error: 'invalid_token', reason }]);
        return answer;
      }
    );
  });

  it('refuses a token on the denylist', async () => {
    const tree = await family();
    denylist.add(tree.child.row.jti);
    expect(await ask(tree.child, pathOf(tree.grandchild))).toMatchObject({
      status: 401,
      body: { code: 'invalid_access_token' },
    });
    expect(ended()).toEqual([]);
  });

  it.each<
    [
      string,
      string | undefined,
      (by: Held, path: string) => Promise<string | undefined>,
    ]
  >([
    ['no proof', 'dpop_missing_proof', async () => undefined],
    [
      'a proof without ath',
      'dpop_ath',
      (by, path) => proofOf(by, path, { ath: undefined }),
    ],
    [
      'a proof for another token',
      'dpop_ath',
      (by, path) => proofOf({ ...by, token: 'another' }, path),
    ],
    [
      'a proof that names another id in its path',
      'dpop_htu',
      (by) => proofOf(by, tokenPath(randomUUID())),
    ],
    [
      'a proof for the other route',
      'dpop_htu',
      (by) => proofOf(by, treePath(TREE)),
    ],
    [
      'a proof for another method',
      'dpop_htm',
      (by, path) => proofOf(by, path, { htm: 'GET' }),
    ],
    [
      'a proof from two minutes ago',
      'dpop_iat',
      (by, path) =>
        proofOf(by, path, { iat: Math.floor(Date.now() / 1000) - 120 }),
    ],
  ])('refuses %s (RFC 9449 §4.3)', async (_, reason, make) => {
    await walk(
      {
        given: { proof: 'refused' },
        events: ['ASK', 'DONE'],
        ends: 'invalid_dpop_proof.refused',
      },
      async () => {
        const answer = await refusedRequest(async ({ child }, path) => ({
          headers: { dpop: await make(child, path) },
        }));
        expect(recorded()).toEqual([{ error: 'invalid_dpop_proof', reason }]);
        expect(answer.headers['WWW-Authenticate']).toMatch(
          /^DPoP error="invalid_dpop_proof", algs="ES256/
        );
        return answer;
      }
    );
  });

  it('refuses a proof under another key, and one that was used before', async () => {
    await walk(
      {
        given: { proof: 'otherKey' },
        events: ['ASK', 'DONE'],
        ends: 'invalid_access_token.other_key',
      },
      async () => {
        const answer = await refusedRequest(async ({ child }, path) => ({
          headers: {
            dpop: await proofOf({ ...child, key: strangerKey }, path),
          },
        }));
        expect(recorded()).toEqual([
          { error: 'invalid_token', reason: 'dpop_key_mismatch' },
        ]);
        return answer;
      }
    );
    await walk(
      {
        given: { proof: 'used' },
        events: ['ASK', 'DONE', 'DONE'],
        ends: 'invalid_dpop_proof.used',
      },
      async () => {
        const { child, grandchild } = await family();
        const path = pathOf(grandchild);
        const dpop = await proofOf(child, path);
        // It is used up by a request that is refused for its assertion's client.
        expect(
          await ask(child, path, {
            form: await assertion(REVIEWER),
            headers: { dpop },
          })
        ).toMatchObject({
          status: 401,
          body: { code: 'invalid_access_token' },
        });
        const answer = await ask(child, path, { headers: { dpop } });
        nothingEnded();
        return answer;
      }
    );
  });

  it('refuses the next request of a node that ended itself', async () => {
    const tree = await family();
    expect((await ask(tree.child, pathOf(tree.child))).status).toBe(200);
    denylist.clear();
    expect(await ask(tree.child, pathOf(tree.child))).toMatchObject({
      status: 401,
      body: { code: 'invalid_access_token' },
    });
  });
});

describe(`${id}: the limits`, () => {
  it('takes 60 calls of a route from an address in a minute, whoever makes them', async () => {
    const tree = await family();
    const path = pathOf(tree.grandchild);
    for (let call = 0; call < 60; call++)
      expect((await ask(tree.child, path, { form: {} })).status).toBe(401);
    await walk(
      {
        given: { address: 'over' },
        events: ['ASK'],
        ends: 'too_many_requests.address',
      },
      async () => {
        const answer = await ask(tree.child, path);
        nothingEnded();
        return answer;
      }
    );
    // The other route and another address have calls left.
    expect((await ask(tree.child, treePath(TREE))).status).toBe(200);
    expect((await ask(tree.child, path, { address: '192.0.2.2' })).status).toBe(
      200
    );
  });

  it('takes 30 calls of a route from the nodes of a client in a tree in a minute, from whatever address', async () => {
    const tree = await family();
    const other = await family(OTHER_TREE);
    const nowhere = tokenPath(randomUUID());
    for (let call = 0; call < 30; call++) {
      const by = call % 2 === 0 ? tree.child : tree.root;
      const answer = await ask(by, nowhere, { address: `192.0.2.${call}` });
      expect(answer.status).toBe(200);
    }
    await walk(
      {
        given: { tree: 'over' },
        events: KNOWN,
        ends: 'too_many_requests.client_and_tree',
      },
      async () => {
        const answer = await ask(tree.child, pathOf(tree.grandchild));
        nothingEnded();
        return answer;
      }
    );
    // Another client in the tree, the client in another tree, and the other route.
    for (const [by, path] of [
      [tree.grandchild, nowhere],
      [other.child, nowhere],
      [tree.child, treePath(TREE)],
    ] as const)
      expect((await ask(by, path)).status).toBe(200);
    nothingEnded();
  });

  it('counts no call of a node that is not authenticated against its tree', async () => {
    const tree = await family();
    for (let call = 0; call < 31; call++)
      expect(
        (
          await ask(tree.child, pathOf(tree.grandchild), {
            headers: { dpop: undefined },
          })
        ).status
      ).toBe(401);
    expect((await ask(tree.child, pathOf(tree.grandchild))).status).toBe(200);
    expect(ended()).toEqual(jtis([tree.grandchild]));
  });
});

describe(`${id}: a store fails`, () => {
  /** The store of used values does not take a key that begins with `prefix`. */
  function usedValuesAreDown(prefix: string): void {
    const set = defined(vi.mocked(redis.set).getMockImplementation());
    vi.spyOn(redis, 'set').mockImplementation(async (name, ...args) => {
      if (name.startsWith(prefix)) throw new Error('Connection is closed.');
      return set(name, ...args);
    });
  }

  it.each([
    [
      'used assertions',
      'client-assertion',
      ['ASK', 'FAIL.unavailable'],
      'temporarily_unavailable.assertion_store',
    ],
    [
      'used proofs',
      'dpop-jti:',
      ['ASK', 'DONE', 'FAIL.unavailable'],
      'temporarily_unavailable.proof_store',
    ],
  ])(
    'asks to try again while the store of %s is down, and ends nothing',
    async (_, prefix, events, ends) => {
      await walk({ events, ends }, async () => {
        const tree = await family();
        usedValuesAreDown(prefix);
        const answer = await ask(tree.child, pathOf(tree.grandchild));
        nothingEnded();
        return answer;
      });
    }
  );

  it('asks to try again while the signing key of the token cannot be checked, which says nothing of the token', async () => {
    const tree = await family();
    signingKeysAreCurrent = false;
    expect(await ask(tree.child, pathOf(tree.grandchild))).toMatchObject({
      status: 503,
      headers: { 'Retry-After': '5' },
      body: { code: 'service_unavailable' },
    });
    nothingEnded();
    signingKeysAreCurrent = true;
    expect((await ask(tree.child, pathOf(tree.grandchild))).status).toBe(200);
    expect(ended()).toEqual(jtis([tree.grandchild]));
  });

  it.each([
    [
      'the ledger cannot tell who asks',
      'nodeBelow',
      ['ASK', 'DONE', 'DONE', 'FAIL.server'],
      'server_error.node',
      () => failOnce(store.ledger, 'findByJti'),
    ],
    [
      'the ledger cannot tell what was named',
      'nodeBelow',
      [...KNOWN, 'FAIL.server'],
      'server_error.target',
      () => failOnce(store.ledger, 'findPath'),
    ],
    [
      'the event of a request that ends nothing is not written',
      'other',
      [...KNOWN, 'DONE', 'FAIL.server'],
      'server_error.event',
      () =>
        vi.mocked(emitUserEvent).mockRejectedValueOnce(new Error('store down')),
    ],
    [
      'the end is written and not its event',
      'nodeBelow',
      [...KNOWN, 'DONE', 'FAIL.server'],
      'server_error.ending',
      () =>
        vi.mocked(emitUserEvent).mockRejectedValueOnce(new Error('store down')),
    ],
  ])('fails and ends nothing when %s', async (_, names, events, ends, fail) => {
    await walk({ given: { names }, events, ends }, async () => {
      const tree = await family();
      fail();
      const answer = await ask(
        tree.child,
        names === 'other' ? pathOf(tree.sibling) : pathOf(tree.grandchild)
      );
      nothingEnded();
      return answer;
    });
  });
});

describe('the agent routes', () => {
  it('do not exist while AUTHORITY_TREE_ENABLED is off', async () => {
    ENV.AUTHORITY_TREE_ENABLED = false;
    const off = Fastify({ logger: false });
    await off.register(agentRoutes, { prefix: autoPrefix });
    for (const url of [tokenPath(randomUUID()), treePath(TREE)])
      expect((await off.inject({ method: 'POST', url })).statusCode).toBe(404);
    await off.close();
  });
});
