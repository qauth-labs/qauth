import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { request as httpRequest } from 'node:http';

import rateLimit from '@fastify/rate-limit';
import { credentialServicePlugin } from '@qauth-labs/fastify-plugin-credential-service';
import {
  createDpopService,
  type DpopRedisClient,
} from '@qauth-labs/fastify-plugin-dpop';
import { EGRESS_PLUGIN_NAME } from '@qauth-labs/fastify-plugin-egress';
import { jwtPlugin } from '@qauth-labs/fastify-plugin-jwt';
import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import {
  AGENT_TASK_TYPE,
  CREDENTIAL_SERVICE_AUDIENCE,
} from '@qauth-labs/shared-validation';
import Fastify, { type FastifyInstance } from 'fastify';
import fp from 'fastify-plugin';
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

import {
  dpopProof,
  type DpopTestKey,
  dpopTestKey,
} from '../../../testing/admin-dpop';
import {
  EXAMPLE_ADAPTER,
  EXAMPLE_ADAPTER_PACKAGE,
  type ExampleCodeHost,
  type ExampleHost,
  loadExampleCodeHost,
} from '../../../testing/example-code-host';
import { failOnce } from '../../../testing/flow-faults';
import { httpAnswer } from '../../../testing/http-answer';
import { createMemoryInteractionRedis } from '../../../testing/interaction-redis';
import { type LedgerRow, memoryLedger } from '../../../testing/memory-ledger';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { tokenRealm } from '../../helpers/realm-url';
import { requestRealm } from '../../helpers/request-realm';
import errorHandler from '../../plugins/error-handler';
import credentialRoutes, { autoPrefix } from './index';

/**
 * The credential service's route (#1716), with the walks of
 * `authority-tree.credential-vend`: real tokens and proofs, behind the real token
 * guard, DPoP verifier, limiter and error handler, and the example adapter on its mock
 * host. The ledger and the record are in memory. What only a database, a Redis and a
 * host on the network can prove is in `credentials.integration.test.ts`; the rules of a
 * request have a suite of their own in `@qauth-labs/server-credential-service`.
 */

const { id, walk } = flowWalks('authority-tree/credential-vend');

const ISSUER = 'https://auth.test.example.com';
const REALM = testRealm({
  id: 'aaaaaaaa-0000-4000-8000-00000000000a',
  issuer: ISSUER,
});
const USER = '11111111-1111-4111-8111-111111111111';
const TREE = '6f1c2a7e-3b4d-4e5f-9a6b-7c8d9e0f1a2b';
const LEAD = 'lead';
const PATH = `${autoPrefix}/${EXAMPLE_ADAPTER}`;
const ONE = 'https://code.example/acme/one';
const TWO = 'https://code.example/acme/two';
const FOREIGN = 'https://code.example/globex/three';
const NOWHERE = 'https://code.example/acme/nowhere';

type Vend = Parameters<
  FastifyInstance['repositories']['credentialVends']['insert']
>[0];

let example: ExampleCodeHost;
let appKey: ReturnType<ExampleCodeHost['newAppKey']>;
let strangerKey: DpopTestKey;
let host: ExampleHost;
/** The app on the host that is the server's identity there; `undefined` for none. */
let identity: string | undefined;
/** What the host was asked, as `<method> <path>`. */
let asked: string[];
/** Every token the host made. */
let made: string[];
let app: FastifyInstance;
let store: ReturnType<typeof memoryLedger>;
/** The record of the service. */
let vends: Vend[];
let credentialVends: { insert(row: Vend): Promise<void> };
let redis: ReturnType<typeof createMemoryInteractionRedis>;
let denylist: Set<string>;
let client: Record<string, unknown> | undefined;
let user: Record<string, unknown> | undefined;
let logged: string[];

beforeAll(async () => {
  example = await loadExampleCodeHost();
  appKey = example.newAppKey();
  strangerKey = await dpopTestKey();
});

beforeEach(async () => {
  ENV.AUTHORITY_TREE_ENABLED = true;
  store = memoryLedger();
  vends = [];
  asked = [];
  made = [];
  logged = [];
  denylist = new Set();
  host = example.newHost();
  identity = host.addApp(
    'example',
    appKey.publicKey.export({ type: 'spki', format: 'pem' }).toString()
  ).id;
  for (const [login, ...names] of [
    ['acme', 'one', 'two'],
    ['globex', 'three'],
  ] as const) {
    const account = host.addAccount(login);
    for (const name of names) host.addRepository(account.id, name);
    host.install(identity, account.id);
  }
  client = {
    clientId: LEAD,
    enabled: true,
    suspended: false,
    createdAt: 0,
    isAgent: true,
    maxAgentMode: 'exec',
    registeredRights: {
      [EXAMPLE_ADAPTER]: { actions: ['sources:read', 'tasks:write'] },
    },
  };
  user = { id: USER, enabled: true };
  credentialVends = { insert: async (row) => void vends.push(row) };
  redis = createMemoryInteractionRedis({
    exists: async (key: string) =>
      Number(denylist.has(defined(key.split(':').at(-1)))),
  });
  app = await boot();
});

afterEach(async () => {
  vi.restoreAllMocks();
  await app.close();
});

/** The server with the route; `limiter` is the store that counts requests. */
async function boot(
  limiter: Parameters<typeof rateLimit>[1] = {}
): Promise<FastifyInstance> {
  const signer = createTestSigner();
  await signer.addRealm({
    id: REALM.id,
    issuer: ISSUER,
    ed25519PrivateKey: generateKeyPairSync('ed25519')
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString(),
  });
  const server = Fastify({
    logger: {
      level: 'trace',
      stream: { write: (line: string) => void logged.push(line) },
    },
  });
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);
  server.decorate('repositories', {
    agentTokenLedger: store.ledger,
    credentialVends,
    oauthClients: {
      findByClientId: async (_realmId: string, clientId: string) =>
        clientId === LEAD ? client : undefined,
    },
    users: { findById: async () => user },
  } as never);
  server.decorate('redis', redis as never);
  server.decorate(
    'dpop',
    createDpopService(redis as unknown as DpopRedisClient, { baseUrl: ISSUER })
  );
  await server.register(
    fp(
      async (instance) => {
        instance.decorate('egress', {
          request: async (request: Parameters<ExampleCodeHost['ask']>[1]) => {
            const { pathname } = new URL(request.url);
            asked.push(`${request.method} ${pathname}`);
            const answer = example.ask(host, request);
            const { token } = (
              pathname.endsWith('/tokens') && answer.status < 300
                ? JSON.parse(Buffer.from(answer.body).toString())
                : {}
            ) as { token?: string };
            if (token !== undefined) made.push(token);
            return { ...answer, url: request.url, redirects: 0 };
          },
        } as never);
      },
      { name: EGRESS_PLUGIN_NAME }
    )
  );
  await server.register(credentialServicePlugin, {
    packages: [EXAMPLE_ADAPTER_PACKAGE],
    authorityTreeEnabled: ENV.AUTHORITY_TREE_ENABLED,
    pluginApiEnabled: true,
    nodeEnv: 'test',
    testSupport: {
      ...example.packages,
      findIdentity: async () =>
        identity === undefined
          ? undefined
          : {
              upstreamId: identity,
              config: {},
              signAppAssertion: async (claims) =>
                example.signAssertion(appKey.privateKey, { ...claims }),
            },
    },
  });
  supplyRequestRealm(server, REALM);
  await server.register(jwtPlugin, {
    signer: signer.signer,
    requestRealm: (request) => tokenRealm(requestRealm(request)),
    accessTokenLifespan: 300,
    refreshTokenLifespan: 86_400,
    isTokenRevoked: async (jti) => denylist.has(String(jti)),
  });
  await server.register(rateLimit, {
    max: 1_000_000,
    timeWindow: 60_000,
    keyGenerator: realmRateLimitKey,
    ...limiter,
  });
  await server.register(errorHandler);
  await server.register(credentialRoutes, { prefix: autoPrefix });
  await server.ready();
  return server;
}

interface Held {
  readonly token: string;
  readonly key: DpopTestKey;
  readonly row: LedgerRow;
}

type Claims = Partial<
  Parameters<FastifyInstance['jwtUtils']['signAccessToken']>[1]
> & { readonly treeId?: string };

/** A leaf for the credential service, with its row in the ledger. */
async function leaf(
  claims: Claims = {},
  row: Partial<LedgerRow> = {}
): Promise<Held> {
  const key = await dpopTestKey();
  const authorizationDetails = [
    {
      type: AGENT_TASK_TYPE,
      locations: [ONE, TWO, FOREIGN, NOWHERE],
      actions: ['sources:read', 'tasks:write', 'tasks:read'],
    },
  ] as const;
  const payload = {
    sub: USER,
    clientId: LEAD,
    aud: CREDENTIAL_SERVICE_AUDIENCE,
    treeId: TREE,
    cnf: { jkt: key.thumbprint },
    ...claims,
  };
  const token = await app.jwtUtils.signAccessToken(tokenRealm(REALM), payload);
  const { jti, exp } = decodeJwt(token);
  return {
    token,
    key,
    row: await store.ledger.insert({
      jti: String(jti),
      treeId: TREE,
      nodeId: randomUUID(),
      realmId: REALM.id,
      userId: USER,
      kind: 'narrow',
      clientId: LEAD,
      instanceJkt: key.thumbprint,
      parentJti: randomUUID(),
      parentNodeId: randomUUID(),
      scope: [],
      aud: [CREDENTIAL_SERVICE_AUDIENCE],
      authorizationDetails: authorizationDetails.map((detail) => ({
        ...detail,
        locations: [...detail.locations],
        actions: [...detail.actions],
      })),
      depth: 1,
      issuedAt: Date.now(),
      expiresAt: Number(exp) * 1000,
      ...row,
    }),
  };
}

const proofOf = (
  { token, key }: Pick<Held, 'token' | 'key'>,
  claims: Readonly<Record<string, unknown>> = {},
  path = PATH
) =>
  dpopProof(key, {
    method: 'POST',
    url: `${ISSUER}${path}`,
    accessToken: token,
    claims,
  });

/** What a request says otherwise than the holder of `by` would. */
interface Otherwise {
  readonly body?: unknown;
  /** Headers in place of its own; `undefined` leaves one out. */
  readonly headers?: Readonly<Record<string, string | undefined>>;
  readonly path?: string;
  readonly address?: string;
}

const WITHIN = { resources: [ONE], permissions: ['sources:read'] };

async function ask(
  by: Held,
  {
    body = WITHIN,
    headers = {},
    path = PATH,
    address = '192.0.2.1',
  }: Otherwise = {}
) {
  const sent = {
    authorization: `DPoP ${by.token}`,
    dpop: await proofOf(by, {}, path),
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
      payload: body as object,
    })
  );
}

/** Nothing of a credential is in an answer, on record or in the log. */
function expectNoTrace(answer: { readonly body: unknown }): void {
  for (const token of made) {
    expect(JSON.stringify(answer)).not.toContain(token);
    expect(JSON.stringify(vends)).not.toContain(token);
    expect(logged.join()).not.toContain(token);
  }
}
const nothingHappened = () => {
  expect(asked).toEqual([]);
  expect(vends).toEqual([]);
};

/** The events of the walk until the holder is known, until it is decided, and to the credential. */
const KNOWN = ['ASK', 'DONE', 'DONE', 'DONE', 'DONE'];
const GRANTED = [...KNOWN, 'DONE', 'DONE', 'DONE', 'DONE'];

describe(`${id}: what a token gets`, () => {
  it('a credential within it, which works for that alone, and one row that has everything but it', async () => {
    await walk({ events: GRANTED, ends: 'granted' }, async () => {
      const by = await leaf();
      const answer = await ask(by);

      const [token] = made;
      expect(made).toHaveLength(1);
      expect(answer.body).toEqual({
        credential: token,
        expiresAt: new Date(
          defined(vends[0]?.expiresAt ?? undefined)
        ).toISOString(),
        credentialId: vends[0]?.credentialId,
        upstreamGrantId: vends[0]?.upstreamGrantId,
        usage: {
          gitUsername: 'app-token',
          deletion: {
            method: 'DELETE',
            url: 'https://code.example/api/token',
          },
        },
      });
      expect(host.findToken(defined(token))).toMatchObject({
        permissions: { sources: 'read', outline: 'read' },
      });
      expect(vends).toEqual([
        {
          jti: by.row.jti,
          treeId: TREE,
          realmId: REALM.id,
          clientId: LEAD,
          jkt: by.key.thumbprint,
          agentId: null,
          adapter: EXAMPLE_ADAPTER,
          ...WITHIN,
          decision: 'granted',
          reason: null,
          credentialId: expect.any(String),
          upstreamGrantId: expect.stringMatching(/^\d+$/),
          issuedAt: expect.any(Number),
          expiresAt: expect.any(Number),
          deletedAt: null,
        },
      ]);
      expectNoTrace({ body: undefined });
      return answer;
    });
  });

  it.each([
    [
      'nothing',
      'unprocessable_content.empty_list',
      'empty_list',
      { resources: [], permissions: ['sources:read'] },
    ],
    [
      'nothing',
      'unprocessable_content.empty_list',
      'empty_list',
      { resources: [ONE], permissions: [] },
    ],
    [
      'otherResource',
      'resource_outside_ceiling',
      'resource_outside_ceiling',
      { resources: [ONE, `${ONE}-more`], permissions: ['sources:read'] },
    ],
    [
      'otherPermission',
      'permission_outside_ceiling',
      'permission_outside_ceiling',
      { resources: [ONE], permissions: ['sources:write'] },
    ],
    [
      'lostRight',
      'outside_registered_rights',
      'outside_registered_rights',
      { resources: [ONE], permissions: ['tasks:read'] },
    ],
  ])(
    'nothing that is beyond it (%s), which the platform never hears of: %s',
    async (asks, ends, reason, body) => {
      await walk(
        { given: { asks }, events: [...KNOWN, 'DONE'], ends },
        async () => {
          const answer = await ask(await leaf(), { body });
          expect(asked).toEqual([]);
          expect(vends).toEqual([
            expect.objectContaining({
              decision: 'refused',
              reason,
              ...body,
              credentialId: null,
              expiresAt: null,
            }),
          ]);
          return answer;
        }
      );
    }
  );

  it('nothing for a right its type lost after the token was made', async () => {
    const by = await leaf();
    expect((await ask(by)).status).toBe(200);
    client = { ...client, registeredRights: {} };
    expect(await ask(by)).toMatchObject({
      status: 403,
      body: { code: 'outside_registered_rights' },
    });
    expect(vends.map(({ decision }) => decision)).toEqual([
      'granted',
      'refused',
    ]);
  });

  it('nothing where the server has no identity, nor for a tree that names an agent', async () => {
    await walk(
      {
        given: { platform: 'noIdentity' },
        events: [...KNOWN, 'DONE'],
        ends: 'no_identity',
      },
      async () => {
        identity = undefined;
        return ask(await leaf());
      }
    );
    identity = 'any';
    const agentId = randomUUID();
    expect(await ask(await leaf({}, { agentId }))).toMatchObject({
      status: 403,
      body: { code: 'no_identity' },
    });
    expect(asked).toEqual([]);
    expect(vends.map((row) => [row.reason, row.agentId])).toEqual([
      ['no_identity', null],
      ['no_identity', agentId],
    ]);
  });

  it('leaves no credential on record that a place names', async () => {
    const withSecret = 'https://x-token:hunter2@code.example/acme/one';
    const answer = await ask(await leaf(), {
      body: { resources: [withSecret], permissions: ['sources:read'] },
    });
    expect(answer.status).toBe(403);
    expect(vends).toHaveLength(1);
    expect(JSON.stringify(vends)).not.toContain('hunter2');
    expect(logged.join()).not.toContain('hunter2');
  });

  it.each([
    ['no body', undefined],
    ['no permissions', { resources: [ONE] }],
    ['text for a list', { resources: ONE, permissions: ['sources:read'] }],
    ['a space in a place', { resources: ['a b'], permissions: ['x'] }],
    ['another member', { ...WITHIN, agentId: 'an-agent' }],
    [
      'more than 32 places',
      {
        resources: Array.from({ length: 33 }, (_, i) => `${ONE}${i}`),
        permissions: ['sources:read'],
      },
    ],
  ])('answers a body with %s 400, unrecorded', async (_, body) => {
    const by = await leaf();
    const { statusCode } = await app.inject({
      method: 'POST',
      url: PATH,
      headers: { authorization: `DPoP ${by.token}`, dpop: await proofOf(by) },
      ...(body === undefined ? {} : { payload: body }),
    });
    expect(statusCode).toBe(400);
    nothingHappened();
  });
});

describe(`${id}: a platform that does not give what was asked for`, () => {
  it.each(['not-found', 'rate-limited', 'forbidden', 'silent'] as const)(
    'gives no credential when a read is %s',
    async (kind) => {
      await walk(
        {
          events: [...KNOWN, 'FAIL.unavailable', 'DONE'],
          ends: 'upstream_unavailable.no_credential',
        },
        async () => {
          host.fault = { kind };
          const answer = await ask(await leaf());
          expect(made).toEqual([]);
          expect(vends).toMatchObject([
            { decision: 'refused', reason: 'upstream_unavailable' },
          ]);
          return answer;
        }
      );
    }
  );

  it('gives none for a resource it does not know', async () => {
    const answer = await ask(await leaf(), {
      body: { ...WITHIN, resources: [ONE, NOWHERE] },
    });
    expect(answer).toMatchObject({
      status: 502,
      body: { code: 'upstream_unavailable' },
    });
    expect(made).toEqual([]);
  });

  it('gives none when it fails at the credential itself', async () => {
    await walk(
      {
        events: [...KNOWN, 'DONE', 'FAIL.unavailable', 'DONE'],
        ends: 'upstream_unavailable.no_credential',
      },
      async () => {
        const by = await leaf();
        const real = example.ask;
        vi.spyOn(example, 'ask').mockImplementation((on, request) => {
          host.fault = request.url.endsWith('/tokens')
            ? { kind: 'rate-limited' }
            : undefined;
          return real(on, request);
        });
        return ask(by);
      }
    );
  });

  it('gives none across two installations', async () => {
    await walk(
      {
        given: { platform: 'severalInstallations' },
        events: [...KNOWN, 'DONE', 'DONE'],
        ends: 'unprocessable_content.several_installations',
      },
      async () => {
        const answer = await ask(await leaf(), {
          body: { ...WITHIN, resources: [ONE, FOREIGN] },
        });
        expect(vends).toMatchObject([{ reason: 'several_installations' }]);
        return answer;
      }
    );
  });

  it.each<[string, NonNullable<ExampleHost['fault']>]>([
    [
      'can do more than was asked for',
      { kind: 'wider', repositoryIds: [], permissions: { tasks: 'write' } },
    ],
    ['does not say what it can do', { kind: 'without-lists' }],
  ])('deletes a credential that %s, and hands out none', async (_, fault) => {
    await walk(
      {
        given: { platform: 'givesMore' },
        events: [...KNOWN, 'DONE', 'DONE', 'DONE', 'DONE'],
        ends: 'upstream_unavailable.withheld',
      },
      async () => {
        host.fault = fault;
        const answer = await ask(await leaf());
        expect(made).toHaveLength(1);
        expect(host.findToken(defined(made[0]))).toBeUndefined();
        expect(vends).toMatchObject([
          {
            decision: 'refused',
            reason: 'upstream_unavailable',
            credentialId: expect.any(String),
            deletedAt: expect.any(Number),
          },
        ]);
        expectNoTrace(answer);
        return answer;
      }
    );
  });

  it('says on record that it could not delete one', async () => {
    await walk(
      {
        given: { platform: 'givesMore' },
        events: [...KNOWN, 'DONE', 'DONE', 'FAIL.unavailable', 'DONE'],
        ends: 'upstream_unavailable.withheld',
      },
      async () => {
        const by = await leaf();
        const real = example.ask;
        vi.spyOn(example, 'ask').mockImplementation((on, request) => {
          host.fault =
            request.method === 'DELETE'
              ? { kind: 'silent' }
              : { kind: 'without-lists' };
          return real(on, request);
        });
        const answer = await ask(by);
        expect(vends).toMatchObject([
          { credentialId: expect.any(String), deletedAt: null },
        ]);
        expect(logged.join()).toContain('could not be deleted');
        expectNoTrace(answer);
        return answer;
      }
    );
  });
});

describe(`${id}: a credential nobody gets`, () => {
  it('is deleted when its grant cannot be recorded', async () => {
    await walk(
      {
        events: [...KNOWN, 'DONE', 'DONE', 'DONE', 'FAIL.server', 'DONE'],
        ends: 'server_error.credential',
      },
      async () => {
        failOnce(credentialVends, 'insert');
        const answer = await ask(await leaf());
        expect(made).toHaveLength(1);
        expect(host.findToken(defined(made[0]))).toBeUndefined();
        expect(asked.at(-1)).toBe('DELETE /api/token');
        expect(vends).toEqual([]);
        expectNoTrace(answer);
        return answer;
      }
    );
  });

  it('is left at the platform, and named in the log, when that does not delete it either', async () => {
    await walk(
      {
        events: [
          ...KNOWN,
          'DONE',
          'DONE',
          'DONE',
          'FAIL.server',
          'FAIL.unavailable',
        ],
        ends: 'server_error.credential',
      },
      async () => {
        failOnce(credentialVends, 'insert');
        const by = await leaf();
        const real = example.ask;
        vi.spyOn(example, 'ask').mockImplementation((on, request) => {
          if (request.method === 'DELETE') host.fault = { kind: 'forbidden' };
          return real(on, request);
        });
        const answer = await ask(by);
        expect(logged.join()).toContain('could not be deleted');
        expectNoTrace(answer);
        return answer;
      }
    );
  });

  it('is deleted when the node ended while the platform answered', async () => {
    await walk(
      {
        given: { endedMeanwhile: true },
        events: [...KNOWN, 'DONE', 'DONE', 'DONE', 'DONE', 'DONE'],
        ends: 'invalid_access_token.ended_meanwhile',
      },
      async () => {
        const by = await leaf();
        const real = example.ask;
        vi.spyOn(example, 'ask').mockImplementation((on, request) => {
          by.row.revokedAt = Date.now();
          return real(on, request);
        });
        const answer = await ask(by);
        expect(host.findToken(defined(made[0]))).toBeUndefined();
        expect(vends).toMatchObject([
          { reason: 'token_revoked', deletedAt: expect.any(Number) },
        ]);
        expectNoTrace(answer);
        return answer;
      }
    );
  });

  it('is deleted when its person or its client was switched off while the platform answered', async () => {
    for (const switchOff of [
      () => void (user = { id: USER, enabled: false }),
      () => void (client = { ...client, enabled: false }),
    ]) {
      const by = await leaf();
      const real = example.ask;
      const asking = vi
        .spyOn(example, 'ask')
        .mockImplementation((on, request) => {
          switchOff();
          return real(on, request);
        });
      const answer = await ask(by);
      asking.mockRestore();
      user = { id: USER, enabled: true };
      client = { ...client, enabled: true };

      expect(answer).toMatchObject({
        status: 401,
        body: { code: 'invalid_access_token' },
      });
      expect(host.findToken(defined(made.at(-1)))).toBeUndefined();
      expect(vends.at(-1)).toMatchObject({
        reason: 'token_holder_refused',
        deletedAt: expect.any(Number),
      });
      expectNoTrace(answer);
    }
    expect(made).toHaveLength(2);
  });

  it('is deleted when the token expired while the platform answered', async () => {
    const by = await leaf();
    const real = example.ask;
    vi.spyOn(example, 'ask').mockImplementation((on, request) => {
      by.row.expiresAt = Date.now();
      return real(on, request);
    });
    const answer = await ask(by);
    expect(answer).toMatchObject({
      status: 401,
      body: { code: 'access_token_expired' },
    });
    expect(made).toHaveLength(1);
    expect(host.findToken(defined(made[0]))).toBeUndefined();
    expect(vends).toMatchObject([
      { reason: 'token_expired', deletedAt: expect.any(Number) },
    ]);
    expectNoTrace(answer);
  });

  it('is deleted when its type lost the right to it while the platform answered', async () => {
    const by = await leaf();
    const real = example.ask;
    vi.spyOn(example, 'ask').mockImplementation((on, request) => {
      client = { ...client, registeredRights: {} };
      return real(on, request);
    });
    const answer = await ask(by);
    expect(answer).toMatchObject({
      status: 403,
      body: { code: 'outside_registered_rights' },
    });
    expect(host.findToken(defined(made[0]))).toBeUndefined();
    expect(vends).toMatchObject([
      { reason: 'outside_registered_rights', deletedAt: expect.any(Number) },
    ]);
    expectNoTrace(answer);
  });

  // Over a socket, which alone shows that the server sees its end.
  it('is deleted when the agent hung up before it was there', async () => {
    const by = await leaf();
    const origin = await app.listen({ port: 0, host: '127.0.0.1' });
    const closed = once(app.server, 'connection').then(([socket]) =>
      once(socket, 'close')
    );
    const calling = httpRequest(`${origin}${PATH}`, {
      method: 'POST',
      headers: {
        authorization: `DPoP ${by.token}`,
        dpop: await proofOf(by),
        'content-type': 'application/json',
      },
    });
    // The one it hangs up with.
    calling.on('error', () => undefined);
    const real = app.egress.request.bind(app.egress);
    vi.spyOn(app.egress, 'request').mockImplementation(async (call) => {
      const answer = await real(call);
      if (String(call.url).endsWith('/tokens')) {
        calling.destroy();
        await closed;
      }
      return answer;
    });

    calling.end(JSON.stringify(WITHIN));
    await vi.waitFor(() => expect(vends).toHaveLength(1));

    expect(made).toHaveLength(1);
    expect(host.findToken(defined(made[0]))).toBeUndefined();
    expect(vends).toMatchObject([
      {
        decision: 'refused',
        reason: 'caller_gone',
        deletedAt: expect.any(Number),
      },
    ]);
    expectNoTrace({ body: undefined });
  });

  it('is deleted when the denylist cannot be asked any more, and the agent is to try again', async () => {
    const by = await leaf();
    const real = example.ask;
    vi.spyOn(example, 'ask').mockImplementation((on, request) => {
      if (made.length === 0 && request.method === 'POST')
        failOnce(
          redis as unknown as { exists(key: string): Promise<number> },
          'exists'
        );
      return real(on, request);
    });
    const answer = await ask(by);
    expect(answer).toMatchObject({
      status: 503,
      headers: { 'Retry-After': '5' },
    });
    expect(made).toHaveLength(1);
    expect(host.findToken(defined(made[0]))).toBeUndefined();
    expect(vends).toEqual([]);
    expectNoTrace(answer);
  });

  it('is deleted when nobody can say whether the node ended', async () => {
    await walk(
      {
        events: [...KNOWN, 'DONE', 'DONE', 'FAIL.server', 'DONE'],
        ends: 'server_error.credential',
      },
      async () => {
        const by = await leaf();
        failOnce(store.ledger, 'findByJti', { after: 1 });
        const answer = await ask(by);
        expect(host.findToken(defined(made[0]))).toBeUndefined();
        expectNoTrace(answer);
        return answer;
      }
    );
  });
});

describe(`${id}: a token that gets nothing`, () => {
  it.each<[string, string, () => Promise<Held>]>([
    [
      'for another audience',
      'token_for_another_audience',
      () => leaf({ aud: 'https://api.example.com/notes' }),
    ],
    [
      'for another audience too',
      'token_for_another_audience',
      () => leaf({ aud: [CREDENTIAL_SERVICE_AUDIENCE, LEAD] }),
    ],
    [
      'for a name that begins as the service',
      'token_for_another_audience',
      () => leaf({ aud: `${CREDENTIAL_SERVICE_AUDIENCE}/x` }),
    ],
    [
      'the ledger has no row of',
      'token_unknown',
      async () => {
        const by = await leaf();
        store.rows.splice(0);
        return by;
      },
    ],
    [
      'of no tree',
      'token_unknown',
      async () => {
        const by = await leaf({ treeId: undefined });
        store.rows.splice(0);
        return by;
      },
    ],
    [
      'whose row is revoked, while the denylist does not say so',
      'token_revoked',
      () => leaf({}, { revokedAt: 1 }),
    ],
    [
      'on the denylist, while its row does not say so',
      'token_revoked',
      async () => {
        const by = await leaf();
        denylist.add(by.row.jti);
        return by;
      },
    ],
    [
      'whose row names another key',
      'token_of_another_key',
      () => leaf({}, { instanceJkt: strangerKey.thumbprint }),
    ],
    [
      'of a person who was disabled',
      'token_holder_refused',
      async () => {
        user = { id: USER, enabled: false };
        return leaf();
      },
    ],
    [
      'of a client that is no agent type any more',
      'token_holder_refused',
      async () => {
        client = { ...client, maxAgentMode: null };
        return leaf();
      },
    ],
    [
      'of a client that its owner switched off',
      'token_holder_refused',
      async () => {
        client = { ...client, enabled: false };
        return leaf();
      },
    ],
    [
      'of a client that is gone',
      'token_holder_refused',
      async () => {
        client = undefined;
        return leaf();
      },
    ],
    [
      'from before its client was suspended',
      'token_holder_refused',
      async () => {
        client = { ...client, notValidBefore: Date.now() };
        return leaf();
      },
    ],
  ])('is one %s, with the reason on record alone', async (_, reason, make) => {
    await walk(
      {
        given: { token: 'notTaken' },
        events: [...KNOWN, 'DONE'],
        ends: 'invalid_access_token.not_taken',
      },
      async () => {
        const by = await make();
        const answer = await ask(by);
        expect(asked).toEqual([]);
        // Any client has a token for something else, so what it asks for fills nothing.
        const isForeign = ['token_for_another_audience', 'token_unknown'];
        expect(vends).toEqual([
          expect.objectContaining({
            jti: by.row.jti,
            decision: 'refused',
            reason,
            ...(isForeign.includes(reason)
              ? { resources: [], permissions: [] }
              : WITHIN),
          }),
        ]);
        expect(JSON.stringify(answer.body)).not.toContain(reason);
        return answer;
      }
    );
  });
});

describe(`${id}: a token that expired while its request waited`, () => {
  it('gets nothing, is told so, and the platform hears nothing', async () => {
    const by = await leaf({}, { expiresAt: Date.now() });
    expect(await ask(by)).toMatchObject({
      status: 401,
      body: { code: 'access_token_expired' },
    });
    expect(asked).toEqual([]);
    expect(vends).toMatchObject([
      { decision: 'refused', reason: 'token_expired', ...WITHIN },
    ]);
  });
});

describe(`${id}: who is not known to ask`, () => {
  it('is whoever sends no token, or one as Bearer', async () => {
    await walk(
      {
        given: { token: 'missing' },
        events: ['ASK', 'DONE'],
        ends: 'unauthorized.no_token',
      },
      async () => ask(await leaf(), { headers: { authorization: undefined } })
    );
    await walk(
      {
        given: { token: 'bearer' },
        events: ['ASK', 'DONE'],
        ends: 'invalid_access_token.bearer',
      },
      async () => {
        const by = await leaf();
        return ask(by, { headers: { authorization: `Bearer ${by.token}` } });
      }
    );
    nothingHappened();
  });

  it('is whoever shows a token that is bound to no key', async () => {
    const by = await leaf({ cnf: undefined });
    expect(await ask(by)).toMatchObject({
      status: 401,
      body: { code: 'invalid_access_token' },
    });
    nothingHappened();
  });

  it.each<[string, (by: Held) => Promise<string | undefined>]>([
    ['no proof', async () => undefined],
    ['a proof without ath', (by) => proofOf(by, { ath: undefined })],
    ['a proof for another token', (by) => proofOf({ ...by, token: 'another' })],
    [
      'a proof for another adapter',
      (by) => proofOf(by, {}, `${autoPrefix}/another`),
    ],
    ['a proof for another method', (by) => proofOf(by, { htm: 'GET' })],
  ])('is whoever sends %s', async (_, make) => {
    await walk(
      {
        given: { proof: 'refused' },
        events: ['ASK', 'DONE'],
        ends: 'invalid_dpop_proof.refused',
      },
      async () => {
        const by = await leaf();
        return ask(by, { headers: { dpop: await make(by) } });
      }
    );
    nothingHappened();
  });

  it('is whoever proves another key, or sends a proof again', async () => {
    await walk(
      {
        given: { proof: 'otherKey' },
        events: ['ASK', 'DONE'],
        ends: 'invalid_access_token.other_key',
      },
      async () => {
        const by = await leaf();
        return ask(by, {
          headers: { dpop: await proofOf({ ...by, key: strangerKey }) },
        });
      }
    );
    nothingHappened();
    await walk(
      {
        given: { proof: 'used' },
        events: ['ASK', 'DONE', 'DONE'],
        ends: 'invalid_dpop_proof.used',
      },
      async () => {
        const by = await leaf();
        const dpop = await proofOf(by);
        expect((await ask(by, { headers: { dpop } })).status).toBe(200);
        const answer = await ask(by, { headers: { dpop } });
        expect(vends).toHaveLength(1);
        return answer;
      }
    );
  });

  it('finds no adapter of another name, nor one of a name every object has', async () => {
    await walk(
      {
        given: { adapter: 'unknown' },
        events: ['ASK', 'DONE'],
        ends: 'not_found.adapter',
      },
      async () => ask(await leaf(), { path: `${autoPrefix}/another-host` })
    );
    for (const name of ['constructor', '__proto__'])
      expect(
        (await ask(await leaf(), { path: `${autoPrefix}/${name}` })).status
      ).toBe(404);
    nothingHappened();
  });
});

describe(`${id}: the limits`, () => {
  it('take 120 requests from an address in a minute, whoever makes them', async () => {
    const by = await leaf();
    for (let request = 0; request < 120; request++)
      expect(
        (await ask(by, { headers: { authorization: undefined } })).status
      ).toBe(401);
    await walk(
      {
        given: { address: 'over' },
        events: ['ASK', 'DONE'],
        ends: 'too_many_requests.address',
      },
      () => ask(by)
    );
    nothingHappened();
    expect((await ask(by, { address: '192.0.2.2' })).status).toBe(200);
  });

  it('take 60 requests from the nodes of a client in a tree in a minute, from whatever address', async () => {
    const nodes = [await leaf(), await leaf()];
    const body = { resources: [], permissions: [] };
    for (let request = 0; request < 60; request++)
      expect(
        (
          await ask(defined(nodes[request % 2]), {
            body,
            address: `192.0.2.${request}`,
          })
        ).status
      ).toBe(422);
    await walk(
      {
        given: { tree: 'over' },
        events: ['ASK', 'DONE', 'DONE', 'DONE'],
        ends: 'too_many_requests.client_and_tree',
      },
      () => ask(defined(nodes[0]))
    );
    expect(vends).toHaveLength(60);
    expect(asked).toEqual([]);
    const other = randomUUID();
    expect(
      (await ask(await leaf({ treeId: other }, { treeId: other }))).status
    ).toBe(200);
  });
});

describe(`${id}: many requests at once`, () => {
  it('let a tree wait for itself and for no other, with 8 under way', async () => {
    let open = () => undefined as void;
    const gate = new Promise<void>((resolve) => (open = resolve));
    const slow = await leaf();
    const real = app.egress.request.bind(app.egress);
    const held: string[] = [];
    vi.spyOn(app.egress, 'request').mockImplementation(async (request) => {
      const url = String(request.url);
      if (url.includes('/one/')) {
        held.push(url);
        await gate;
      }
      return real(request);
    });

    const nine = Array.from({ length: 9 }, () => ask(slow));
    // The first of them waits for the host, and seven for it: one alone is answered.
    expect(await Promise.race(nine)).toMatchObject({
      status: 429,
      headers: { 'Retry-After': '1' },
    });
    await vi.waitFor(() => expect(held).toHaveLength(1));
    const other = randomUUID();
    const body = { ...WITHIN, resources: [TWO] };
    expect(
      (await ask(await leaf({ treeId: other }, { treeId: other }), { body }))
        .status
    ).toBe(200);
    expect(held).toHaveLength(1);

    open();
    const statuses = (await Promise.all(nine)).map(({ status }) => status);
    expect(statuses.sort()).toEqual([...Array(8).fill(200), 429]);
    // Nothing is left of the turns: the next request has one at once.
    expect((await ask(slow)).status).toBe(200);
  });
});

describe(`${id}: a store that does not answer`, () => {
  /** A limiter whose store answers the first `answers` counts of a request. */
  async function countsAreDown(answers: number): Promise<void> {
    let left = answers;
    class Store {
      incr(
        _key: string,
        done: (error: Error | null, counted?: object) => void
      ): void {
        if (left-- > 0) done(null, { current: 1, ttl: 60_000 });
        else done(new Error('Connection is closed.'));
      }
      child() {
        return this;
      }
    }
    await app.close();
    app = await boot({ store: Store as never });
  }

  it.each([
    [0, ['ASK', 'FAIL.unavailable'], 'temporarily_unavailable.address_count'],
    [
      1,
      ['ASK', 'DONE', 'DONE', 'FAIL.unavailable'],
      'temporarily_unavailable.tree_count',
    ],
  ])(
    'asks to try again while requests cannot be counted, after %i counts',
    async (answers, events, ends) => {
      await countsAreDown(answers);
      await walk({ events, ends }, async () => ask(await leaf()));
      nothingHappened();
    }
  );

  it('asks to try again while used proofs cannot be read, which is no refusal of the token', async () => {
    await walk(
      {
        events: ['ASK', 'DONE', 'FAIL.unavailable'],
        ends: 'temporarily_unavailable.proof_store',
      },
      async () => {
        const by = await leaf();
        vi.spyOn(redis, 'set').mockRejectedValueOnce(
          new Error('Connection is closed.')
        );
        return ask(by);
      }
    );
    nothingHappened();
  });

  it('asks to try again while the denylist cannot be asked', async () => {
    await walk(
      {
        events: ['ASK', 'DONE', 'DONE', 'DONE', 'FAIL.unavailable'],
        ends: 'temporarily_unavailable.token_denylist',
      },
      async () => {
        const by = await leaf();
        failOnce(
          redis as unknown as { exists(key: string): Promise<number> },
          'exists'
        );
        return ask(by);
      }
    );
    nothingHappened();
  });

  it('fails when the ledger cannot be read, or a refusal not be recorded', async () => {
    await walk(
      {
        events: ['ASK', 'DONE', 'DONE', 'DONE', 'FAIL.server'],
        ends: 'server_error.holder',
      },
      async () => {
        const by = await leaf();
        failOnce(store.ledger, 'findByJti');
        return ask(by);
      }
    );
    await walk(
      {
        given: { asks: 'nothing' },
        events: [...KNOWN, 'FAIL.server'],
        ends: 'server_error.refusal',
      },
      async () => {
        const by = await leaf();
        failOnce(credentialVends, 'insert');
        return ask(by, { body: { resources: [], permissions: [] } });
      }
    );
    nothingHappened();
  });
});

describe('with AUTHORITY_TREE_ENABLED=false', () => {
  it('serves no such path, and loads no adapter', async () => {
    const by = await leaf();
    await app.close();
    ENV.AUTHORITY_TREE_ENABLED = false;
    app = await boot();
    expect(app.credentialService.adapters.size).toBe(0);
    expect(
      app.hasRoute({ method: 'POST', url: `${autoPrefix}/:adapter` })
    ).toBe(false);
    expect((await ask(by)).status).toBe(404);
    nothingHappened();
  });
});
