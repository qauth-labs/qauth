import { generateKeyPairSync, randomUUID } from 'node:crypto';

import rateLimit from '@fastify/rate-limit';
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
import { AGENT_FIELDS, AGENT_HANDLE } from '@qauth-labs/shared-events';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import {
  AGENT_HANDLE_PATTERN,
  AGENT_RIGHT_PATTERN,
  AGENT_ROOT_CEILING_LIMITS,
  CREDENTIAL_ADAPTER_NAME_PATTERN,
} from '@qauth-labs/shared-validation';
import Fastify, { type FastifyInstance, type RouteOptions } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: { NODE_ENV: 'test', AUTHORITY_TREE_ENABLED: true },
}));

import { failOnce } from '../../../testing/flow-faults';
import { httpAnswer } from '../../../testing/http-answer';
import { type LedgerRow, memoryLedger } from '../../../testing/memory-ledger';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { MERGE_PATCH_MEDIA_TYPE } from '../../api-conventions/conditional-requests';
import { API_FAMILY_AUDIENCES } from '../../api-conventions/families';
import {
  AGENT_ADDRESS_LIMIT,
  AGENT_PERSON_LIMITS,
} from '../../helpers/account-agent-limits';
import {
  type AgentRecord,
  MAX_AGENTS_PER_PERSON,
} from '../../helpers/account-agents';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { tokenRealm } from '../../helpers/realm-url';
import { requestRealm } from '../../helpers/request-realm';
import errorHandler from '../../plugins/error-handler';
import { registerAccountAgentRoutes } from './agents';

/**
 * The account API's agents (#1664) behind the real token guard and the real
 * error handler, over agents kept in memory: what each route answers, writes and
 * records, with the walks of the two flows that draw them. What only a database
 * can prove, such as a handle two people take at once, is in
 * `account-agents.integration.test.ts`.
 */

const REALM = testRealm({
  id: 'aaaaaaaa-0000-4000-8000-00000000000a',
  issuer: 'https://auth.test.example.com',
});
const ADA = '11111111-1111-4111-8111-111111111111';
const BOB = '22222222-2222-4222-8222-222222222222';
const SESSION = '33333333-3333-4333-8333-333333333333';
const PREFIX = contract.ACCOUNT_API_PREFIX;
const CEILING = {
  scopes: ['openid', 'widgets:read'],
  rights: {
    'code-host': {
      locations: ['https://git.example.com/acme/widgets'],
      actions: ['contents:read', 'contents:write'],
    },
  },
};
const NEW_AGENT = { handle: 'release-bot', displayName: 'Release bot' };

interface StoredEvent {
  readonly type: string;
  readonly data: Record<string, unknown>;
  readonly actor?: { readonly id: string };
  readonly subject?: { readonly id: string };
  readonly client?: { readonly id: string };
}

let app: FastifyInstance;
let signer: TestSigner;
let agents: Map<string, AgentRecord>;
let events: StoredEvent[];
/** Whether the accounts' primary identity is proved. */
let verified: boolean;
/** When the session behind the tokens was ended, if it was. */
let sessionEndedAt: number | null;
/** Whether the accounts are still there when a creation locks its owner's. */
let accountThere: boolean;
/** How many agents each account owns beside those in `agents`. */
let ownedElsewhere: number;
/** The Authority Trees of the agents. */
let store: ReturnType<typeof memoryLedger>;
/** The agent of each code that nobody has redeemed. */
let codes: string[];
/** The id of each token on the denylist, and whether the cache takes writes. */
let denylist: Set<string>;
let cacheIsUp: boolean;
const routes: RouteOptions[] = [];

const taken = (handle: string, id?: string) =>
  [...agents.values()].some(
    (agent) => agent.handle === handle && agent.id !== id
  );

/** The agents repository, as far as the routes use it, in memory. */
const agentsRepository = () => ({
  pageByOwner: async (
    _realmId: string,
    owner: string,
    page: { limit: number; after?: { at: number; id: string } }
  ) => {
    const { after } = page;
    return [...agents.values()]
      .filter((agent) => agent.ownerUserId === owner)
      .sort((a, b) => b.createdAt - a.createdAt || (a.id < b.id ? 1 : -1))
      .filter(
        (agent) =>
          after === undefined ||
          agent.createdAt < after.at ||
          (agent.createdAt === after.at && agent.id < after.id)
      )
      .slice(0, page.limit);
  },
  findOwned: async (_realmId: string, owner: string, id: string) => {
    const agent = agents.get(id);
    return agent?.ownerUserId === owner ? agent : undefined;
  },
  lockOwned: async (_realmId: string, owner: string, id: string) => {
    const agent = agents.get(id);
    return agent?.ownerUserId === owner ? agent : undefined;
  },
  countByOwner: async (_realmId: string, owner: string) =>
    ownedElsewhere +
    [...agents.values()].filter((agent) => agent.ownerUserId === owner).length,
  create: async (realmId: string, agent: Partial<AgentRecord>) => {
    if (taken(String(agent.handle))) return 'handle_taken';
    const row = {
      description: null,
      profileVisibility: 'public',
      rootCeiling: { scopes: [], rights: {} },
      ...agent,
      id: randomUUID(),
      realmId,
      handleFixed: false,
      active: true,
      version: 1,
      createdAt: Date.now() + agents.size,
      updatedAt: Date.now(),
    } as AgentRecord;
    agents.set(row.id, row);
    return row;
  },
  update: async (
    _realmId: string,
    id: string,
    changes: Partial<AgentRecord>,
    version: number
  ) => {
    const agent = agents.get(id);
    if (agent?.version !== version) return undefined;
    if (changes.handle !== undefined) {
      if (agent.handleFixed) return 'handle_fixed';
      if (taken(changes.handle, id)) return 'handle_taken';
    }
    const changed = { ...agent, ...changes, version: version + 1 };
    agents.set(id, changed);
    return changed;
  },
});

beforeEach(async () => {
  agents = new Map();
  events = [];
  verified = true;
  ownedElsewhere = 0;
  sessionEndedAt = null;
  accountThere = true;
  store = memoryLedger();
  codes = [];
  denylist = new Set();
  cacheIsUp = true;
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
  const passwordOf = (userId: string) => ({
    id: randomUUID(),
    userId,
    realmId: REALM.id,
    providerType: 'password',
    isPrimary: true,
    disabledAt: null,
    credentialData: { password_hash: '$argon2id$h', email_verified: verified },
  });
  app.decorate('repositories', {
    agents: agentsRepository(),
    agentTokenLedger: store.ledger,
    refreshTokens: {
      lockForRevocation: async () => undefined,
      lockClientsOfAgentForRevocation: async () => undefined,
    },
    authorizationCodes: {
      invalidateForUserAndAgent: async (_userId: string, id: string) => {
        const before = codes.length;
        codes = codes.filter((agentId) => agentId !== id);
        return before - codes.length;
      },
    },
    users: {
      findById: async (_realmId: string, id: string) => ({
        id,
        realmId: REALM.id,
        enabled: true,
      }),
    },
    oauthClients: {
      findByClientId: async (_realmId: string, clientId: string) => ({
        clientId,
        enabled: true,
        createdAt: 0,
      }),
    },
    userCredentials: {
      findAllByUserId: async (userId: string) => [passwordOf(userId)],
      findPrimaryByUserId: async (_realmId: string, userId: string) =>
        passwordOf(userId),
      lockUser: async () => accountThere,
    },
    sessions: {
      findById: async () => ({
        id: SESSION,
        userId: ADA,
        createdAt: Date.now() - 1_000,
        expiresAt: Date.now() + 60_000,
        revokedAt: sessionEndedAt,
      }),
    },
    userSessionEpochs: { find: async () => undefined },
    events: {
      emit: (_tx: unknown, event: StoredEvent) => recordEvent(event),
      emitInOwnTransaction: recordEvent,
    },
  } as never);
  app.decorate('db', {
    // What a transaction that fails wrote is gone.
    transaction: async (work: (tx: unknown) => Promise<unknown>) => {
      const rows = store.rows.map((row) => ({ ...row }));
      const stored = new Map(agents);
      const recorded = events.length;
      try {
        return await work({});
      } catch (error) {
        store.rows.splice(0, store.rows.length, ...rows);
        agents = stored;
        events.length = recorded;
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
    accessTokenLifespan: 900,
    refreshTokenLifespan: 86_400,
  });
  await app.register(rateLimit, {
    max: 1_000_000,
    timeWindow: 60_000,
    keyGenerator: realmRateLimitKey,
  });
  await app.register(errorHandler);
  await app.register(
    async (scope) => {
      scope.addHook('onRoute', (route) => void routes.push(route));
      // As the account module does for every route of the family.
      scope.addHook('onSend', async (_request, reply) => {
        reply.header('Cache-Control', 'no-store');
      });
      scope.addContentTypeParser(
        MERGE_PATCH_MEDIA_TYPE,
        { parseAs: 'string' },
        scope.getDefaultJsonParser('error', 'error')
      );
      registerAccountAgentRoutes(scope);
    },
    { prefix: PREFIX }
  );
  await app.ready();
});

afterEach(async () => {
  await app.close();
});

/** An account token as the code exchange mints it, of a sign-in `age` seconds old. */
async function token(
  userId = ADA,
  {
    age = 10,
    ...claims
  }: {
    age?: number;
    act?: { sub: string };
    treeId?: string;
    amr?: string[];
  } = {}
): Promise<string> {
  const session = { sid: SESSION };
  return app.jwtUtils.signAccessToken(tokenRealm(REALM), {
    sub: userId,
    clientId: 'account-console',
    aud: API_FAMILY_AUDIENCES.account,
    scope: 'qauth:account:read qauth:account:write',
    authTime: (Math.floor(Date.now() / 1000) - age) * 1000,
    amr: ['pwd'],
    ...session,
    ...claims,
  });
}

async function call(
  method: 'GET' | 'POST' | 'PATCH',
  path: string,
  options: {
    bearer?: string;
    body?: unknown;
    ifMatch?: string;
    address?: string;
  } = {}
) {
  return app.inject({
    method,
    url: `${PREFIX}${path}`,
    ...(options.address === undefined
      ? {}
      : { remoteAddress: options.address }),
    headers: {
      authorization: `Bearer ${options.bearer ?? (await token())}`,
      ...(options.ifMatch === undefined ? {} : { 'if-match': options.ifMatch }),
      ...(options.body === undefined
        ? {}
        : {
            'content-type':
              method === 'PATCH' ? MERGE_PATCH_MEDIA_TYPE : 'application/json',
          }),
    },
    ...(options.body === undefined
      ? {}
      : { payload: JSON.stringify(options.body) }),
  });
}

/** Create an agent, and give back its path, its `ETag` and its body. */
async function created(body: Record<string, unknown> = {}) {
  const response = await call('POST', '/agents', {
    body: { ...NEW_AGENT, ...body },
  });
  expect(response.statusCode, response.body).toBe(201);
  const agent = response.json<{ id: string }>();
  return {
    agent,
    path: `/agents/${agent.id}`,
    etag: String(response.headers.etag),
  };
}

/** Every route of an agent, with a body it takes. */
const ROUTES = (path: string) =>
  [
    ['GET', '/agents'],
    ['POST', '/agents', { handle: 'another', displayName: 'Another' }],
    ['GET', path],
    ['PATCH', path, { displayName: 'Changed' }],
    ['POST', `${path}/deactivate`],
    ['POST', `${path}/reactivate`],
    ['POST', `${path}/revoke`],
  ] as const;

const components = componentValidator(contract.ACCOUNT_OPENAPI);

/** The body of a 200, held to the contract's schema `name`. */
function answered<Body = Record<string, unknown>>(
  response: Awaited<ReturnType<typeof call>>,
  name: string
): Body {
  expect(response.statusCode, response.body).toBe(200);
  const validate = components.schema(name);
  const body = response.json<Body>();
  expect(validate(body), describeErrors(validate)).toBe(true);
  return body;
}

/** A live tree of a root and a child that roots in the agent `agentId`, or in none. */
async function plant(
  agentId: string | null,
  { userId = ADA, expiresAt = Date.now() + 60_000 } = {}
): Promise<readonly LedgerRow[]> {
  const row = {
    treeId: randomUUID(),
    realmId: REALM.id,
    userId,
    agentId,
    clientId: 'release-lead',
    scope: ['openid'],
    aud: ['https://api.example.com'],
    issuedAt: Date.now() - 1000,
    expiresAt,
  };
  const root = await store.ledger.insert({
    ...row,
    jti: randomUUID(),
    nodeId: randomUUID(),
    kind: 'root',
    depth: 0,
  });
  const child = await store.ledger.insert({
    ...row,
    jti: randomUUID(),
    nodeId: randomUUID(),
    parentJti: root.jti,
    parentNodeId: root.nodeId,
    kind: 'spawn',
    depth: 1,
  });
  return [root, child];
}

/** The rows of `trees` that are not revoked. */
const liveOf = (...trees: (readonly LedgerRow[])[]) =>
  trees.flat().filter(({ revokedAt }) => revokedAt === null);

const typesOf = (recorded: readonly StoredEvent[]) =>
  recorded.map(({ type }) =>
    type.replace('urn:qauth:event:', '').replace(':v1-rc.0', '')
  );

describe('the contract', () => {
  it('has every route, with its rules and as experimental, and counts each route apart', () => {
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
          perAddress: (route.config?.rateLimit as { max: number } | undefined)
            ?.max,
        };
      });
    const specified = contract.ACCOUNT_OPERATIONS.filter(
      (operation) => operation.tag === 'Agents'
    ).map((operation) => ({
      id: operation.id,
      method: operation.method,
      path: operation.path,
      stability: contract.operationStability(operation),
      class: operation.class,
      permission: operation.permission,
      freshAuthentication: operation.freshAuthentication,
      actChain: operation.actChain,
      perAddress: AGENT_ADDRESS_LIMIT,
    }));
    const byId = (a: { id: unknown }, b: { id: unknown }) =>
      String(a.id).localeCompare(String(b.id));
    expect(served.sort(byId)).toEqual(specified.sort(byId));
    expect(Object.keys(AGENT_PERSON_LIMITS).sort()).toEqual(
      specified.map(({ id }) => id)
    );
  });

  it('bounds an agent as the stores and the events do', () => {
    expect(contract.AGENT_LIMITS).toMatchObject({
      perPerson: MAX_AGENTS_PER_PERSON,
      ceilingBytes: AGENT_ROOT_CEILING_LIMITS.bytes,
      ceilingScopes: AGENT_ROOT_CEILING_LIMITS.scopes,
      ceilingScopeMaxLength: AGENT_ROOT_CEILING_LIMITS.scopeMaxLength,
      ceilingAdapters: AGENT_ROOT_CEILING_LIMITS.adapters,
      ceilingLocations: AGENT_ROOT_CEILING_LIMITS.locations,
      ceilingActions: AGENT_ROOT_CEILING_LIMITS.actions,
      ceilingLocationMaxLength: AGENT_ROOT_CEILING_LIMITS.locationMaxLength,
      ceilingActionMaxLength: AGENT_ROOT_CEILING_LIMITS.actionMaxLength,
    });
    expect(AGENT_HANDLE.source).toBe(AGENT_HANDLE_PATTERN.source);
    const patch = (
      contract.ACCOUNT_OPENAPI as unknown as {
        components: {
          schemas: {
            AgentPatch: { properties: Record<string, unknown> };
          };
        };
      }
    ).components.schemas.AgentPatch.properties;
    expect(Object.keys(patch).sort()).toEqual([...AGENT_FIELDS].sort());
  });

  it('takes the adapters, locations and actions the contract takes, and no others', () => {
    const { rights } = (
      contract.ACCOUNT_OPENAPI as unknown as {
        components: {
          schemas: {
            AgentRootCeiling: {
              properties: {
                rights: {
                  propertyNames: { pattern: string };
                  additionalProperties: {
                    properties: Record<
                      'locations' | 'actions',
                      { items: { pattern: string } }
                    >;
                  };
                };
              };
            };
          };
        };
      }
    ).components.schemas.AgentRootCeiling.properties;
    const { locations, actions } = rights.additionalProperties.properties;
    expect({
      adapter: rights.propertyNames.pattern,
      location: locations.items.pattern,
      action: actions.items.pattern,
    }).toEqual({
      adapter: CREDENTIAL_ADAPTER_NAME_PATTERN.source,
      location: AGENT_RIGHT_PATTERN.source,
      action: AGENT_RIGHT_PATTERN.source,
    });
  });
});

describe('an agent', () => {
  it('is created by a verified account, read back, and recorded', async () => {
    const { agent, path, etag } = await created({
      description: 'Prepares the releases.',
      profileVisibility: 'private',
      rootCeiling: CEILING,
    });
    expect(agent).toMatchObject({
      ...NEW_AGENT,
      description: 'Prepares the releases.',
      profileVisibility: 'private',
      rootCeiling: CEILING,
      active: true,
      handleFixed: false,
    });

    const read = await call('GET', path);
    expect(read.statusCode).toBe(200);
    expect(read.json()).toEqual(agent);
    expect(read.headers.etag).toBe(etag);
    expect((await call('GET', '/agents')).json()).toEqual({
      items: [agent],
      nextCursor: null,
    });
    expect(events).toEqual([
      expect.objectContaining({
        type: 'urn:qauth:event:user.agent_created:v1-rc.0',
        data: { agentId: agent.id, handle: 'release-bot' },
        subject: { type: 'user', id: ADA },
        client: { id: 'account-console' },
      }),
    ]);
  });

  it('starts public and with a ceiling that lets no tree name it, when nothing is said', async () => {
    const { agent } = await created();
    expect(agent).toMatchObject({
      description: null,
      profileVisibility: 'public',
      rootCeiling: { scopes: [], rights: {} },
    });
  });

  it('is refused to an account whose primary identity is not proved, recorded once', async () => {
    verified = false;
    const response = await call('POST', '/agents', { body: NEW_AGENT });
    expect(response.statusCode).toBe(403);
    expect(response.json()).toMatchObject({ code: 'forbidden' });
    // No scope lifts it, so the challenge names none.
    expect(response.headers['www-authenticate']).not.toContain('scope');
    expect(agents.size).toBe(0);
    expect(typesOf(events)).toEqual(['user.agent_ownership_refused']);
    expect(events[0]?.data).toMatchObject({ action: 'agent_creation' });
  });

  it('needs a fresh sign-in to be created, and none to be changed', async () => {
    const old = await token(ADA, { age: 600 });
    const response = await call('POST', '/agents', {
      bearer: old,
      body: NEW_AGENT,
    });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toMatchObject({
      code: 'insufficient_user_authentication',
    });
    expect(agents.size).toBe(0);

    const { path, etag } = await created();
    for (const [method, url, body] of ROUTES(path).slice(2)) {
      const answer = await call(method, url, {
        bearer: old,
        body,
        ifMatch: etag,
      });
      expect(answer.statusCode, `${method} ${url}`).toBe(200);
    }
  });

  it.each([
    ['a handle in capitals', { handle: 'Release' }, '/handle'],
    [
      'a handle that reads as an id',
      { handle: '0190f5a8-7c3e-7d10-8a4b-3c2d1e0f9a8b' },
      '/handle',
    ],
    ['a name with markup', { displayName: '<b>bot</b>' }, '/displayName'],
    ['a name that is blank', { displayName: ' ' }, '/displayName'],
    ['a text of two lines', { description: 'one\ntwo' }, '/description'],
    [
      'a location with markup',
      {
        rootCeiling: {
          scopes: [],
          rights: { a: { locations: ['<i>'], actions: [] } },
        },
      },
      '/rootCeiling/rights/a/locations/0',
    ],
    ['an owner', { ownerUserId: BOB }, ''],
    ['a switch', { active: false }, ''],
  ])('is not created with %s', async (_what, member, pointer) => {
    const response = await call('POST', '/agents', {
      body: { ...NEW_AGENT, ...member },
    });
    expect(response.statusCode, response.body).toBe(400);
    expect(response.json()).toMatchObject({
      code: 'validation_error',
      errors: [{ pointer: expect.stringContaining(pointer) as string }],
    });
    expect(agents.size).toBe(0);
  });

  it('has a handle of its own', async () => {
    await created();
    const again = await call('POST', '/agents', { body: NEW_AGENT });
    expect(again.statusCode).toBe(409);
    expect(again.json()).toMatchObject({ code: 'conflict' });
    expect(typesOf(events)).toEqual(['user.agent_created']);
  });

  it('is paged newest first', async () => {
    for (const handle of ['one', 'two', 'three']) await created({ handle });
    const first = (await call('GET', '/agents?limit=2')).json<{
      items: { handle: string }[];
      nextCursor: string;
    }>();
    const second = (
      await call('GET', `/agents?limit=2&cursor=${first.nextCursor}`)
    ).json<{ items: { handle: string }[]; nextCursor: null }>();
    expect(
      [...first.items, ...second.items].map(({ handle }) => handle)
    ).toEqual(['three', 'two', 'one']);
    expect(second.nextCursor).toBeNull();
  });
});

describe('who reaches an agent', () => {
  it('is its owner alone: to anybody else it is a 404, as one that does not exist', async () => {
    const { agent, path, etag } = await created();
    const bob = await token(BOB);
    expect((await call('GET', '/agents', { bearer: bob })).json()).toEqual({
      items: [],
      nextCursor: null,
    });
    for (const [method, url, body] of ROUTES(path).slice(2)) {
      const answers = [];
      for (const target of [url, url.replace(agent.id, randomUUID())]) {
        const answer = await call(method, target, {
          bearer: bob,
          body,
          ifMatch: etag,
        });
        expect(answer.statusCode, `${method} ${target}`).toBe(404);
        answers.push(answer.json<{ code: string }>().code);
      }
      expect(answers).toEqual(['not_found', 'not_found']);
    }
    expect(agents.get(agent.id)?.version).toBe(1);
  });

  it('is no agent: a token of a tree is 401, and one with an act chain 403, on every route', async () => {
    const { path, etag } = await created();
    events = [];
    const ofTree = await token(ADA, { treeId: randomUUID() });
    const delegated = await token(ADA, { act: { sub: 'an-agent' } });
    const both = await token(ADA, {
      treeId: randomUUID(),
      act: { sub: 'an-agent' },
    });
    for (const [method, url, body] of ROUTES(path)) {
      for (const [bearer, status, code] of [
        [ofTree, 401, 'invalid_access_token'],
        [both, 401, 'invalid_access_token'],
        [delegated, 403, 'delegated_token_refused'],
      ] as const) {
        const answer = await call(method, url, {
          bearer,
          body,
          ifMatch: etag,
        });
        expect(answer.statusCode, `${method} ${url}`).toBe(status);
        expect(answer.json()).toMatchObject({ code });
      }
    }
    expect(agents.size).toBe(1);
    expect(new Set(typesOf(events))).toEqual(
      new Set(['request.account_operation_refused'])
    );
  });
});

describe('a change of an agent', () => {
  it('writes what it names, raises the ETag and is recorded by its fields', async () => {
    const { path, etag, agent } = await created({ description: 'Old' });
    const response = await call('PATCH', path, {
      ifMatch: etag,
      body: {
        handle: 'builder',
        displayName: 'Release bot',
        description: null,
        profileVisibility: 'private',
      },
    });
    expect(response.statusCode, response.body).toBe(200);
    expect(response.json()).toMatchObject({
      handle: 'builder',
      displayName: 'Release bot',
      description: null,
      profileVisibility: 'private',
    });
    expect(response.headers.etag).not.toBe(etag);
    expect(events.at(-1)).toMatchObject({
      type: 'urn:qauth:event:user.agent_changed:v1-rc.0',
      data: {
        agentId: agent.id,
        handle: 'builder',
        // The name is what it was.
        fields: ['handle', 'description', 'profileVisibility'],
      },
    });
  });

  it('that changes nothing writes nothing and is not recorded', async () => {
    const { path, etag, agent } = await created({ rootCeiling: CEILING });
    for (const body of [
      {},
      { displayName: 'Release bot' },
      // The same sets, in another order.
      { rootCeiling: { scopes: [...CEILING.scopes].reverse() } },
    ]) {
      const response = await call('PATCH', path, { ifMatch: etag, body });
      expect(response.statusCode).toBe(200);
      expect(response.headers.etag).toBe(etag);
    }
    expect(agents.get(agent.id)?.version).toBe(1);
    expect(typesOf(events)).toEqual(['user.agent_created']);
  });

  it('needs the version it replaces', async () => {
    const { path, etag } = await created();
    const body = { displayName: 'First' };
    expect((await call('PATCH', path, { body })).statusCode).toBe(428);
    expect(
      (await call('PATCH', path, { body, ifMatch: etag })).statusCode
    ).toBe(200);
    const stale = await call('PATCH', path, {
      body: { displayName: 'Second' },
      ifMatch: etag,
    });
    expect(stale.statusCode).toBe(412);
    expect((await call('GET', path)).json()).toMatchObject(body);
  });

  it('lowers the ceiling, as a merge patch of it', async () => {
    const { path, etag } = await created({ rootCeiling: CEILING });
    const lowered = await call('PATCH', path, {
      ifMatch: etag,
      body: {
        rootCeiling: {
          rights: { 'code-host': { actions: ['contents:read'] } },
        },
      },
    });
    expect(lowered.statusCode, lowered.body).toBe(200);
    expect(lowered.json()).toMatchObject({
      rootCeiling: {
        scopes: CEILING.scopes,
        rights: {
          'code-host': {
            locations: CEILING.rights['code-host'].locations,
            actions: ['contents:read'],
          },
        },
      },
    });
    const gone = await call('PATCH', path, {
      ifMatch: String(lowered.headers.etag),
      body: {
        rootCeiling: { scopes: ['openid'], rights: { 'code-host': null } },
      },
    });
    expect(gone.json()).toMatchObject({
      rootCeiling: { scopes: ['openid'], rights: {} },
    });
  });

  it.each([
    ['a scope', { scopes: ['openid', 'widgets:write'] }],
    [
      'a location',
      {
        rights: {
          'code-host': { locations: ['https://git.example.com/acme'] },
        },
      },
    ],
    ['an action', { rights: { 'code-host': { actions: ['admin'] } } }],
    ['an adapter', { rights: { files: { locations: [], actions: [] } } }],
  ])(
    'that adds %s to the ceiling stores nothing',
    async (_what, rootCeiling) => {
      const { path, etag, agent } = await created({ rootCeiling: CEILING });
      const response = await call('PATCH', path, {
        ifMatch: etag,
        body: { displayName: 'Changed', rootCeiling },
      });
      expect(response.statusCode, response.body).toBe(422);
      expect(response.json()).toMatchObject({
        code: 'unprocessable_content',
        errors: [{ pointer: '/rootCeiling', reason: 'not_allowed' }],
      });
      expect((await call('GET', path)).json()).toEqual(agent);
      expect(typesOf(events)).toEqual(['user.agent_created']);
    }
  );

  it('keeps a handle that is fixed, and changes the rest', async () => {
    const { path, agent } = await created();
    const stored = agents.get(agent.id);
    if (stored === undefined) throw new Error('no agent');
    agents.set(agent.id, { ...stored, handleFixed: true });
    const etag = String((await call('GET', path)).headers.etag);

    const renamed = await call('PATCH', path, {
      ifMatch: etag,
      body: { handle: 'builder' },
    });
    expect(renamed.statusCode).toBe(409);
    const same = await call('PATCH', path, {
      ifMatch: etag,
      body: { handle: 'release-bot', displayName: 'Changed' },
    });
    expect(same.statusCode).toBe(200);
  });
});

describe('an agent switched off and on', () => {
  it('is recorded once each way, and stays as it is when it is so already', async () => {
    const { path, agent } = await created();
    for (const [verb, active] of [
      ['deactivate', false],
      ['deactivate', false],
      ['reactivate', true],
      ['reactivate', true],
    ] as const) {
      const response = await call('POST', `${path}/${verb}`);
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toMatchObject({ id: agent.id, active });
      expect(response.headers.etag).toBe(
        (await call('GET', path)).headers.etag
      );
    }
    expect(typesOf(events)).toEqual([
      'user.agent_created',
      'user.agent_deactivated',
      'user.agent_reactivated',
    ]);
    expect(events[1]?.data).toEqual({
      agentId: agent.id,
      handle: 'release-bot',
    });
  });
});

describe('the live sessions of an agent', () => {
  it('are counted on each answer of it, those of this agent alone, and leave its ETag as it is', async () => {
    const { agent, path, etag } = await created();
    expect(agent).toMatchObject({ liveSessions: 0 });
    const other = await created({ handle: 'other-bot' });
    await plant(agent.id);
    await plant(agent.id);
    await plant(agent.id, { expiresAt: Date.now() - 1 });
    await plant(other.agent.id);
    await plant(null);

    const read = await call('GET', path);
    expect(answered(read, 'Agent')).toMatchObject({ liveSessions: 2 });
    expect(read.headers.etag).toBe(etag);
    const { items } = answered<{ items: Record<string, unknown>[] }>(
      await call('GET', '/agents'),
      'AgentPage'
    );
    expect(
      Object.fromEntries(
        items.map((each) => [each['id'], each['liveSessions']])
      )
    ).toEqual({ [agent.id]: 2, [other.agent.id]: 1 });
    // A session that started since the read does not stand in the way of a change.
    const changed = await call('PATCH', path, {
      body: { displayName: 'Changed' },
      ifMatch: etag,
    });
    expect(answered(changed, 'Agent')).toMatchObject({ liveSessions: 2 });
  });

  it('end at once by the owner’s hand, however old the sign-in, and the agent stays active', async () => {
    const { agent, path, etag } = await created();
    const other = await created({ handle: 'other-bot' });
    const mine = [await plant(agent.id), await plant(agent.id)];
    const rest = [await plant(other.agent.id), await plant(null)];
    events = [];

    const ended = answered(
      await call('POST', `${path}/revoke`, {
        bearer: await token(ADA, { age: 8 * 3600 }),
      }),
      'AgentRevocation'
    );

    expect(ended).toMatchObject({ endedSessions: 2, endedNodes: 4 });
    expect(Date.parse(String(ended['lastTokenExpiresAt']))).toBeGreaterThan(
      Date.now()
    );
    expect(liveOf(...mine)).toEqual([]);
    expect(liveOf(...rest)).toHaveLength(4);
    for (const row of mine.flat()) {
      expect(row).toMatchObject({
        revokedBy: `user:${ADA}`,
        revokeReason: 'owner_revocation',
      });
      expect(denylist).toContain(row.jti);
    }
    expect(denylist.size).toBe(4);
    expect(events).toEqual([
      expect.objectContaining({
        type: 'urn:qauth:event:user.agent_authority_ended:v1-rc.0',
        actor: { type: 'user', id: ADA },
        subject: { type: 'user', id: ADA },
        client: { id: 'account-console' },
        data: {
          agentId: agent.id,
          handle: 'release-bot',
          endedSessions: 2,
          endedNodes: 4,
          reason: 'owner_revocation',
        },
      }),
    ]);
    const read = await call('GET', path);
    expect(answered(read, 'Agent')).toMatchObject({
      active: true,
      liveSessions: 0,
    });
    expect(read.headers.etag).toBe(etag);
  });

  it('end with the codes that could start one, which alone are recorded too, and a second stop records nothing', async () => {
    const { agent, path } = await created();
    const other = await created({ handle: 'other-bot' });
    codes = [agent.id, other.agent.id, agent.id];
    events = [];

    for (let n = 0; n < 2; n += 1)
      expect(
        answered(await call('POST', `${path}/revoke`), 'AgentRevocation')
      ).toEqual({ endedSessions: 0, endedNodes: 0, lastTokenExpiresAt: null });

    expect(codes).toEqual([other.agent.id]);
    expect(events).toMatchObject([{ data: { endedSessions: 0 } }]);
  });

  it('end as the agent is deactivated, and none comes back when it is active again', async () => {
    const { agent, path } = await created();
    const mine = await plant(agent.id);
    codes = [agent.id];
    events = [];

    expect(
      answered(await call('POST', `${path}/deactivate`), 'Agent')
    ).toMatchObject({ active: false, liveSessions: 0 });

    expect(liveOf(mine)).toEqual([]);
    expect(codes).toEqual([]);
    expect(typesOf(events)).toEqual([
      'user.agent_deactivated',
      'user.agent_authority_ended',
    ]);
    expect(events[1]?.data).toMatchObject({
      endedSessions: 1,
      reason: 'agent_deactivated',
    });
    expect(
      answered(await call('POST', `${path}/reactivate`), 'Agent')
    ).toMatchObject({ active: true, liveSessions: 0 });
    expect(liveOf(mine)).toEqual([]);
  });

  it('of an agent that was inactive already end with a second deactivation, as those from an earlier release', async () => {
    const { agent, path } = await created();
    await call('POST', `${path}/deactivate`);
    const left = await plant(agent.id);
    events = [];

    expect((await call('POST', `${path}/deactivate`)).statusCode).toBe(200);

    expect(liveOf(left)).toEqual([]);
    expect(typesOf(events)).toEqual(['user.agent_authority_ended']);
  });

  it('are nobody else’s to end: another person’s agent is 404', async () => {
    const { agent, path } = await created();
    const mine = await plant(agent.id);
    events = [];
    for (const verb of ['revoke', 'deactivate']) {
      const response = await call('POST', `${path}/${verb}`, {
        bearer: await token(BOB),
      });
      expect(response.statusCode, verb).toBe(404);
    }
    expect(liveOf(mine)).toHaveLength(2);
    expect(agents.get(agent.id)).toMatchObject({ active: true });
    expect(events).toEqual([]);
  });

  it('stay, and the agent active, when the event cannot be recorded', async () => {
    const { agent, path } = await created();
    const mine = await plant(agent.id);
    for (const verb of ['revoke', 'deactivate']) {
      const fault = failOnce(app.repositories.events, 'emit');
      expect((await call('POST', `${path}/${verb}`)).statusCode).toBe(500);
      expect(fault.failed(), verb).toBe(true);
    }
    expect(store.rows.filter((row) => row.revokedAt === null)).toHaveLength(
      mine.length
    );
    expect(agents.get(agent.id)).toMatchObject({ active: true });
    expect(denylist.size).toBe(0);
  });
});

describe('the limits of a route', () => {
  it('count a person’s calls apart from another’s, those its rules refuse too', async () => {
    const { max } = AGENT_PERSON_LIMITS['account.agents.create'];
    const old = await token(ADA, { age: 600 });
    for (let n = 0; n < max; n += 1)
      expect((await call('POST', '/agents', { bearer: old })).statusCode).toBe(
        401
      );
    const over = await call('POST', '/agents', { body: NEW_AGENT });
    expect(over.statusCode).toBe(429);
    expect(over.json()).toMatchObject({ code: 'too_many_requests' });
    expect(Number(over.headers['retry-after'])).toBeGreaterThan(0);

    // Another route of the person, and another person at this one.
    expect((await call('GET', '/agents')).statusCode).toBe(200);
    expect(
      (
        await call('POST', '/agents', {
          bearer: await token(BOB, { age: 600 }),
        })
      ).statusCode
    ).toBe(401);
  });

  it('count no call of an act-chain token as the person’s', async () => {
    const { max } = AGENT_PERSON_LIMITS['account.agents.deactivate'];
    const { path } = await created();
    const bearer = await token(ADA, { act: { sub: 'somebody' } });
    for (let n = 0; n <= max; n += 1)
      expect(
        (await call('POST', `${path}/deactivate`, { bearer })).statusCode
      ).toBe(403);
    expect((await call('POST', `${path}/deactivate`)).statusCode).toBe(200);
  });

  it('count an address before its token is read', async () => {
    const at = { bearer: 'no-token', address: '192.0.2.7' };
    for (let n = 0; n < AGENT_ADDRESS_LIMIT; n += 1)
      await call('GET', '/agents', at);
    expect((await call('GET', '/agents', at)).statusCode).toBe(429);
    expect(
      (await call('GET', '/agents', { address: '192.0.2.8' })).statusCode
    ).toBe(200);
  });
});

// outside replay: the switch is off on the server the replays run on, and a store that fails at one moment
describe('the walks of the flows', () => {
  const creation = flowWalks('authority-tree/create-agent');
  const change = flowWalks('authority-tree/change-agent');
  const stop = flowWalks('authority-tree/revoke-agent');
  type Response = Awaited<ReturnType<typeof call>>;
  type Given = Readonly<Record<string, string>>;

  /** Spend every call the person has of a route in its window. */
  async function spend(
    operation: keyof typeof AGENT_PERSON_LIMITS,
    method: 'POST' | 'PATCH',
    path: string
  ): Promise<void> {
    // Refused by the route's own rules, each of which comes after the count.
    const bearer = await token(ADA, { age: 600 });
    for (let n = 0; n < AGENT_PERSON_LIMITS[operation].max; n += 1)
      await call(method, path, { bearer });
  }

  describe(creation.id, () => {
    const walked = (
      given: Given,
      ends: string,
      run: () => Promise<Response>,
      events: readonly string[] = ['CREATE']
    ) =>
      creation.walk({ given, events, ends }, async () => {
        const before = agents.size;
        const response = await run();
        expect(agents.size).toBe(before + (ends === 'created' ? 1 : 0));
        return httpAnswer(response);
      });
    const create = async (
      claims: Parameters<typeof token>[1] = {},
      body: unknown = NEW_AGENT
    ) => call('POST', '/agents', { bearer: await token(ADA, claims), body });

    it('creates an agent', () => walked({}, 'created', () => create()));

    it('refuses an agent’s token, a call past the limit and a sign-in that is not fresh', async () => {
      await walked({ token: 'ofTree' }, 'invalid_access_token.of_tree', () =>
        create({ treeId: randomUUID() })
      );
      await walked(
        { token: 'delegated' },
        'delegated_token_refused.act_chain',
        () => create({ act: { sub: 'somebody' } })
      );
      await walked(
        { signIn: 'stale' },
        'insufficient_user_authentication.too_old',
        () => create({ age: 600 })
      );
      await walked(
        { factor: 'weaker' },
        'insufficient_user_authentication.strongest_factor',
        () => create({ amr: ['otp'] })
      );
      sessionEndedAt = Date.now();
      await walked(
        { session: 'ended' },
        'insufficient_user_authentication.session_ended',
        () => create()
      );
      sessionEndedAt = null;
      await spend('account.agents.create', 'POST', '/agents');
      await walked({ calls: 'over' }, 'too_many_requests.person', () =>
        create()
      );
    });

    it('refuses a body that breaks a rule, an owner who is not verified, and a handle that is taken', async () => {
      await walked({ body: 'refused' }, 'validation_error.body', () =>
        create({}, { handle: 'release-bot' })
      );
      verified = false;
      await walked({ owner: 'unverified' }, 'forbidden.unverified_owner', () =>
        create()
      );
      verified = true;
      accountThere = false;
      await walked(
        { account: 'gone' },
        'invalid_access_token.account_gone',
        () => create()
      );
      accountThere = true;
      ownedElsewhere = MAX_AGENTS_PER_PERSON;
      await walked({ owned: 'full' }, 'forbidden.agent_limit', () => create());
      ownedElsewhere = MAX_AGENTS_PER_PERSON - 2;
      await created();
      await walked({ handle: 'taken' }, 'conflict.handle_taken', () =>
        create()
      );
    });

    it('creates nothing while a store fails', async () => {
      const { sessions, userCredentials, agents: store } = app.repositories;
      for (const [passed, ends, failure, fail] of [
        [
          [],
          'service_unavailable.factors',
          'FAIL.unavailable',
          () => failOnce(sessions, 'findById'),
        ],
        [
          ['DONE'],
          'service_unavailable.factors',
          'FAIL.unavailable',
          () => failOnce(userCredentials, 'findAllByUserId'),
        ],
        [
          ['DONE', 'DONE'],
          'server_error.owner',
          'FAIL.server',
          () => failOnce(userCredentials, 'findPrimaryByUserId'),
        ],
        [
          ['DONE', 'DONE', 'DONE'],
          'server_error.store',
          'FAIL.server',
          () => failOnce(store, 'create'),
        ],
      ] as const) {
        const fault = fail();
        await walked({}, ends, () => create(), ['CREATE', ...passed, failure]);
        expect(fault.failed(), ends).toBe(true);
      }
      expect(typesOf(events)).not.toContain('user.agent_created');
    });
  });

  describe(change.id, () => {
    let path: string;
    let etag: string;
    let id: string;

    beforeEach(async () => {
      const made = await created({ rootCeiling: CEILING });
      ({ path, etag } = made);
      id = made.agent.id;
    });

    const walked = (
      given: Given,
      ends: string,
      run: () => Promise<Response>,
      walkEvents: readonly string[] = ['CHANGE']
    ) =>
      change.walk({ given, events: walkEvents, ends }, async () => {
        const before = agents.get(id)?.version ?? 0;
        const response = await run();
        expect(agents.get(id)?.version).toBe(
          before + (ends === 'changed' ? 1 : 0)
        );
        return httpAnswer(response);
      });
    const send = async (
      body: unknown = { displayName: 'Changed' },
      {
        ifMatch = etag,
        url = path,
        ...claims
      }: Parameters<typeof token>[1] & {
        ifMatch?: string | null;
        url?: string;
      } = {}
    ) =>
      call('PATCH', url, {
        bearer: await token(ADA, claims),
        body,
        ...(ifMatch === null ? {} : { ifMatch }),
      });

    it('changes what differs, and nothing where nothing does', async () => {
      await walked({ change: 'none' }, 'unchanged', () =>
        send({ displayName: 'Release bot' })
      );
      await walked({ change: 'lowerCeiling' }, 'changed', () =>
        send({ rootCeiling: { scopes: [] } })
      );
      await walked({}, 'changed', () => send(undefined, { ifMatch: '*' }));
    });

    it('refuses an agent’s token, and a call past the limit', async () => {
      await walked({ token: 'ofTree' }, 'invalid_access_token.of_tree', () =>
        send(undefined, { treeId: randomUUID() })
      );
      await walked(
        { token: 'delegated' },
        'delegated_token_refused.act_chain',
        () => send(undefined, { act: { sub: 'somebody' } })
      );
      await spend('account.agents.update', 'PATCH', path);
      await walked({ calls: 'over' }, 'too_many_requests.person', () => send());
    });

    it('refuses what it may not write', async () => {
      await walked(
        { ifMatch: 'missing' },
        'precondition_required.no_if_match',
        () => send(undefined, { ifMatch: null })
      );
      await walked({ body: 'refused' }, 'validation_error.body', () =>
        send({ displayName: '' })
      );
      await walked({ agent: 'missing' }, 'not_found.agent', () =>
        send(undefined, { url: `/agents/${randomUUID()}` })
      );
      await walked(
        { ifMatch: 'stale' },
        'precondition_failed.version_moved',
        () => send(undefined, { ifMatch: '"another"' })
      );
      await walked(
        { change: 'widerCeiling' },
        'unprocessable_content.ceiling_raised',
        () => send({ rootCeiling: { scopes: ['widgets:write'] } })
      );
      await created({ handle: 'taken' });
      await walked({ change: 'takenHandle' }, 'conflict.handle_taken', () =>
        send({ handle: 'taken' })
      );
      const stored = agents.get(id);
      if (stored === undefined) throw new Error('no agent');
      agents.set(id, { ...stored, handleFixed: true });
      await walked({ change: 'fixedHandle' }, 'conflict.handle_fixed', () =>
        send({ handle: 'builder' }, { ifMatch: '*' })
      );
    });

    it('changes nothing while the store fails', async () => {
      const fault = failOnce(app.repositories.agents, 'update');
      await walked({}, 'server_error.store', () => send(), [
        'CHANGE',
        'FAIL.server',
      ]);
      expect(fault.failed()).toBe(true);
    });
  });

  describe(stop.id, () => {
    let path: string;
    let id: string;

    beforeEach(async () => {
      const made = await created();
      path = made.path;
      id = made.agent.id;
      await plant(id);
    });

    const walked = (
      given: Given,
      ends: string,
      run: () => Promise<Response>,
      walkEvents: readonly string[] = ['STOP']
    ) =>
      stop.walk({ given, events: walkEvents, ends }, async () =>
        httpAnswer(await run())
      );
    const send = async (
      asks: 'revoke' | 'deactivate',
      claims: Parameters<typeof token>[1] = {},
      url = path
    ) => call('POST', `${url}/${asks}`, { bearer: await token(ADA, claims) });

    it('ends the sessions, and nothing a second time', async () => {
      await walked({}, 'ended.sessions', () => send('revoke'));
      await walked({ sessions: 'none' }, 'nothing_ended', () => send('revoke'));
    });

    it('deactivates the agent with its sessions, and one that is inactive', async () => {
      await walked({ asks: 'deactivate' }, 'deactivated', () =>
        send('deactivate')
      );
      await walked(
        { asks: 'deactivate', sessions: 'none' },
        'deactivated',
        () => send('deactivate')
      );
    });

    it.each(['revoke', 'deactivate'] as const)(
      'refuses an agent’s token, an admin’s, and an agent that is not theirs, on %s',
      async (asks) => {
        await walked(
          { token: 'ofTree', asks },
          'invalid_access_token.of_tree',
          () => send(asks, { treeId: randomUUID() })
        );
        await walked(
          { token: 'delegated', asks },
          'delegated_token_refused.act_chain',
          () => send(asks, { act: { sub: 'admin' } })
        );
        await walked({ agent: 'missing', asks }, 'not_found.agent', () =>
          send(asks, {}, `/agents/${randomUUID()}`)
        );
        const operation = `account.agents.${asks}` as const;
        for (let n = 0; n < AGENT_PERSON_LIMITS[operation].max; n += 1)
          await send(asks, {}, `/agents/${randomUUID()}`);
        await walked({ calls: 'over', asks }, 'too_many_requests.person', () =>
          send(asks)
        );
        expect(liveOf(store.rows)).toHaveLength(2);
      }
    );

    it.each(['revoke', 'deactivate'] as const)(
      'asks to try %s again once the sessions have ended and the cache takes no write',
      async (asks) => {
        cacheIsUp = false;
        await walked(
          { asks },
          'service_unavailable.token_denylist',
          () => send(asks),
          ['STOP', 'DONE', 'FAIL.unavailable']
        );
        expect(liveOf(store.rows)).toEqual([]);
        expect(denylist.size).toBe(0);
        cacheIsUp = true;
        await walked(
          { asks, sessions: 'none' },
          asks === 'revoke' ? 'nothing_ended' : 'deactivated',
          () => send(asks)
        );
        expect(denylist.size).toBe(2);
      }
    );

    it('ends nothing while the store fails', async () => {
      const fault = failOnce(store.ledger, 'endTreesOfAgent');
      await walked({}, 'server_error.store', () => send('revoke'), [
        'STOP',
        'FAIL.server',
      ]);
      expect(fault.failed()).toBe(true);
      expect(liveOf(store.rows)).toHaveLength(2);
    });
  });
});
