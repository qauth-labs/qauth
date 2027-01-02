import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';

import rateLimit from '@fastify/rate-limit';
import type { AccountApproval } from '@qauth-labs/fastify-plugin-db';
import { jwtPlugin } from '@qauth-labs/fastify-plugin-jwt';
import {
  createTestSigner,
  type TestSigner,
} from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import * as contract from '@qauth-labs/shared-account-contract';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import Fastify, { type FastifyInstance, type RouteOptions } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../config/env', () => ({
  env: { NODE_ENV: 'test', AUTHORITY_TREE_ENABLED: true },
}));

import {
  APPROVED_RENAME,
  approvedRelabelPath,
  approvedRenamePath,
  approvedRenameRoutes,
  type ApprovedRenameRuns,
} from '../../../testing/account-approval-operation';
import { before, failOnce } from '../../../testing/flow-faults';
import { httpAnswer } from '../../../testing/http-answer';
import {
  type MemoryAccountApprovals,
  memoryAccountApprovals,
} from '../../../testing/memory-account-approvals';
import { supplyRequestRealm, testRealm } from '../../../testing/request-realm';
import { registerAccountApprovals } from '../../account-approvals/operations';
import { ACCOUNT_APPROVAL_LIFETIME_MS } from '../../account-approvals/status';
import { API_FAMILY_AUDIENCES } from '../../api-conventions/families';
import {
  AGENT_ADDRESS_LIMIT,
  APPROVAL_PERSON_LIMITS,
} from '../../helpers/account-agent-limits';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { tokenRealm } from '../../helpers/realm-url';
import { requestRealm } from '../../helpers/request-realm';
import errorHandler from '../../plugins/error-handler';
import { registerAccountApprovalRoutes } from './approvals';

/**
 * The approvals of account operations (#1665) behind the real token guard and the
 * real error handler, over approvals kept in memory, with one operation that asks
 * for a passkey approval: what filing, reading and withdrawing answer, and what
 * the gate lets through. The page that approves one is in
 * `helpers/account-approval-page.test.ts`. What only a database can prove is in
 * `account-approvals.integration.test.ts`.
 */

const REALM = testRealm({
  id: 'aaaaaaaa-0000-4000-8000-00000000000a',
  issuer: 'https://auth.test.example.com',
});
const ADA = '11111111-1111-4111-8111-111111111111';
const BOB = '22222222-2222-4222-8222-222222222222';
const AGENT = '44444444-4444-4444-8444-444444444444';
const OTHER_AGENT = '55555555-5555-4555-8555-555555555555';
const SESSION = '33333333-3333-4333-8333-333333333333';
const SOME_ID = '66666666-6666-4666-8666-666666666666';
const PREFIX = contract.ACCOUNT_API_PREFIX;
/** The secret a body carries: no part of it may be stored or logged. */
const KEY = 'nobody-else-may-read-this-key';

interface Agent {
  id: string;
  ownerUserId: string;
  handle: string;
  displayName: string;
  version: number;
}

interface StoredEvent {
  readonly type: string;
  readonly data: Record<string, unknown>;
  readonly subject?: { readonly id: string };
  readonly actor?: { readonly id: string };
}

let app: FastifyInstance;
let signer: TestSigner;
let approvals: MemoryAccountApprovals;
let agents: Map<string, Agent>;
let events: StoredEvent[];
let logged: string[];
let runs: ApprovedRenameRuns;
/** Whether the accounts' primary identity is proved. */
let verified: boolean;
/** The passkeys each account may approve with. */
let passkeys: string[];
/** Whether the accounts are still there when a use locks them. */
let accountThere: boolean;
const routes: RouteOptions[] = [];

const owned = async (_realmId: string, owner: string, id: string) => {
  const agent = agents.get(id);
  return agent?.ownerUserId === owner ? agent : undefined;
};

/** A transaction that gives back what was there before when its work throws. */
async function transaction<T>(work: (tx: unknown) => Promise<T>): Promise<T> {
  const before = {
    approvals: new Map(approvals.rows),
    agents: new Map(agents),
    events: [...events],
  };
  try {
    return await work({});
  } catch (error) {
    approvals.rows.clear();
    for (const [id, row] of before.approvals) approvals.rows.set(id, row);
    agents = before.agents;
    events = before.events;
    throw error;
  }
}

beforeEach(async () => {
  approvals = memoryAccountApprovals();
  events = [];
  logged = [];
  runs = { names: [], fails: false };
  verified = true;
  passkeys = ['passkey-1'];
  accountThere = true;
  agents = new Map(
    [
      [AGENT, ADA],
      [OTHER_AGENT, ADA],
    ].map(([id, owner], index) => [
      String(id),
      {
        id: String(id),
        ownerUserId: String(owner),
        handle: `bot-${index}`,
        displayName: 'Release bot',
        version: 1,
      },
    ])
  );
  routes.length = 0;
  signer = createTestSigner();
  await signer.addRealm({
    id: REALM.id,
    issuer: String(REALM.issuer),
    ed25519PrivateKey: generateKeyPairSync('ed25519')
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString(),
  });
  app = Fastify({
    logger: {
      level: 'trace',
      stream: new Writable({
        write(chunk, _encoding, done) {
          logged.push(String(chunk));
          done();
        },
      }),
    },
  });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  const store = async (event: StoredEvent) => {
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
  app.decorate('accountApprovalFactor', {
    credentialsOf: async () => passkeys,
  } as never);
  app.decorate('repositories', {
    accountApprovals: approvals,
    agents: {
      findOwned: owned,
      lockOwned: owned,
      update: async (
        _realmId: string,
        id: string,
        changes: Partial<Agent>,
        version: number
      ) => {
        const agent = agents.get(id);
        if (agent?.version !== version) return undefined;
        const changed = { ...agent, ...changes, version: version + 1 };
        agents.set(id, changed);
        return changed;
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
        revokedAt: null,
      }),
    },
    userSessionEpochs: { find: async () => undefined },
    events: {
      emit: (_tx: unknown, event: StoredEvent) => store(event),
      emitInOwnTransaction: store,
    },
  } as never);
  app.decorate('db', { transaction } as never);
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
      const operations = registerAccountApprovals(scope);
      registerAccountApprovalRoutes(scope, operations);
      (await approvedRenameRoutes(runs))(scope);
    },
    { prefix: PREFIX }
  );
  await app.ready();
});

afterEach(async () => {
  vi.useRealTimers();
  await app.close();
});

/** An account token as the code exchange mints it. */
async function token(
  userId = ADA,
  claims: { act?: { sub: string }; treeId?: string; amr?: string[] } = {}
): Promise<string> {
  const session = { sid: SESSION };
  return app.jwtUtils.signAccessToken(tokenRealm(REALM), {
    sub: userId,
    clientId: 'account-console',
    aud: API_FAMILY_AUDIENCES.account,
    scope: 'qauth:account:read qauth:account:write',
    authTime: (Math.floor(Date.now() / 1000) - 10) * 1000,
    amr: ['pwd'],
    ...session,
    ...claims,
  });
}

async function call(
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  path: string,
  options: { bearer?: string; body?: unknown; approval?: string } = {}
) {
  return app.inject({
    method,
    url: `${PREFIX}${path}`,
    headers: {
      authorization: `Bearer ${options.bearer ?? (await token())}`,
      ...(options.approval === undefined
        ? {}
        : { 'qauth-approval': options.approval }),
      ...(options.body === undefined
        ? {}
        : { 'content-type': 'application/json' }),
    },
    ...(options.body === undefined
      ? {}
      : { payload: JSON.stringify(options.body) }),
  });
}

const RENAMED = { displayName: 'Deploy bot' };

const requestOf = (
  body: unknown = RENAMED,
  agentId = AGENT
): Record<string, unknown> => ({
  operation: APPROVED_RENAME,
  params: { agentId },
  body,
});

const file = (body: unknown = requestOf(), bearer?: string) =>
  call('POST', '/approvals', {
    body,
    ...(bearer === undefined ? {} : { bearer }),
  });

/** File an approval of the rename, and approve it as the page does. */
async function approved(body: unknown = RENAMED): Promise<string> {
  const response = await file(requestOf(body));
  expect(response.statusCode, response.body).toBe(201);
  const { id } = response.json<{ id: string }>();
  await approvals.approve(
    { realmId: REALM.id, userId: ADA, id },
    { credentialId: 'passkey-1', now: Date.now() }
  );
  return id;
}

const rename = (
  approval?: string,
  body: unknown = RENAMED,
  agentId = AGENT,
  bearer?: string
) =>
  call('PUT', approvedRenamePath(agentId), {
    body,
    ...(approval === undefined ? {} : { approval }),
    ...(bearer === undefined ? {} : { bearer }),
  });

const typesOf = (recorded: readonly StoredEvent[]) =>
  recorded.map(({ type }) =>
    type.replace('urn:qauth:event:', '').replace(':v1-rc.0', '')
  );

/** The refusal of a call that no approval approves: nothing ran. */
function expectNotApproved(response: Awaited<ReturnType<typeof rename>>) {
  expect(response.statusCode, response.body).toBe(403);
  expect(response.json()).toMatchObject({ code: 'approval_required' });
  expect(runs.names).toEqual([]);
  expect(agents.get(AGENT)?.displayName).toBe('Release bot');
}

const statusOf = (id: string) => approvals.rows.get(id)?.status;

describe('the contract', () => {
  it('has every route, with its rules and as experimental, and counts each route apart', () => {
    const served = routes
      .filter(
        (route) =>
          route.method !== 'HEAD' && route.url.startsWith(`${PREFIX}/approvals`)
      )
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
          approval: schema['x-qauth-approval'],
          perAddress: (route.config?.rateLimit as { max: number } | undefined)
            ?.max,
        };
      });
    const specified = contract.ACCOUNT_OPERATIONS.filter(
      (operation) => operation.tag === 'Approvals'
    ).map((operation) => ({
      id: operation.id,
      method: operation.method,
      path: operation.path,
      stability: contract.operationStability(operation),
      class: operation.class,
      permission: operation.permission,
      freshAuthentication: operation.freshAuthentication,
      actChain: operation.actChain,
      approval: contract.operationApproval(operation),
      perAddress: AGENT_ADDRESS_LIMIT,
    }));
    const byId = (a: { id: unknown }, b: { id: unknown }) =>
      String(a.id).localeCompare(String(b.id));
    expect(served.sort(byId)).toEqual(specified.sort(byId));
    expect(Object.keys(APPROVAL_PERSON_LIMITS).sort()).toEqual(
      specified.map(({ id }) => id)
    );
    expect(ACCOUNT_APPROVAL_LIFETIME_MS).toBe(
      contract.APPROVAL_LIFETIME_SECONDS * 1000
    );
  });
});

describe('filing an approval', () => {
  it('runs nothing, answers where to approve it, and records it', async () => {
    const response = await file();
    expect(response.statusCode, response.body).toBe(201);
    const approval = response.json<Record<string, string>>();
    expect(approval).toEqual({
      id: expect.any(String),
      operation: APPROVED_RENAME,
      status: 'pending',
      approvalUrl: `https://auth.test.example.com/approvals/account/${approval['id']}`,
      createdAt: expect.any(String),
      expiresAt: expect.any(String),
      usedAt: null,
    });
    expect(
      Date.parse(String(approval['expiresAt'])) -
        Date.parse(String(approval['createdAt']))
    ).toBe(5 * 60_000);
    expect(runs.names).toEqual([]);

    const row = approvals.rows.get(String(approval['id']));
    expect(row).toMatchObject({
      realmId: REALM.id,
      userId: ADA,
      operationId: APPROVED_RENAME,
      display: {
        title: 'Rename the agent bot-0',
        fields: [{ label: 'Name', value: 'Deploy bot', before: 'Release bot' }],
      },
    });
    expect(row?.opHash).toHaveLength(32);
    expect(events).toEqual([
      expect.objectContaining({
        type: 'urn:qauth:event:user.approval_filed:v1-rc.0',
        data: { approvalId: approval['id'], operation: APPROVED_RENAME },
        subject: { type: 'user', id: ADA },
        actor: expect.objectContaining({ id: ADA }),
      }),
    ]);

    const read = await call('GET', `/approvals/${approval['id']}`);
    expect(read.statusCode).toBe(200);
    expect(read.json()).toEqual(approval);
  });

  it('refuses an account that is no verified owner, which is recorded', async () => {
    verified = false;
    const response = await file();
    expect(response.statusCode, response.body).toBe(403);
    expect(response.json()).toMatchObject({ code: 'account_not_verified' });
    expect(approvals.rows.size).toBe(0);
    expect(typesOf(events)).toEqual(['user.agent_ownership_refused']);
    expect(events[0]?.data).toMatchObject({ action: 'operation_approval' });
  });

  it('tells an account with no passkey that approves to add one', async () => {
    passkeys = [];
    const response = await file();
    expect(response.statusCode, response.body).toBe(409);
    expect(response.json()).toMatchObject({ code: 'passkey_required' });
    expect(approvals.rows.size).toBe(0);
  });

  it.each([
    [
      'an operation that asks for none',
      { operation: 'account.agents.update', params: { agentId: AGENT } },
      400,
    ],
    [
      'an id that is no account operation',
      { ...requestOf(), operation: 'realms.keys.rotate' },
      400,
    ],
    ['a body its route refuses', requestOf({ displayName: '' }), 400],
    [
      'a body with a member its route does not know',
      requestOf({ ...RENAMED, owner: BOB }),
      400,
    ],
    ['a missing body', { ...requestOf(), body: undefined }, 400],
    [
      'a path parameter its route refuses',
      { ...requestOf(), params: { agentId: 'x' } },
      400,
    ],
    [
      'a member the request does not have',
      { ...requestOf(), note: 'Please approve' },
      400,
    ],
    [
      'a call too long to show whole',
      requestOf({ displayName: 'x'.repeat(1001) }),
      400,
    ],
    ['a row that is not there', requestOf(RENAMED, SOME_ID), 404],
  ])('refuses %s', async (_what, body, status) => {
    const response = await file(body);
    expect(response.statusCode, response.body).toBe(status);
    expect(approvals.rows.size).toBe(0);
    expect(events).toEqual([]);
  });

  it('files nothing for another person’s row, and says it is not there', async () => {
    const response = await file(requestOf(), await token(BOB));
    expect(response.statusCode).toBe(404);
    expect(approvals.rows.size).toBe(0);
  });

  it('keeps a secret body out of the row, the events, the answers and the log', async () => {
    const id = await approved({ ...RENAMED, key: KEY });
    const answer = await rename(id, { ...RENAMED, key: KEY });
    expect(answer.statusCode, answer.body).toBe(204);
    // A body its schema refuses, and one no approval was given for.
    const refusals = [
      await file(requestOf({ displayName: 7, key: KEY })),
      await rename(id, { displayName: 7, key: KEY }),
      await rename(id, { ...RENAMED, key: KEY }),
    ];
    const kept = JSON.stringify([
      [...approvals.rows.values()].map((row) => ({
        ...row,
        opHash: row.opHash.toString('latin1'),
        nonce: row.nonce.toString('latin1'),
      })),
      events,
      logged,
      refusals.map(({ body }) => body),
    ]);
    expect(logged.length).toBeGreaterThan(0);
    // No run of eight characters of it, in any encoding of the whole.
    for (let at = 0; at + 8 <= KEY.length; at += 1)
      expect(kept).not.toContain(KEY.slice(at, at + 8));
    expect(kept).not.toContain(
      Buffer.from(KEY).toString('base64').slice(0, 20)
    );
  });
});

describe('an operation that asks for an approval', () => {
  it('answers approval_required without one, and changes nothing', async () => {
    expectNotApproved(await rename());
    expect(events).toEqual([]);
  });

  it('runs once with one the person approved, which a second call cannot use', async () => {
    const id = await approved();
    const first = await rename(id);
    expect(first.statusCode, first.body).toBe(204);
    expect(runs.names).toEqual(['Deploy bot']);
    expect(agents.get(AGENT)).toMatchObject({
      displayName: 'Deploy bot',
      version: 2,
    });
    expect(statusOf(id)).toBe('used');
    expect(typesOf(events)).toEqual([
      'user.approval_filed',
      'user.approval_used',
    ]);
    expect((await call('GET', `/approvals/${id}`)).json()).toMatchObject({
      status: 'used',
      usedAt: expect.any(String),
    });

    const second = await rename(id);
    expect(second.statusCode).toBe(403);
    expect(second.json()).toMatchObject({ code: 'approval_required' });
    expect(runs.names).toEqual(['Deploy bot']);
  });

  it.each([
    ['another body', () => [{ displayName: 'Other bot' }, AGENT] as const],
    [
      'a body with one more member',
      () => [{ ...RENAMED, key: 'x' }, AGENT] as const,
    ],
    ['another agent', () => [RENAMED, OTHER_AGENT] as const],
  ])('refuses %s than the approved one', async (_what, callOf) => {
    const id = await approved();
    const [body, agentId] = callOf();
    expectNotApproved(await rename(id, body, agentId));
    expect(statusOf(id)).toBe('approved');
  });

  it('refuses an approval filed for another operation, its request the same', async () => {
    const id = await approved();
    expectNotApproved(
      await call('PUT', approvedRelabelPath(AGENT), {
        body: RENAMED,
        approval: id,
      })
    );
    expect(statusOf(id)).toBe('approved');
  });

  it('refuses once the row changed since it was filed', async () => {
    const id = await approved();
    const agent = agents.get(AGENT) as Agent;
    agents.set(AGENT, { ...agent, version: 2 });
    expectNotApproved(await rename(id));
  });

  it('refuses when the row changes between the gate and the transaction', async () => {
    const id = await approved();
    const { lockOwned } = app.repositories.agents;
    app.repositories.agents.lockOwned = (async (
      ...key: [string, string, string]
    ) => {
      const agent = await owned(...key);
      return agent === undefined ? undefined : { ...agent, version: 2 };
    }) as unknown as typeof lockOwned;
    expectNotApproved(await rename(id));
    expect(statusOf(id)).toBe('approved');
  });

  it('refuses one whose passkey was removed since, which the person did for a reason', async () => {
    const id = await approved();
    approvals.passkeysGone.add('passkey-1');
    expectNotApproved(await rename(id));
  });

  it('refuses one past its five minutes, and shows it as expired before the sweep', async () => {
    const id = await approved();
    const row = approvals.rows.get(id) as AccountApproval;
    approvals.rows.set(id, { ...row, expiresAt: Date.now() });
    expectNotApproved(await rename(id));
    expect((await call('GET', `/approvals/${id}`)).json()).toMatchObject({
      status: 'expired',
    });
  });

  it.each(['pending', 'declined', 'withdrawn'] as const)(
    'refuses one that is %s',
    async (status) => {
      const { id } = (await file()).json<{ id: string }>();
      const key = { realmId: REALM.id, userId: ADA, id };
      if (status === 'declined') await approvals.decline(key, Date.now());
      if (status === 'withdrawn') await approvals.withdraw(key, Date.now());
      expectNotApproved(await rename(id));
      expect(statusOf(id)).toBe(status);
    }
  );

  it.each([
    ['one that does not exist', SOME_ID],
    ['a name that is no id', 'yes'],
    ['two ids', `${SOME_ID}, ${SOME_ID}`],
  ])('refuses %s', async (_what, approval) => {
    expectNotApproved(await rename(approval));
  });

  it('refuses another person’s approval, also for a row of their own', async () => {
    const id = await approved();
    const agent = agents.get(AGENT) as Agent;
    agents.set(AGENT, { ...agent, ownerUserId: BOB });
    expectNotApproved(await rename(id, RENAMED, AGENT, await token(BOB)));
    expect(statusOf(id)).toBe('approved');
  });

  it('leaves the approval usable when the operation is rolled back', async () => {
    const id = await approved();
    runs.fails = true;
    const failed = await rename(id);
    expect(failed.statusCode).toBe(500);
    expect(agents.get(AGENT)?.displayName).toBe('Release bot');
    expect(statusOf(id)).toBe('approved');
    expect(typesOf(events)).toEqual(['user.approval_filed']);

    runs.fails = false;
    expect((await rename(id)).statusCode).toBe(204);
    expect(statusOf(id)).toBe('used');
  });

  it('uses nothing for an account that is gone', async () => {
    const id = await approved();
    accountThere = false;
    expect((await rename(id)).statusCode).toBe(401);
    expect(statusOf(id)).toBe('approved');
    expect(runs.names).toEqual([]);
  });

  it('checks its request before its approval', async () => {
    expect((await rename(undefined, { displayName: '' })).statusCode).toBe(400);
  });
});

describe('who asks', () => {
  const everyCall = (id: string) =>
    [
      ['POST', '/approvals', requestOf()],
      ['GET', `/approvals/${id}`, undefined],
      ['DELETE', `/approvals/${id}`, undefined],
      ['PUT', approvedRenamePath(AGENT), RENAMED],
    ] as const;

  it('is no admin and no agent: a token with act is refused on every route', async () => {
    const id = await approved();
    const bearer = await token(ADA, { act: { sub: 'some-agent' } });
    for (const [method, path, body] of everyCall(id)) {
      const response = await call(method, path, { bearer, body, approval: id });
      expect(response.statusCode, `${method} ${path}`).toBe(403);
      expect(response.json()).toMatchObject({
        code: 'delegated_token_refused',
      });
    }
    expect(approvals.rows.size).toBe(1);
    expect(statusOf(id)).toBe('approved');
  });

  it('is no node of a tree: a token with tree_id is refused on every route', async () => {
    const id = await approved();
    const bearer = await token(ADA, { treeId: SOME_ID });
    for (const [method, path, body] of everyCall(id)) {
      const response = await call(method, path, { bearer, body, approval: id });
      expect(response.statusCode, `${method} ${path}`).toBe(401);
    }
    expect(approvals.rows.size).toBe(1);
    expect(statusOf(id)).toBe('approved');
  });

  it('is the person who filed it: another person’s approval is 404', async () => {
    const id = await approved();
    const bearer = await token(BOB);
    for (const method of ['GET', 'DELETE'] as const) {
      const response = await call(method, `/approvals/${id}`, { bearer });
      expect(response.statusCode).toBe(404);
      expect(response.body).not.toContain(APPROVED_RENAME);
    }
    expect(statusOf(id)).toBe('approved');
  });
});

describe('withdrawing an approval', () => {
  it('takes a pending or an approved one back, once, and records it', async () => {
    const pending = (await file()).json<{ id: string }>().id;
    const given = await approved();
    events.length = 0;
    for (const id of [pending, given]) {
      const response = await call('DELETE', `/approvals/${id}`);
      expect(response.statusCode, response.body).toBe(204);
      expect(statusOf(id)).toBe('withdrawn');
      const again = await call('DELETE', `/approvals/${id}`);
      expect(again.statusCode).toBe(409);
      expect(again.json()).toMatchObject({ code: 'conflict' });
    }
    expect(typesOf(events)).toEqual([
      'user.approval_withdrawn',
      'user.approval_withdrawn',
    ]);
    expectNotApproved(await rename(given));
  });

  it('answers 404 for one that does not exist', async () => {
    expect((await call('DELETE', `/approvals/${SOME_ID}`)).statusCode).toBe(
      404
    );
  });
});

describe('the limits', () => {
  it.each([
    ['account.approvals.create', 'POST', '/approvals', requestOf()],
    ['account.approvals.get', 'GET', `/approvals/${SOME_ID}`, undefined],
    [
      'account.approvals.withdraw',
      'DELETE',
      `/approvals/${SOME_ID}`,
      undefined,
    ],
  ] as const)('count %s by person', async (operation, method, path, body) => {
    const bearer = await token();
    const { max } = APPROVAL_PERSON_LIMITS[operation];
    for (let count = 0; count < max; count += 1)
      expect((await call(method, path, { bearer, body })).statusCode).not.toBe(
        429
      );
    expect((await call(method, path, { bearer, body })).statusCode).toBe(429);
    // Another person is not held back.
    expect(
      (await call(method, path, { bearer: await token(BOB), body })).statusCode
    ).not.toBe(429);
  });
});

/** The walks of the two flows over the real routes, and what each of them wrote. */
describe('the flow graphs', () => {
  const filing = flowWalks('authority-tree/file-approval');
  const using = flowWalks('authority-tree/approved-operation');
  type Response = Awaited<ReturnType<typeof call>>;
  type Given = Readonly<Record<string, string>>;
  /** An agent only Bob owns, which Ada's calls do not find. */
  const ABSENT = SOME_ID;
  /** Half a surrogate pair: valid JSON, which RFC 8785 has no form for. */
  const NO_FORM = { displayName: '\ud800' };

  describe(filing.id, () => {
    const walked = (
      given: Given,
      ends: string,
      run: () => Promise<Response>,
      events: readonly string[] = ['FILE']
    ) =>
      filing.walk({ given, events, ends }, async () => {
        const held = approvals.rows.size;
        const response = await run();
        expect(approvals.rows.size).toBe(held + (ends === 'filed' ? 1 : 0));
        return httpAnswer(response);
      });

    it('files an approval, and nothing for a token that is not the person’s own or is past its limit', async () => {
      await walked({}, 'filed', () => file());
      await walked(
        { token: 'ofTree' },
        'invalid_access_token.of_tree',
        async () => file(requestOf(), await token(ADA, { treeId: SOME_ID }))
      );
      await walked(
        { token: 'delegated' },
        'delegated_token_refused.act_chain',
        async () => file(requestOf(), await token(ADA, { act: { sub: 'x' } }))
      );
      const bearer = await token();
      const { max } = APPROVAL_PERSON_LIMITS['account.approvals.create'];
      for (let count = 0; count < max; count += 1) await file({}, bearer);
      await walked({ calls: 'over' }, 'too_many_requests.person', () =>
        file(requestOf(), bearer)
      );
    });

    it('files nothing for a call, an account or a row that cannot have one', async () => {
      await walked({ request: 'refused' }, 'validation_error.request', () =>
        file({ ...requestOf(), note: 'x' })
      );
      await walked({ operation: 'asksNone' }, 'bad_request.no_approval', () =>
        file({ ...requestOf(), operation: 'account.agents.update' })
      );
      await walked({ call: 'invalid' }, 'bad_request.call', () =>
        file(requestOf({ displayName: '' }))
      );
      await walked({ call: 'noForm' }, 'bad_request.no_form', () =>
        file(requestOf(NO_FORM))
      );
      await walked({ row: 'absent' }, 'not_found.row', () =>
        file(requestOf(RENAMED, ABSENT))
      );
      await walked({ call: 'tooLong' }, 'bad_request.too_long', () =>
        file(requestOf({ displayName: 'x'.repeat(1001) }))
      );
      passkeys = [];
      await walked({ passkey: 'none' }, 'passkey_required.none', () => file());
      verified = false;
      await walked({ owner: 'unverified' }, 'account_not_verified.owner', () =>
        file()
      );
    });

    it('files nothing while a store fails', async () => {
      const { userCredentials, agents: rows } = app.repositories;
      const factor = app.accountApprovalFactor;
      if (factor === null) throw new Error('no factor');
      for (const [passed, ends, fail] of [
        [
          0,
          'server_error.owner',
          () => failOnce(userCredentials, 'findPrimaryByUserId'),
        ],
        [1, 'server_error.passkeys', () => failOnce(factor, 'credentialsOf')],
        [2, 'server_error.row', () => failOnce(rows, 'findOwned')],
        [3, 'server_error.store', () => failOnce(approvals, 'create')],
      ] as const) {
        const fault = fail();
        await walked({}, ends, () => file(), [
          'FILE',
          ...Array.from({ length: passed }, () => 'DONE'),
          'FAIL.server',
        ]);
        expect(fault.failed(), ends).toBe(true);
      }
      expect(events).toEqual([]);
    });
  });

  describe(using.id, () => {
    const walked = (
      given: Given,
      ends: string,
      run: () => Promise<Response>,
      events: readonly string[] = ['CALL']
    ) =>
      using.walk({ given, events, ends }, async () => {
        const { length } = runs.names;
        const response = await run();
        const ran = ends === 'ran' || ends === 'server_error.operation';
        expect(runs.names).toHaveLength(length + (ran ? 1 : 0));
        return httpAnswer(response);
      });

    it('runs with the approval of this call, and with no other', async () => {
      const id = await approved();
      await walked({ header: 'none' }, 'approval_required.none', () =>
        rename()
      );
      await walked({ header: 'malformed' }, 'approval_required.malformed', () =>
        rename('yes')
      );
      await walked({ row: 'absent' }, 'not_found.row', () =>
        rename(id, RENAMED, ABSENT)
      );
      await walked({ form: 'none' }, 'approval_required.no_form', () =>
        rename(id, NO_FORM)
      );
      await walked({ approval: 'unknown' }, 'approval_required.not_found', () =>
        rename(SOME_ID)
      );
      await walked(
        { approval: 'otherCall' },
        'approval_required.another_call',
        () => rename(id, { displayName: 'Other bot' })
      );
      const waiting = (await file()).json<{ id: string }>().id;
      await walked({ approval: 'pending' }, 'approval_required.pending', () =>
        rename(waiting)
      );
      await walked({}, 'ran', () => rename(id));
      await walked({ approval: 'closed' }, 'approval_required.closed', () =>
        rename(id)
      );
      // The run changed the row the other approval was filed for.
      await approvals.approve(
        { realmId: REALM.id, userId: ADA, id: waiting },
        { credentialId: 'passkey-1', now: Date.now() }
      );
      await walked({ row: 'changed' }, 'approval_required.another_call', () =>
        rename(waiting)
      );
    });

    it('uses nothing when something changed between the two reads', async () => {
      const id = await approved();
      const key = { realmId: REALM.id, userId: ADA, id };
      const { agents: rows } = app.repositories;
      accountThere = false;
      await walked(
        { meanwhile: 'accountGone' },
        'invalid_access_token.account_gone',
        () => rename(id)
      );
      accountThere = true;
      before(rows, 'lockOwned', async () => agents.delete(AGENT));
      const agent = agents.get(AGENT) as Agent;
      await walked({ meanwhile: 'rowGone' }, 'not_found.row_meanwhile', () =>
        rename(id)
      );
      vi.restoreAllMocks();
      agents.set(AGENT, agent);
      before(rows, 'lockOwned', () => approvals.withdraw(key, Date.now()));
      await walked(
        { meanwhile: 'notUsable' },
        'approval_required.used_meanwhile',
        () => rename(id)
      );
      vi.restoreAllMocks();
    });

    it('runs nothing while a store fails, and gives the approval back when the operation does', async () => {
      const id = await approved();
      const { agents: rows } = app.repositories;
      for (const [passed, ends, fail] of [
        [0, 'server_error.row', () => failOnce(rows, 'findOwned')],
        [1, 'server_error.approval', () => failOnce(approvals, 'findOwned')],
        [2, 'server_error.use', () => failOnce(approvals, 'use')],
      ] as const) {
        const fault = fail();
        await walked({}, ends, () => rename(id), [
          'CALL',
          ...Array.from({ length: passed }, () => 'DONE'),
          'FAIL.server',
        ]);
        expect(fault.failed(), ends).toBe(true);
      }
      runs.fails = true;
      await walked(
        { work: 'fails' },
        'server_error.operation',
        () => rename(id),
        ['CALL', 'DONE', 'DONE', 'DONE', 'FAIL.server']
      );
      expect(statusOf(id)).toBe('approved');
      expect(agents.get(AGENT)?.displayName).toBe('Release bot');
    });
  });
});
