import { randomUUID } from 'node:crypto';

import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterEach, describe, expect, it, vi } from 'vitest';

const mocked = vi.hoisted(() => ({
  env: {
    NODE_ENV: 'test',
    AUTHORITY_TREE_ENABLED: true,
    DYNAMIC_CLIENT_BADGE_DAYS: 30,
    SESSION_COOKIE_TTL: 86_400,
  },
}));
vi.mock('../../../config/env', () => mocked);

import { memoryLedger } from '../../../testing/memory-ledger';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import errorHandler from '../../plugins/error-handler';
import type { AdminPipelineState } from '../pipeline';
import { agentRevocationVersion } from './operations';
import { agentRoutes } from './routes';

/**
 * What the handlers do once the admin pipeline let the call through (#1704, #1730), over a
 * ledger in memory: what `agents.revoke` ends and records, and what of it waits for the
 * commit; and that no read answers what is the owner's alone. The pipeline itself, its
 * approval among it, runs against real containers in
 * `agent-revocation.integration.test.ts`.
 */

const REALM = { id: randomUUID(), ssoMaxLifespan: null };
const OWNER = randomUUID();
const ADMIN = randomUUID();
const AGENT = {
  id: randomUUID(),
  realmId: REALM.id,
  handle: 'release-bot',
  ownerUserId: OWNER,
  displayName: 'Release bot',
  description: null,
  active: true,
  profileVisibility: 'private',
  rootCeiling: { scopes: [], rights: {} },
  createdAt: Date.UTC(2027, 0, 1),
  updatedAt: Date.UTC(2027, 0, 1),
};

/** What a node of the tree holds, and the agent's id of its session: the owner's alone to read. */
const OWNERS_ALONE = {
  instanceJkt: 'thumbprint-of-the-key',
  scope: ['secret:scope'],
  authorizationDetails: [
    { type: 'urn:qauth:agent-task:v1-rc.0', purpose: 'why it was started' },
  ],
  sessionRef: 'its-own-session-id',
};

let app: FastifyInstance;

afterEach(async () => {
  mocked.env.AUTHORITY_TREE_ENABLED = true;
  await app.close();
});

/** The routes behind a pipeline that let every call through for {@link AGENT} as it is, in one transaction. */
async function setup() {
  const store = memoryLedger();
  const row = {
    treeId: randomUUID(),
    nodeId: randomUUID(),
    jti: randomUUID(),
    realmId: REALM.id,
    userId: OWNER,
    agentId: AGENT.id,
    clientId: 'release-lead',
    ...OWNERS_ALONE,
    aud: [],
    depth: 0,
    kind: 'root' as const,
    issuedAt: Date.now(),
    expiresAt: Date.now() + 60_000,
  };
  await store.ledger.insert(row as never);
  const events: Record<string, unknown>[] = [];
  const denylist: string[] = [];
  const logged: unknown[] = [];
  const states: AdminPipelineState[] = [];
  const world = {
    /** The agent when the handler locks it. */
    agent: AGENT as typeof AGENT | undefined,
    cacheIsUp: true,
    /** How many unredeemed codes for the agent there are. */
    codes: 0,
  };
  const tx = { the: 'transaction' };
  app = Fastify({ logger: false });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  app.log.error = ((...args: unknown[]) => logged.push(args)) as never;
  app.decorate('adminApi', { registry: OPERATION_REGISTRY } as never);
  app.decorate('repositories', {
    agentTokenLedger: store.ledger,
    users: { findById: async () => ({ id: OWNER }) },
    oauthClients: { findByClientId: async () => undefined },
    agentAvatars: {
      find: async () => undefined,
      findForAgents: async () => new Map(),
      findImage: async () => undefined,
    },
    agentBindings: { listPublicNames: async () => [] },
    agents: {
      findById: async (_realmId: string, id: string) =>
        id === AGENT.id ? AGENT : undefined,
      pageByOwner: async () => [AGENT],
      lock: async (_realmId: string, _id: string, of: unknown) => {
        expect(of).toBe(tx);
        return world.agent;
      },
    },
    authorizationCodes: { invalidateForUserAndAgent: async () => world.codes },
    refreshTokens: {
      lockForRevocation: async () => undefined,
      lockClientsOfAgentForRevocation: async () => undefined,
    },
    events: {
      emit: async (of: unknown, event: Record<string, unknown>) => {
        expect(of).toBe(tx);
        events.push(event);
        return 'event-id';
      },
    },
  } as never);
  app.decorate('redis', {
    pipeline: () => {
      const keys: string[] = [];
      return {
        setex: (key: string) => keys.push(key),
        exec: async () => {
          if (!world.cacheIsUp) throw new Error('Connection is closed.');
          denylist.push(...keys.map((key) => key.split(':').at(-1) ?? ''));
          return keys.map(() => [null, 'OK']);
        },
      };
    },
  } as never);
  app.decorateRequest('adminPipeline', null as never);
  app.decorateRequest('adminOperation', null as never);
  app.addHook('preHandler', async (request) => {
    const state = {
      authority: {
        targetRealm: REALM,
        userId: ADMIN,
        serviceAccount: null,
        permissions: new Set(['agents.read']),
      },
      transaction: tx,
      handlerStarted: true,
      committed: false,
    } as unknown as AdminPipelineState;
    states.push(state);
    request.adminPipeline = state;
    Object.assign(request, {
      adminOperation: { stateVersion: agentRevocationVersion(AGENT) },
    });
  });
  await app.register(errorHandler);
  await app.register(agentRoutes);
  await app.ready();
  const revoke = () =>
    app.inject({
      method: 'POST',
      url: `/admin/v1-rc.0/realms/${REALM.id}/agents/${AGENT.id}/revoke`,
      headers: { 'if-match': '*' },
    });
  /** What the pipeline runs once the transaction has committed. */
  const commit = async () => {
    for (const effect of states.at(-1)?.afterCommit ?? []) effect();
    await new Promise((resolve) => setImmediate(resolve));
  };
  return {
    world,
    store,
    row,
    events,
    denylist,
    logged,
    states,
    revoke,
    commit,
  };
}

describe('POST …/agents/{agentId}/revoke', () => {
  it('ends the trees by the admin’s hand, and puts the tokens on the denylist once it has committed', async () => {
    const { store, row, events, denylist, states, revoke, commit } =
      await setup();

    const response = await revoke();

    expect(response.statusCode, response.body).toBe(200);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.json()).toMatchObject({ endedSessions: 1, endedNodes: 1 });
    expect(store.rows).toMatchObject([
      { revokedBy: `admin:${ADMIN}`, revokeReason: 'admin_revocation' },
    ]);
    expect(events).toMatchObject([
      {
        type: 'urn:qauth:event:user.agent_authority_ended:v1-rc.0',
        realm: REALM.id,
        actor: { type: 'user', id: ADMIN },
        subject: { type: 'user', id: OWNER },
        data: { agentId: AGENT.id, reason: 'admin_revocation' },
      },
    ]);
    const kept = { handle: 'release-bot', ownerUserId: OWNER };
    expect(states[0]).toMatchObject({
      change: {
        targetId: AGENT.id,
        change: {
          change: {
            before: { ...kept, liveSessions: 1, unredeemedCodes: 0 },
            after: { ...kept, liveSessions: 0, unredeemedCodes: 0 },
          },
        },
      },
    });
    expect(denylist).toEqual([]);
    await commit();
    expect(denylist).toEqual([row.jti]);
  });

  it('records the end of a code that could still start a session as a change', async () => {
    const { world, store, events, states, revoke } = await setup();
    store.rows.length = 0;
    world.codes = 2;

    expect((await revoke()).json()).toMatchObject({ endedSessions: 0 });

    expect(states[0]).toMatchObject({
      change: {
        change: {
          change: {
            before: { liveSessions: 0, unredeemedCodes: 2 },
            after: { liveSessions: 0, unredeemedCodes: 0 },
          },
        },
      },
    });
    expect(states[0]).not.toHaveProperty('unchanged');
    expect(events).toHaveLength(1);
  });

  it('records no change when no session was live and no code was spent', async () => {
    const { store, events, states, revoke } = await setup();
    store.rows.length = 0;

    expect((await revoke()).json()).toEqual({
      endedSessions: 0,
      endedNodes: 0,
      lastTokenExpiresAt: null,
    });

    expect(states[0]).toMatchObject({ unchanged: true });
    expect(states[0]).not.toHaveProperty('change');
    expect(events).toEqual([]);
  });

  it.each([
    ['is gone', undefined],
    ['is another person’s now', { ...AGENT, ownerUserId: ADMIN }],
  ])('ends nothing when the agent %s under the lock', async (_, agent) => {
    const { world, store, revoke } = await setup();
    world.agent = agent;

    const response = await revoke();

    expect(response.statusCode).toBe(412);
    expect(response.json()).toMatchObject({ code: 'precondition_failed' });
    expect(store.rows).toMatchObject([{ revokedAt: null }]);
  });

  it('answers what it ended, and logs, while the cache takes no write', async () => {
    const { world, logged, revoke, commit } = await setup();
    world.cacheIsUp = false;

    expect((await revoke()).statusCode).toBe(200);
    await commit();

    expect(JSON.stringify(logged)).toContain('agent-denylist-repair');
  });
});

const READS = [
  `users/${OWNER}/agents`,
  `agents/${AGENT.id}`,
  `agents/${AGENT.id}/sessions`,
  `agents/${AGENT.id}/avatar`,
];
const read = (path: string) =>
  app.inject(`/admin/v1-rc.0/realms/${REALM.id}/${path}`);

describe('the reads', () => {
  it('answer no key thumbprint, scope, purpose or session id of an agent (ADR-014 §2)', async () => {
    const { row } = await setup();
    const answers = await Promise.all(READS.slice(0, 3).map(read));

    for (const [index, answer] of answers.entries()) {
      expect(answer.statusCode, READS[index]).toBe(200);
      expect(answer.headers['cache-control']).toBe('no-store');
      for (const secret of [
        OWNERS_ALONE.instanceJkt,
        OWNERS_ALONE.sessionRef,
        'secret:scope',
        'why it was started',
        // Nor the ids of a node and its token.
        row.nodeId,
        row.jti,
      ])
        expect(answer.body, READS[index]).not.toContain(secret);
      expect(answer.body).not.toMatch(
        /thumbprint|jkt|scope"|purpose|authorizationDetails|session_?ref/i
      );
    }
    expect(answers[2]?.json()).toMatchObject({
      items: [{ treeId: row.treeId, liveNodes: 1, refreshFamily: null }],
      nextCursor: null,
    });
  });

  it('are 404 for a picture the agent does not have', async () => {
    await setup();
    expect((await read(`agents/${AGENT.id}/avatar`)).statusCode).toBe(404);
  });
});

describe('with AUTHORITY_TREE_ENABLED off', () => {
  it('serves none of the routes', async () => {
    mocked.env.AUTHORITY_TREE_ENABLED = false;
    const { revoke } = await setup();
    expect((await revoke()).statusCode).toBe(404);
    for (const path of READS)
      expect((await read(path)).statusCode, path).toBe(404);
  });
});
