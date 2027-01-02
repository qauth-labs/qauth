import { randomUUID } from 'node:crypto';

import * as contract from '@qauth-labs/shared-account-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  ADMIN_LISTENER_ENVIRONMENT,
  type DpopTestKey,
  dpopTestKey,
} from '../testing/admin-dpop';
import {
  API,
  buildTree,
  type BuiltToken,
  codeForm,
  createTreeWorld,
  denylistIsDown,
  ends,
  exchangeForm,
  expectRefusal,
  post,
  refreshForm,
  refreshRowOf,
  registerAgentType,
  spawnForm,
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
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { before, failOnce } from '../testing/flow-faults';
import { httpAnswer } from '../testing/http-answer';
import {
  READ_SCOPE,
  type RealmAdmins,
  realmAdmins,
  type TestAdmin,
} from '../testing/realm-admins';

/**
 * THE END OF EVERY LIVE TREE OF AN AGENT (#1704, #1730; ADR-014 §6 and §13, ADR-015 Decisions 2, 3
 * and 6 and question 10), by its owner, by its deactivation and by an admin, against a real
 * Postgres and Redis, over trees made as agents make them. One case per acceptance criterion:
 *
 * - both trees of the agent are inactive at introspection, and that of the owner's other
 *   agent and one with no agent named go on;
 * - the next refresh and the next spawn in an ended tree fail, and so does a code from before;
 * - a node's token is refused, and an agent of another person is 404;
 * - an admin needs an approval, which the audit row and `agent_tree_ends` then name them for;
 *   one with `qauth:admin:read` alone lists the agents and ends nothing;
 * - each ended tree is told of as `agent.tree_revoked` (#1736), whoever ended it;
 * - what is minted while an agent is stopped is found or refused, and nothing deadlocks;
 * - the number of live sessions is this agent's alone, and 0 afterwards;
 * - a denylist that cannot be written is a 503, and introspection has every token inactive;
 * - a deactivation ends the trees, and a reactivation brings none back;
 * - with the switch off, no route of it exists.
 *
 * It walks the graph `authority-tree.revoke-agent-as-admin`, with the agent that changes hands
 * during the call and the store that fails at its last write. Which trees the database takes
 * for live is in the database library's `agent-revocation.integration.test.ts`, and every
 * answer of the owner's two calls in `routes/account/agents.test.ts`.
 *
 * It also proves what the admin console reads before and after an admin's stop (#1730): the
 * agent, a private one too, with its picture and its public names, and its live sessions,
 * without what a node of them holds. Any admin of the realm may read it, as often as the
 * admin API answers one admin, and nobody an agent of another realm.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const AGENTS = `${contract.ACCOUNT_API_PREFIX}/agents`;
const SCOPES = ['openid', 'read:notes'];
const HOUR_MS = 3_600_000;
const NOTHING = { endedSessions: 0, endedNodes: 0, lastTokenExpiresAt: null };

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** The agent type that roots each tree. It may start another of its kind. */
let lead: TreeClient;
let key: DpopTestKey;
let childKey: DpopTestKey;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  [key, childKey] = await Promise.all([dpopTestKey(), dpopTestKey()]);
  lead = {
    id: 'lead',
    redirectUri: 'https://lead.example.com/callback',
    assertionKey: await clientAssertionKey(),
    scopes: SCOPES,
    spawnAllowlist: ['lead'],
  };
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [
    ...Object.keys(TREE_SETTINGS),
    ...Object.keys(ADMIN_LISTENER_ENVIRONMENT),
    'AUTHORITY_TREE_ENABLED',
  ])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** A server on the suite's database with the admin listener, and the switch on or off. */
const boot = (on: boolean): Promise<BootedAuthServer> =>
  bootAuthServer(
    {
      ...baseEnvironment(defined(infra), jwt),
      ...TREE_SETTINGS,
      ...ADMIN_LISTENER_ENVIRONMENT,
      AUTHORITY_TREE_ENABLED: String(on),
    },
    { adminListener: async () => ({}) }
  );

/** An account token of `userId`, of a sign-in eight hours ago. */
const accountToken = (
  app: FastifyInstance,
  { realm }: Pick<TreeWorld, 'realm'>,
  userId: string
): Promise<string> =>
  signTestAccessToken(app, realm, {
    sub: userId,
    clientId: 'account-console',
    aud: contract.ACCOUNT_API_AUDIENCE,
    scope: 'qauth:account:read qauth:account:write',
    authTime: Math.floor((Date.now() - 8 * HOUR_MS) / 1000) * 1000,
    amr: ['pwd'],
  });

describe('with AUTHORITY_TREE_ENABLED=true (#1704, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;
  let admins: RealmAdmins;
  /** The owner's token. */
  let bearer: string;
  let botId: string;
  let otherBotId: string;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
    admins = await realmAdmins(app, defined(server.admin));
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  const createAgent = async (handle: string): Promise<string> => {
    const agent = await app.repositories.agents.create(world.realm.id, {
      handle,
      displayName: handle,
      rootCeiling: { scopes: SCOPES, rights: {} },
      ownerUserId: world.userId,
    });
    if (typeof agent === 'string') throw new Error(agent);
    return agent.id;
  };

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
    await registerAgentType(app, world, lead, [lead.id, API]);
    bearer = await accountToken(app, world, world.userId);
    botId = await createAgent('release-bot');
    otherBotId = await createAgent('other-bot');
  });

  /** A call of the owner's, or of whoever holds `by`. */
  const call = (
    method: 'GET' | 'POST',
    path: string,
    by = bearer
  ): Promise<LightMyRequestResponse> =>
    app.inject({
      method,
      url: `${AGENTS}${path}`,
      headers: { authorization: `Bearer ${by}` },
    });
  const answered = <Body = Record<string, unknown>>(
    response: LightMyRequestResponse
  ): Body => {
    expect(response.statusCode, response.body).toBe(200);
    return response.json<Body>();
  };
  const revoke = (id = botId, by?: string) => call('POST', `/${id}/revoke`, by);

  /** Two trees of the agent, the first with a child, one of the owner's other agent, and one of none. */
  const forest = () =>
    buildTree(app, world, {
      root: { client: lead, key, asks: { agent_id: botId } },
      child: { from: 'root', key: childKey },
      second: { client: lead, key, asks: { agent_id: 'release-bot' } },
      other: { client: lead, key, asks: { agent_id: otherBotId } },
      unnamed: { client: lead, key },
    });
  const OF_THE_BOT = ['root', 'child', 'second'];
  const OF_OTHERS = ['other', 'unnamed'];

  /** How many live sessions each agent has, as its owner reads it. */
  const counts = async () => {
    const { items } = answered<{
      items: readonly { handle: string; liveSessions: number }[];
    }>(await call('GET', ''));
    return Object.fromEntries(
      items.map(({ handle, liveSessions }) => [handle, liveSessions])
    );
  };

  /** The data and the actor of each event that an end of an agent recorded, in order. */
  async function endEvents() {
    const { rows } = await app.dbPool.query<{
      data: Record<string, unknown>;
      actor_id: string;
      subject_id: string;
    }>(
      `SELECT data, actor_id, subject_id FROM events
        WHERE type = 'urn:qauth:event:user.agent_authority_ended:v1-rc.0' ORDER BY seq`
    );
    return rows;
  }

  const treeOf = (token: BuiltToken) => defined(token.row).treeId;

  /** What the receivers of security events were told of each tree that ended (#1736), once they were told of all. */
  async function told() {
    await expect
      .poll(
        async () => {
          const { rows } = await app.dbPool.query<{ untold: number }>(
            'SELECT count(*)::int AS untold FROM agent_tree_ends WHERE announced_at IS NULL'
          );
          return rows[0]?.untold;
        },
        { timeout: 10_000, interval: 100 }
      )
      .toBe(0);
    const { rows } = await app.dbPool.query<{ data: unknown }>(
      `SELECT data FROM events
        WHERE type = 'urn:qauth:event:agent.tree_revoked:v1-rc.0' ORDER BY data->>'treeId'`
    );
    return rows.map(({ data }) => data);
  }
  /** One for each of the trees of `tokens`, by `endedBy` and for `reason`. */
  const toldOf = (
    tokens: readonly BuiltToken[],
    endedBy: string,
    reason: string
  ) =>
    tokens
      .map(treeOf)
      .sort()
      .map((treeId) => ({ treeId, endedBy, reason }));

  describe('by its owner', () => {
    it('ends both trees of the agent, and leaves those of another agent and of none', async () => {
      const tokens = await forest();
      expect(await counts()).toEqual({ 'release-bot': 2, 'other-bot': 1 });
      expect(answered(await call('GET', `/${botId}`))).toMatchObject({
        liveSessions: 2,
      });

      const ended = answered(await revoke());

      expect(ended).toMatchObject({ endedSessions: 2, endedNodes: 3 });
      expect(Date.parse(String(ended['lastTokenExpiresAt']))).toBe(
        Math.max(
          ...[tokens.root, tokens.child, tokens.second].map(
            ({ row }) => defined(row).expiresAt
          )
        )
      );
      expect(await standing(app, tokens)).toEqual({
        active: OF_OTHERS,
        denied: OF_THE_BOT,
      });
      expect(await counts()).toEqual({ 'release-bot': 0, 'other-bot': 1 });
      expect(await ends(app)).toEqual(
        [treeOf(tokens.root), treeOf(tokens.second)].sort().map((tree_id) =>
          expect.objectContaining({
            tree_id,
            whole_tree: true,
            ended_by: `user:${world.userId}`,
            reason: 'owner_revocation',
          })
        )
      );
      expect(await endEvents()).toEqual([
        {
          actor_id: world.userId,
          subject_id: world.userId,
          data: {
            agentId: botId,
            handle: 'release-bot',
            endedSessions: 2,
            endedNodes: 3,
            reason: 'owner_revocation',
          },
        },
      ]);
      expect(answered(await revoke())).toEqual(NOTHING);
      expect(await endEvents()).toHaveLength(1);
      expect(await told()).toEqual(
        toldOf([tokens.root, tokens.second], 'user', 'owner_revocation')
      );
    });

    it('gives no refresh, no spawn and no narrower token in an ended tree, and nothing for a code from before', async () => {
      const code = await codeForm(app, world, lead, {
        asks: { agent_id: botId },
      });
      const { root, child, second } = await forest();
      const newKey = await dpopTestKey();
      const spawn = await spawnForm(world, root, { client: lead, key: newKey });
      answered(await revoke());

      for (const token of [root, second]) {
        expectRefusal(
          await post(app, lead, refreshForm(token), { key }),
          400,
          'invalid_grant'
        );
        expect(await refreshRowOf(app, token)).toMatchObject({
          revoked: true,
          revoked_reason: 'owner_revocation',
        });
      }
      expectRefusal(
        await post(app, lead, spawn, { key: newKey }),
        400,
        'invalid_request'
      );
      expectRefusal(
        await post(app, lead, exchangeForm(child), { key: childKey }),
        400,
        'invalid_request'
      );
      expectRefusal(await post(app, lead, code, { key }), 400, 'invalid_grant');
      expect(await counts()).toMatchObject({ 'release-bot': 0 });

      // The agent is active: a new approval starts a new tree.
      await buildTree(app, world, {
        again: { client: lead, key, asks: { agent_id: botId } },
      });
      expect(await counts()).toMatchObject({ 'release-bot': 1 });
    });

    it('refuses a token of a tree, and is 404 to a person who does not own the agent', async () => {
      const tokens = await forest();
      const somebodyElse = await accountToken(
        app,
        world,
        await registerPasswordAccount(app, 'somebody-else@example.test')
      );
      for (const verb of ['revoke', 'deactivate']) {
        for (const token of [tokens.root, tokens.child]) {
          const refused = await call(
            'POST',
            `/${botId}/${verb}`,
            token.access_token
          );
          expect(refused.statusCode, verb).toBe(401);
          expect(refused.json()).toMatchObject({
            code: 'invalid_access_token',
          });
        }
        for (const [id, by] of [
          [botId, somebodyElse],
          [randomUUID(), bearer],
        ] as const) {
          const missing = await call('POST', `/${id}/${verb}`, by);
          expect(missing.statusCode, verb).toBe(404);
          expect(missing.json()).toMatchObject({ code: 'not_found' });
        }
      }
      expect((await standing(app, tokens)).active).toEqual(Object.keys(tokens));
    });

    it('answers 503 while the denylist cannot be written, with every token inactive all the same, and 0 once it can', async () => {
      const tokens = await forest();
      const redisIsBack = denylistIsDown(app);

      const unavailable = await revoke();

      expect(unavailable.statusCode, unavailable.body).toBe(503);
      expect(unavailable.headers['retry-after']).toBe('5');
      expect(unavailable.json()).toMatchObject({ code: 'service_unavailable' });
      expect((await standing(app, tokens)).active).toEqual(OF_OTHERS);

      redisIsBack();
      expect(answered(await revoke())).toEqual(NOTHING);
      expect((await standing(app, tokens)).denied).toEqual(OF_THE_BOT);
      expect(await endEvents()).toHaveLength(1);
    });
  });

  describe('by its deactivation', () => {
    it('ends its live trees, and a reactivation brings none back', async () => {
      const tokens = await forest();

      expect(
        answered(await call('POST', `/${botId}/deactivate`))
      ).toMatchObject({ active: false, liveSessions: 0 });

      expect(await standing(app, tokens)).toEqual({
        active: OF_OTHERS,
        denied: OF_THE_BOT,
      });
      expect(await endEvents()).toMatchObject([
        { data: { endedSessions: 2, reason: 'agent_deactivated' } },
      ]);
      expect(await told()).toEqual(
        toldOf([tokens.root, tokens.second], 'user', 'agent_deactivated')
      );

      expect(
        answered(await call('POST', `/${botId}/reactivate`))
      ).toMatchObject({ active: true, liveSessions: 0 });
      expect((await standing(app, tokens)).active).toEqual(OF_OTHERS);
      expectRefusal(
        await post(app, lead, refreshForm(tokens.root), { key }),
        400,
        'invalid_grant'
      );
    });
  });

  describe('while the agent mints', () => {
    /** Which tokens of the agent are neither revoked nor expired, whoever got them. */
    async function liveTokens(): Promise<number> {
      const { rows } = await app.dbPool.query<{ live: number }>(
        `SELECT count(*)::int AS live FROM agent_token_ledger
          WHERE agent_id = $1 AND revoked_at IS NULL AND expires_at > $2`,
        [botId, Date.now()]
      );
      return defined(rows[0]).live;
    }

    it('finds or refuses each root, refresh and spawn on its way, and neither side deadlocks', async () => {
      for (let round = 0; round < 6; round += 1) {
        const { root, second } = await buildTree(app, world, {
          root: { client: lead, key, asks: { agent_id: botId } },
          second: { client: lead, key, asks: { agent_id: botId } },
        });
        const code = await codeForm(app, world, lead, {
          asks: { agent_id: botId },
        });
        const newKey = await dpopTestKey();
        const spawn = await spawnForm(world, root, {
          client: lead,
          key: newKey,
        });

        const [stop, ...mints] = await Promise.all([
          revoke(),
          post(app, lead, code, { key }),
          post(app, lead, refreshForm(second), { key }),
          post(app, lead, spawn, { key: newKey }),
          post(app, lead, refreshForm(root), { key }),
        ]);

        expect(stop.statusCode, stop.body).toBe(200);
        // Given before the stop, or refused after it.
        for (const mint of mints)
          expect([200, 400], mint.body).toContain(mint.statusCode);
        // The code a stop comes before is spent, so nothing starts after it either.
        expect(await liveTokens(), `round ${round}`).toBe(0);
        expect(await counts()).toMatchObject({ 'release-bot': 0 });
      }
    }, 120_000);

    it('waits for a root that holds the agent, and ends its tree', async () => {
      const { root } = await buildTree(app, world, {
        root: { client: lead, key, asks: { agent_id: botId } },
      });
      const row = defined(root.row);
      let stop: Promise<LightMyRequestResponse> | undefined;
      let settled = false;
      const treeId = randomUUID();
      await app.db.transaction(async (mint) => {
        // As the redemption of a code does (`lockRootAgent`).
        await app.repositories.agents.lock(world.realm.id, botId, mint);
        stop = revoke().finally(() => {
          settled = true;
        });
        await new Promise((resolve) => setTimeout(resolve, 300));
        expect(settled).toBe(false);
        await app.repositories.agentTokenLedger.insert(
          { ...row, jti: randomUUID(), nodeId: randomUUID(), treeId },
          mint
        );
      });

      expect(answered(await defined(stop))).toMatchObject({
        endedSessions: 2,
      });
      expect(await liveTokens()).toBe(0);
    });
  });

  describe('by an admin of the realm', () => {
    const { walk } = flowWalks('authority-tree/revoke-agent-as-admin');
    type Given = Readonly<Record<string, string>>;
    let admin: TestAdmin;

    beforeEach(async () => {
      admin = await admins.person({ on: world.realm });
    });

    afterEach(() => {
      vi.restoreAllMocks();
    });

    const approval = (agentId = botId) =>
      admins.approved(admin, world.realm.id, {
        operation: 'agents.revoke',
        params: { agentId },
      });
    const stop = (
      headers: Record<string, string> = {},
      { by = admin, agentId = botId, ifMatch = '*' as string | null } = {}
    ) =>
      admins.call(by, {
        method: 'POST',
        path: `${world.realm.id}/agents/${agentId}/revoke`,
        headers: {
          ...(ifMatch === null ? {} : { 'if-match': ifMatch }),
          ...headers,
        },
      });
    const list = (by = admin, userId = world.userId) =>
      admins.call(by, {
        method: 'GET',
        path: `${world.realm.id}/users/${userId}/agents`,
      });
    const read = (
      path = '',
      by = admin,
      agentId = botId,
      on = world.realm.id
    ) =>
      admins.call(by, {
        method: 'GET',
        path: `${on}/agents/${agentId}${path}`,
      });
    const walked = async (
      given: Given,
      ends: string,
      run: () => Promise<LightMyRequestResponse>,
      events: readonly string[] = ['STOP']
    ) => {
      let response: LightMyRequestResponse | undefined;
      await walk({ given, events, ends }, async () =>
        httpAnswer((response = await run()))
      );
      return defined(response);
    };

    it('needs an approval of this agent, and then ends its trees in their name', async () => {
      const tokens = await forest();
      const before = Object.keys(tokens);

      const refused = await walked(
        { approval: 'missing' },
        'approval_required.no_approval',
        () => stop()
      );
      expect(refused.statusCode).toBe(403);
      expect(refused.json()).toMatchObject({ code: 'approval_required' });
      // One of the owner's other agent is none of this.
      const crossed = await approval(otherBotId);
      await walked(
        { approval: 'unusable' },
        'approval_required.no_approval',
        () => stop(crossed)
      );
      expect((await standing(app, tokens)).active).toEqual(before);
      expect(await ends(app)).toEqual([]);

      const approved = await approval();
      // What its owner changes about the agent does not void the approval of its end.
      await app.repositories.agents.update(
        world.realm.id,
        botId,
        { displayName: 'Renamed', handle: 'renamed-bot' },
        1
      );
      const ended = await walked({}, 'ended.sessions', () => stop(approved), [
        'STOP',
        'DONE',
      ]);

      expect(ended.json()).toMatchObject({ endedSessions: 2, endedNodes: 3 });
      expect((await standing(app, tokens)).active).toEqual(OF_OTHERS);
      expect(await ends(app)).toEqual(
        [treeOf(tokens.root), treeOf(tokens.second)].sort().map((tree_id) =>
          expect.objectContaining({
            tree_id,
            ended_by: `admin:${admin.userId}`,
            reason: 'admin_revocation',
          })
        )
      );
      expect(await endEvents()).toMatchObject([
        {
          actor_id: admin.userId,
          subject_id: world.userId,
          data: { handle: 'renamed-bot', reason: 'admin_revocation' },
        },
      ]);
      const { rows } = await app.dbPool.query<Record<string, unknown>>(
        `SELECT actor_id, realm_id, masked_diff FROM admin_audit_log
          WHERE operation_id = 'agents.revoke' AND outcome = 'succeeded'`
      );
      expect(rows).toMatchObject([
        { actor_id: admin.userId, realm_id: world.realm.id },
      ]);
      expect(JSON.stringify(rows[0]?.['masked_diff'])).toContain(
        'liveSessions'
      );
      expect(await admins.approvalStatus(approved)).toBe('consumed');
      expect(await told()).toEqual(
        toldOf([tokens.root, tokens.second], 'admin', 'admin_revocation')
      );
      // The owner learns that an admin did it, and not which.
      const session = await app.inject({
        url: `${contract.ACCOUNT_API_PREFIX}/agent-sessions/${treeOf(tokens.root)}`,
        headers: { authorization: `Bearer ${bearer}` },
      });
      expect(answered(session)).toMatchObject({
        session: { state: 'ended' },
      });
      expect(session.body).toContain('admin_revocation');
      expect(session.body).not.toContain(admin.userId);
    });

    it('puts the ended tokens on the denylist, and answers what it ended while it cannot', async () => {
      const tokens = await forest();
      const redisIsBack = denylistIsDown(app);
      const answer = await stop(await approval());
      expect(answer.statusCode, answer.body).toBe(200);
      expect((await standing(app, tokens)).active).toEqual(OF_OTHERS);
      redisIsBack();

      const after = await walked(
        { sessions: 'none' },
        'nothing_ended',
        async () => stop(await approval()),
        ['STOP', 'DONE']
      );
      expect(after.json()).toEqual(NOTHING);
      // One reading introspects every token: on a busy runner that alone takes longer
      // than the second a poll has by default.
      await expect
        .poll(async () => (await standing(app, tokens)).denied, {
          timeout: 10_000,
          interval: 100,
        })
        .toEqual(OF_THE_BOT);
      expect(await endEvents()).toHaveLength(1);
    });

    /** Nothing of the agent has ended, and the admin may use the approval again. */
    async function nothingEnded(
      tokens: Readonly<Record<string, BuiltToken>>,
      approved: Awaited<ReturnType<typeof approval>>
    ) {
      expect((await standing(app, tokens)).active).toEqual(Object.keys(tokens));
      expect(await ends(app)).toEqual([]);
      expect(await endEvents()).toEqual([]);
      expect(await admins.approvalStatus(approved)).toBe('approved');
    }

    it('ends nothing of an agent that another person has by the time it is locked', async () => {
      const tokens = await forest();
      const approved = await approval();
      const heir = await registerPasswordAccount(app, 'heir@example.test');
      // After the approval was checked against the owner of before.
      before(app.repositories.agents, 'lock', () =>
        app.dbPool.query('UPDATE agents SET owner_user_id = $1 WHERE id = $2', [
          heir,
          botId,
        ])
      );

      await walked(
        { underLock: 'moved' },
        'precondition_failed.agent_moved',
        () => stop(approved)
      );

      expect(
        await app.repositories.agents.findById(world.realm.id, botId)
      ).toMatchObject({ ownerUserId: heir });
      await nothingEnded(tokens, approved);
    });

    it('ends nothing while the store fails, not even the trees it had ended by then', async () => {
      const tokens = await forest();
      const approved = await approval();
      // The last write of the end: the trees are marked before it, in the same transaction.
      const fault = failOnce(app.repositories.events, 'emit', {
        when: (_tx, event) =>
          (event as { readonly type: string }).type ===
          'urn:qauth:event:user.agent_authority_ended:v1-rc.0',
      });

      await walked({}, 'server_error.store', () => stop(approved), [
        'STOP',
        'FAIL.server',
      ]);

      expect(fault.failed()).toBe(true);
      await nothingEnded(tokens, approved);
    });

    it('lets one with qauth:admin:read alone list the agents of a user, and stop none', async () => {
      const tokens = await forest();
      const reader = await admins.person({
        on: world.realm,
        scope: READ_SCOPE,
      });

      const listed = answered<{
        items: readonly Record<string, unknown>[];
        nextCursor: string | null;
      }>(await list(reader));

      expect(listed.nextCursor).toBeNull();
      expect(
        listed.items.map(({ id, handle, liveSessions }) => [
          id,
          handle,
          liveSessions,
        ])
      ).toEqual(
        expect.arrayContaining([
          [botId, 'release-bot', 2],
          [otherBotId, 'other-bot', 1],
        ])
      );
      expect((await list(reader, randomUUID())).statusCode).toBe(404);
      await walked(
        { caller: 'readScopeOnly' },
        'insufficient_scope.no_security_scope',
        () => stop({}, { by: reader })
      );
      const viewer = await admins.person({ on: world.realm, role: 'viewer' });
      expect((await list(viewer)).statusCode).toBe(200);
      await walked({ caller: 'noPermission' }, 'forbidden.no_permission', () =>
        stop({}, { by: viewer })
      );
      expect((await standing(app, tokens)).active).toEqual(Object.keys(tokens));
    });

    it('shows a viewer the agent and its two live sessions, and none once an admin has ended them (#1730)', async () => {
      const tokens = await forest();
      const viewer = await admins.person({ on: world.realm, role: 'viewer' });
      const { realm } = world;
      const sha256 = 'a'.repeat(64);
      await app.repositories.agents.update(
        realm.id,
        botId,
        { profileVisibility: 'private' },
        1
      );
      await app.repositories.agentAvatars.put(
        realm.id,
        botId,
        { width: 1, height: 1, image: Buffer.from('png'), sha256 },
        null
      );
      // The admin API's own process reads the public name alone of a binding.
      await app.dbPool.query(
        `INSERT INTO agent_bindings (agent_id, realm_id, platform, external_id, external_login, external_email, adapter_ref, proof)
         VALUES ($1, $2, 'github', 'the-external-id', 'release-bot[bot]', 'bot@example.com', 'the-key-of-main', '{"app": "proof"}')`,
        [botId, realm.id]
      );

      const shown = await read('', viewer);
      const sessions = await read('/sessions', viewer);

      expect(answered(shown)).toMatchObject({
        id: botId,
        ownerUserId: world.userId,
        profileVisibility: 'private',
        active: true,
        avatar: { width: 1, height: 1, sha256 },
        platformNames: [{ platform: 'github', name: 'release-bot[bot]' }],
        liveSessions: 2,
        liveNodes: 3,
        caller: { mayRevoke: false },
      });
      expect(answered(await read())).toMatchObject({
        caller: { mayRevoke: true },
      });
      expect(answered(await read('/avatar', viewer))).toMatchObject({
        mediaType: 'image/png',
        image: Buffer.from('png').toString('base64'),
      });
      const live = answered<{
        items: readonly {
          treeId: string;
          agentType: { id: string; client_id: string };
          liveNodes: number;
          refreshFamily: unknown;
        }[];
      }>(sessions).items;
      expect(live.map(({ treeId }) => treeId).sort()).toEqual(
        [treeOf(tokens.root), treeOf(tokens.second)].sort()
      );
      expect(live.map(({ liveNodes }) => liveNodes).sort()).toEqual([1, 2]);
      const type = await app.repositories.oauthClients.findByClientId(
        realm.id,
        lead.id
      );
      for (const session of live)
        expect(session).toMatchObject({
          agentType: { id: defined(type).id, client_id: lead.id },
          refreshFamily: { endsAt: null },
        });
      const secrets = [
        'the-key-of-main',
        'bot@example.com',
        'the-external-id',
        ...Object.values(tokens).flatMap(({ row }) => [
          defined(row).nodeId,
          defined(row).jti,
          defined(row).instanceJkt ?? '',
        ]),
      ].filter((value) => value !== '');
      for (const answer of [shown, sessions])
        for (const secret of secrets) expect(answer.body).not.toContain(secret);

      expect((await stop({}, { by: viewer })).statusCode).toBe(403);
      expect(answered(await stop(await approval()))).toMatchObject({
        endedSessions: 2,
        endedNodes: 3,
      });

      expect(answered(await read('/sessions', viewer))).toEqual({
        items: [],
        nextCursor: null,
      });
      expect(answered(await read('', viewer))).toMatchObject({
        liveSessions: 0,
        liveNodes: 0,
      });
      // One that has nothing left to end is answered so, with an approval of its own.
      expect(answered(await stop(await approval()))).toEqual(NOTHING);
    });

    it('shows nobody an agent of another realm, and answers one admin only so often (#1730)', async () => {
      const elsewhere = await admins.realm();
      const stranger = await admins.person({ on: elsewhere });
      const paths = ['', '/sessions', '/avatar'];
      for (const path of paths) {
        expect((await read(path, stranger)).statusCode, path).toBe(404);
        expect(
          (await read(path, stranger, botId, elsewhere.id)).statusCode,
          path
        ).toBe(404);
        expect((await read(path, admin, randomUUID())).statusCode, path).toBe(
          404
        );
      }

      // Booting resets the modules, so the count is read from the ones that serve.
      const { DEFAULT_ADMIN_RATE_LIMIT } =
        await import('./plugins/admin-operations');
      const reader = await admins.person({ on: world.realm, role: 'viewer' });
      const statuses = new Set<number>();
      for (let call = 0; call < DEFAULT_ADMIN_RATE_LIMIT.max; call += 1)
        statuses.add((await read('/sessions', reader)).statusCode);
      expect(statuses).toEqual(new Set([200]));
      expect((await read('/sessions', reader)).statusCode).toBe(429);
    });

    it('names no agent the realm lacks, and asks for If-Match', async () => {
      await walked({ agent: 'absent' }, 'not_found.agent', () =>
        stop({}, { agentId: randomUUID() })
      );
      await walked(
        { ifMatch: 'missing' },
        'precondition_required.no_if_match',
        () => stop({}, { ifMatch: null })
      );
      await walked(
        { ifMatch: 'stale' },
        'precondition_failed.agent_moved',
        () => stop({}, { ifMatch: '"another"' })
      );
    });

    it('stops no agent of another realm than the one of the grant', async () => {
      const tokens = await forest();
      const elsewhere = await admins.realm();
      const stranger = await admins.person({ on: elsewhere });

      expect((await stop({}, { by: stranger })).statusCode).toBe(404);
      const crossed = await admins.call(stranger, {
        method: 'POST',
        path: `${elsewhere.id}/agents/${botId}/revoke`,
        headers: { 'if-match': '*' },
      });

      expect(crossed.statusCode).toBe(404);
      expect((await standing(app, tokens)).active).toEqual(Object.keys(tokens));
    });
  });
});

describe('with AUTHORITY_TREE_ENABLED=false (#1704, real containers)', () => {
  let server: BootedAuthServer | undefined;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(false);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  it('has no path that stops or shows an agent, and none that lists those of a user', async () => {
    const { app, admin } = defined(server);
    await resetE2eState(app);
    const world = await createTreeWorld(app);
    const owners = await app.inject({
      method: 'POST',
      url: `${AGENTS}/${randomUUID()}/revoke`,
      headers: {
        authorization: `Bearer ${await accountToken(app, world, world.userId)}`,
      },
    });
    expect(owners.statusCode).toBe(404);

    const admins = await realmAdmins(app, defined(admin));
    const by = await admins.person({ on: world.realm });
    for (const [method, path] of [
      ['POST', `agents/${randomUUID()}/revoke`],
      ['GET', `users/${world.userId}/agents`],
      ['GET', `agents/${randomUUID()}`],
      ['GET', `agents/${randomUUID()}/sessions`],
      ['GET', `agents/${randomUUID()}/avatar`],
    ] as const) {
      const response = await admins.call(by, {
        method,
        path: `${world.realm.id}/${path}`,
        headers: { 'if-match': '*' },
      });
      expect(response.statusCode, path).toBe(404);
    }
  });
});
