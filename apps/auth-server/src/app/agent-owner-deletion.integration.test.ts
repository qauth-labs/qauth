import * as contract from '@qauth-labs/shared-account-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  ADMIN_LISTENER_ENVIRONMENT,
  type DpopTestKey,
  dpopTestKey,
} from '../testing/admin-dpop';
import {
  API,
  buildTree,
  createTreeWorld,
  ends,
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
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { realmAdmins } from '../testing/realm-admins';

/**
 * THE DELETION OF AN ACCOUNT THAT OWNS AGENTS (#1715; ADR-014 §13, ADR-018 §3), by its
 * person and by an admin, against a real Postgres and Redis. One case per acceptance
 * criterion:
 *
 * - with an active agent the person's deletion is 409 and changes nothing, and after the
 *   deactivation the account and the agent are gone, with one event for each agent;
 * - an agent made active again while the deletion waits for the account holds it off;
 * - an admin's deletion ends the live trees of the agents, and the ledger keeps their rows;
 *   its approval says how many agents go;
 * - the handle of an agent that is gone is answered as one in use, and nothing is served
 *   under it;
 * - with the switch off, the rules are the same.
 *
 * What the database functions delete and refuse is in the database library's suite of the
 * same name, and who may call them in its `database-users.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const { ACCOUNT_API_PREFIX } = contract;
const SCOPES = ['openid', 'read:notes'];
const AGENT_DELETED = 'urn:qauth:event:user.agent_deleted:v1-rc.0';
const USER_DELETED = 'urn:qauth:event:user.deleted:v1-rc.0';

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** The agent type that roots the trees. */
let lead: TreeClient;
let key: DpopTestKey;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  key = await dpopTestKey();
  lead = {
    id: 'lead',
    redirectUri: 'https://lead.example.com/callback',
    assertionKey: await clientAssertionKey(),
    scopes: SCOPES,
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

describe.each([true, false])(
  'the deletion of an account that owns agents, with AUTHORITY_TREE_ENABLED=%s (#1715, real containers)',
  (on) => {
    let server: BootedAuthServer | undefined;
    let app: FastifyInstance;
    let world: TreeWorld;

    beforeAll(async () => {
      if (infra === undefined) return;
      server = await bootAuthServer(
        {
          ...baseEnvironment(infra, jwt),
          ...TREE_SETTINGS,
          ...ADMIN_LISTENER_ENVIRONMENT,
          AUTHORITY_TREE_ENABLED: String(on),
        },
        { adminListener: async () => ({}) }
      );
      app = server.app;
    }, 240_000);

    afterAll(async () => {
      await server?.close();
    });

    beforeEach(async () => {
      await resetE2eState(app);
      world = await createTreeWorld(app);
    });

    async function createAgent(handle: string) {
      const agent = await app.repositories.agents.create(world.realm.id, {
        handle,
        displayName: handle,
        rootCeiling: { scopes: SCOPES, rights: {} },
        ownerUserId: world.userId,
      });
      if (typeof agent === 'string') throw new Error(agent);
      return agent;
    }

    /** As the account API writes it, whose routes the switch takes away. */
    const setActive = async (id: string, active: boolean) => {
      const agent = defined(
        await app.repositories.agents.findById(world.realm.id, id)
      );
      await app.repositories.agents.update(
        world.realm.id,
        id,
        { active },
        agent.version
      );
    };

    /** An account token of `userId`, who signed in a moment ago in a session that is live. */
    async function freshToken(userId = world.userId): Promise<string> {
      const session = await app.repositories.sessions.create({
        realmId: world.realm.id,
        userId,
        authTime: Date.now() - 1_000,
        amr: ['pwd'],
        expiresAt: Date.now() + 3_600_000,
      });
      const claims = {
        sub: userId,
        clientId: 'account-console',
        aud: contract.ACCOUNT_API_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        authTime: Math.floor(Date.now() / 1000 - 5) * 1000,
        amr: ['pwd'],
        sid: session.id,
      };
      return signTestAccessToken(app, world.realm, claims);
    }

    const call = (
      bearer: string,
      method: 'GET' | 'POST',
      path: string,
      body?: Record<string, unknown>
    ): Promise<LightMyRequestResponse> =>
      app.inject({
        method,
        url: `${ACCOUNT_API_PREFIX}${path}`,
        headers: { authorization: `Bearer ${bearer}` },
        ...(body === undefined ? {} : { payload: body }),
      });
    const remove = (bearer: string) =>
      call(bearer, 'POST', '/deletion', {
        confirmation: contract.DELETION_CONFIRMATION,
      });

    const accountIsThere = async () =>
      (await app.repositories.users.findById(world.realm.id, world.userId)) !==
      undefined;

    /** The events of the deletion, in order, without those of its sessions. */
    async function deletionEvents() {
      const { rows } = await app.dbPool.query<{
        type: string;
        actor_id: string;
        subject_id: string;
        data: Record<string, unknown>;
      }>(
        `SELECT type, actor_id, subject_id, data FROM events
          WHERE type = ANY($1) ORDER BY seq`,
        [[AGENT_DELETED, USER_DELETED]]
      );
      return rows;
    }

    /** One event for each of `agents` by `actor`, and then the account's. */
    async function expectDeletionRecorded(
      agents: readonly { readonly id: string; readonly handle: string }[],
      actor: string
    ) {
      const events = await deletionEvents();
      expect(events.at(-1)).toMatchObject({
        type: USER_DELETED,
        actor_id: actor,
      });
      expect(events).toHaveLength(agents.length + 1);
      for (const { id, handle } of agents)
        expect(events).toContainEqual({
          type: AGENT_DELETED,
          actor_id: actor,
          subject_id: world.userId,
          data: { agentId: id, handle },
        });
    }

    it('is refused to its person while an agent is active, and takes the inactive ones with it', async () => {
      const first = await createAgent('first-bot');
      const second = await createAgent('second-bot');
      await setActive(second.id, false);
      const bearer = await freshToken();

      const preview = await call(bearer, 'GET', '/deletion');
      expect(preview.json()).toMatchObject({
        allowed: false,
        agents: 2,
        activeAgents: 1,
      });
      const refused = await remove(bearer);
      expect(refused.statusCode, refused.body).toBe(409);
      expect(refused.json()).toMatchObject({ code: 'active_agents' });
      // Nothing ended on the way: the same token reads on.
      expect((await call(bearer, 'GET', '/deletion')).statusCode).toBe(200);
      expect(
        await app.repositories.agents.listByOwner(world.realm.id, world.userId)
      ).toHaveLength(2);
      expect(await deletionEvents()).toEqual([]);

      await setActive(first.id, false);
      expect((await call(bearer, 'GET', '/deletion')).json()).toMatchObject({
        allowed: true,
        agents: 2,
        activeAgents: 0,
      });
      const deleted = await remove(bearer);
      expect(deleted.statusCode, deleted.body).toBe(204);

      expect(await accountIsThere()).toBe(false);
      for (const { id } of [first, second])
        expect(
          await app.repositories.agents.findById(world.realm.id, id)
        ).toBeUndefined();
      await expectDeletionRecorded([first, second], world.userId);
    });

    it('is refused when an agent is made active while it waits for the account', async () => {
      const agent = await createAgent('woken-bot');
      await setActive(agent.id, false);
      const bearer = await freshToken();

      let deletion: Promise<LightMyRequestResponse> | undefined;
      let settled = false;
      await app.db.transaction(async (holder) => {
        // As a change of the account holds its row.
        await app.repositories.users.lockForChange(
          world.realm.id,
          world.userId,
          holder
        );
        deletion = remove(bearer).finally(() => {
          settled = true;
        });
        await new Promise((resolve) => setTimeout(resolve, 300));
        expect(settled).toBe(false);
        // In a transaction of its own, which commits while the deletion waits.
        await setActive(agent.id, true);
      });

      const refused = await defined(deletion);
      expect(refused.statusCode, refused.body).toBe(409);
      expect(refused.json()).toMatchObject({ code: 'active_agents' });
      expect(await accountIsThere()).toBe(true);
      expect(
        await app.repositories.agents.findById(world.realm.id, agent.id)
      ).toMatchObject({ active: true });
    });

    it('takes active agents where an admin makes it, whose approval says how many', async () => {
      const agents = [await createAgent('busy-bot'), await createAgent('idle')];
      await setActive(defined(agents[1]).id, false);
      const admins = await realmAdmins(app, defined(defined(server).admin));
      const admin = await admins.person({ on: world.realm });
      const request = {
        operation: 'users.delete',
        params: { userId: world.userId },
      };
      const filed = await admins.call(admin, {
        method: 'POST',
        path: `${world.realm.id}/approvals`,
        body: { ...request, reason: 'The person asked for it.' },
      });
      expect(filed.statusCode, filed.body).toBe(201);
      expect(filed.body).toContain('2, deleted with the account');
      // One more agent since is another state than the one that was approved.
      const outdated = await admins.approved(admin, world.realm.id, request);
      agents.push(await createAgent('late-bot'));
      const deleteWith = (headers: Record<string, string>) =>
        admins.call(admin, {
          method: 'DELETE',
          path: `${world.realm.id}/users/${world.userId}`,
          headers: { 'if-match': '*', ...headers },
        });
      const refused = await deleteWith(outdated);
      expect(refused.statusCode, refused.body).toBe(403);
      expect(refused.json()).toMatchObject({ code: 'approval_required' });
      expect(await accountIsThere()).toBe(true);

      const deleted = await deleteWith(
        await admins.approved(admin, world.realm.id, request)
      );
      expect(deleted.statusCode, deleted.body).toBe(204);

      expect(await accountIsThere()).toBe(false);
      await expectDeletionRecorded(agents, admin.userId);
    });

    it('keeps the handle alone of an agent that is gone, and serves nothing under it', async () => {
      const agent = await createAgent('gone-bot');
      await setActive(agent.id, false);
      expect((await remove(await freshToken())).statusCode).toBe(204);

      const { rows: retired } = await app.dbPool.query(
        'SELECT * FROM agent_handles_retired'
      );
      expect(retired).toEqual([
        {
          realm_id: world.realm.id,
          handle: 'gone-bot',
          retired_at: expect.anything(),
        },
      ]);
      // Nothing is served under it, on the server's own pages either.
      for (const path of ['/agents/gone-bot', `/agents/${agent.id}`])
        expect((await app.inject({ url: path })).statusCode, path).toBe(404);
    });

    if (!on) return;

    it('keeps the handle taken: whoever asks for it is answered as for one in use', async () => {
      const agent = await createAgent('gone-bot');
      await setActive(agent.id, false);
      expect((await remove(await freshToken())).statusCode).toBe(204);

      const somebodyElse = await freshToken(
        await registerPasswordAccount(app, 'somebody-else@example.test')
      );
      const ask = (handle: string) =>
        call(somebodyElse, 'POST', '/agents', { handle, displayName: 'Mine' });
      expect((await ask('used-bot')).statusCode).toBe(201);
      const answers = [await ask('used-bot'), await ask('gone-bot')];
      const [inUse, gone] = answers.map((answer) => {
        const { trace_id: _, ...body } = answer.json<Record<string, unknown>>();
        return { status: answer.statusCode, body };
      });
      expect(gone).toMatchObject({ status: 409, body: { code: 'conflict' } });
      expect(gone).toEqual(inUse);
    });

    it('ends the live trees of the agents in the admin’s name, and leaves their rows in the ledger', async () => {
      await registerAgentType(app, world, lead, [API]);
      const agent = await createAgent('busy-bot');
      const tokens = await buildTree(app, world, {
        named: { client: lead, key, asks: { agent_id: agent.id } },
        unnamed: { client: lead, key },
      });
      expect((await standing(app, tokens)).active).toEqual([
        'named',
        'unnamed',
      ]);
      const admins = await realmAdmins(app, defined(defined(server).admin));
      const admin = await admins.person({ on: world.realm });

      const deleted = await admins.call(admin, {
        method: 'DELETE',
        path: `${world.realm.id}/users/${world.userId}`,
        headers: {
          'if-match': '*',
          ...(await admins.approved(admin, world.realm.id, {
            operation: 'users.delete',
            params: { userId: world.userId },
          })),
        },
      });
      expect(deleted.statusCode, deleted.body).toBe(204);

      expect((await standing(app, tokens)).active).toEqual([]);
      const treeOf = (name: 'named' | 'unnamed') =>
        defined(tokens[name].row).treeId;
      const ended = await ends(app);
      expect(ended).toHaveLength(2);
      // The agent's by the admin; the other went with the account.
      for (const [name, ended_by] of [
        ['named', `admin:${admin.userId}`],
        ['unnamed', 'system'],
      ] as const)
        expect(ended).toContainEqual(
          expect.objectContaining({
            tree_id: treeOf(name),
            whole_tree: true,
            ended_by,
            reason: 'account_deleted',
          })
        );
      const { rows } = await app.dbPool.query(
        `SELECT user_id, agent_id, revoke_reason FROM agent_token_ledger WHERE tree_id = $1`,
        [treeOf('named')]
      );
      expect(rows).toEqual([
        {
          user_id: world.userId,
          agent_id: agent.id,
          revoke_reason: 'account_deleted',
        },
      ]);
      const { rows: told } = await app.dbPool.query(
        `SELECT actor_id, data FROM events
          WHERE type = 'urn:qauth:event:user.agent_authority_ended:v1-rc.0'`
      );
      expect(told).toEqual([
        {
          actor_id: admin.userId,
          data: {
            agentId: agent.id,
            handle: 'busy-bot',
            endedSessions: 1,
            endedNodes: 1,
            reason: 'account_deleted',
          },
        },
      ]);
    });
  }
);
