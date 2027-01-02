import { setTimeout as sleep } from 'node:timers/promises';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { AGENT_MODES, AGENT_TASK_TYPE } from '@qauth-labs/shared-validation';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  AIDE,
  API,
  buildTree,
  type BuiltToken,
  codeForm,
  createTreeWorld,
  ends,
  exchangeForm,
  ledgerKinds,
  post,
  recordedReason,
  refreshForm,
  registerAgentType,
  setAudience,
  spawnForm,
  standing,
  tokensOf,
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
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { AGENT_MODE_RANK } from './helpers/scope-modes';

/**
 * AN AGENT TYPE THAT IS DELETED OR SUSPENDED, AND AN ACCOUNT THAT IS DELETED (ADR-014
 * §6, ADR-015 Decisions 1 and 2, #1725), end to end against a real Postgres and
 * Redis: the real tokens of the nodes they had are inactive, no refresh at the same
 * moment leaves a live token, and neither side ends in a deadlock. And what ends no
 * node: a type that may start, hold or ask less than before.
 *
 * Which nodes each write ends, a lowered mode's among them, is in the database
 * library's `agent-client-end.integration.test.ts`. That each route makes the write
 * is in its own suite: `admin-clients`, `admin-realm-import-apply` and
 * `developer-client-changes`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** What a realm file may change of a client. */
type ImportedChange = Parameters<
  FastifyInstance['repositories']['oauthClients']['updateByImport']
>[2];

/** How often a race is run. */
const RUNS = 50;

const RIGHTS = {
  locations: ['https://git.example.com/acme/widgets'],
  actions: ['contents:read'],
};

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** An agent type, and the one it may start. */
let lead: TreeClient;
let worker: TreeClient;
let leadKey: DpopTestKey;
let workerKey: DpopTestKey;

beforeAll(async () => {
  const agentType = async (id: string): Promise<TreeClient> => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    scopes: ['openid', 'read:notes'],
    assertionKey: await clientAssertionKey(),
    registeredRights: { git: RIGHTS },
  });
  worker = await agentType('tree-worker');
  lead = { ...(await agentType('tree-lead')), spawnAllowlist: [worker.id] };
  leadKey = await dpopTestKey();
  workerKey = await dpopTestKey();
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

describe('the end of an agent type and of an account (#1725, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await bootAuthServer({
      ...baseEnvironment(infra, jwt),
      ...TREE_SETTINGS,
      AUTHORITY_TREE_ENABLED: 'true',
    });
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
  });

  const rowIdOf = async (clientId: string): Promise<string> =>
    defined(
      await app.repositories.oauthClients.findByClientId(
        world.realm.id,
        clientId
      )
    ).id;

  /*
   * What a route does, as it does it.
   */

  const deleteClient = async (clientId: string) => {
    const id = await rowIdOf(clientId);
    return () => app.repositories.oauthClients.delete(world.realm.id, id);
  };

  const suspendClient = async (clientId: string) => {
    const id = await rowIdOf(clientId);
    return () =>
      app.db.transaction(async (tx) => {
        const { authorizationCodes, oauthClients, refreshTokens } =
          app.repositories;
        await oauthClients.findByIdForAdminUpdate(world.realm.id, id, tx);
        await authorizationCodes.invalidateForClient(id, tx);
        await oauthClients.updateByAdmin(
          world.realm.id,
          id,
          { suspended: true, suspendedAt: Date.now() },
          tx
        );
        await refreshTokens.revokeAllForClient(id, 'client_suspended', tx);
      });
  };

  const deleteAccount = async () => () =>
    app.db.transaction(async (tx) => {
      const { users } = app.repositories;
      const { realm, userId } = world;
      expect(await users.lockForDeletion(realm.id, userId, tx)).toBe(true);
      expect(await users.deleteAccount(realm.id, userId, tx)).toBe(true);
    });

  /** Whether introspection has each token active, asked by a client that is left. */
  async function active(
    tokens: Readonly<Record<string, BuiltToken>>
  ): Promise<string[]> {
    const names: string[] = [];
    for (const [name, { access_token: token }] of Object.entries(tokens)) {
      const response = await post(
        app,
        AGENT,
        { token },
        { url: '/oauth/introspect' }
      );
      expect(response.statusCode, response.body).toBe(200);
      if (response.json<{ active: boolean }>().active) names.push(name);
    }
    return names;
  }

  it('ends the tree the deleted type is the root of, and in another its node with what is below it', async () => {
    await setAudience(app, [AGENT.id, AIDE.id, API]);
    const own = await buildTree(app, world, {
      root: { client: AIDE },
      child: { from: 'root', client: AGENT },
    });
    const other = await buildTree(app, world, {
      root: {},
      aide: { from: 'root', client: AIDE },
      below: { from: 'aide', client: AGENT },
      beside: { from: 'root' },
    });
    expect(await active({ child: own.child })).toEqual(['child']);

    await (
      await deleteClient(AIDE.id)
    )();

    expect(await active({ child: own.child })).toEqual([]);
    expect(
      await active({
        root: other.root,
        below: other.below,
        beside: other.beside,
      })
    ).toEqual(['root', 'beside']);
    const { rows } = await app.dbPool.query<{ jti: string }>(
      'SELECT jti FROM agent_token_ledger WHERE revoked_at IS NULL'
    );
    expect(rows.map(({ jti }) => jti).sort()).toEqual(
      [other.root, other.beside]
        .map(({ claims }) => String(claims['jti']))
        .sort()
    );
    expect(await ends(app)).toEqual(
      expect.arrayContaining(
        [
          { tree: own.root, node_id: null, whole_tree: true },
          {
            tree: other.root,
            node_id: defined(other.aide.row).nodeId,
            whole_tree: false,
          },
        ].map(({ tree, ...end }) => ({
          ...end,
          tree_id: tree.claims['tree_id'],
          realm_id: world.realm.id,
          user_id: world.userId,
          jti: null,
          ended_by: 'system',
          reason: 'client_deleted',
          announced_at: null,
        }))
      )
    );
    expect(await ends(app)).toHaveLength(2);
    // The rest lives: its root goes on.
    await tokensOf(app, AGENT, refreshForm(other.root));
  });

  it('has every tree of a deleted account inactive, and says why it ended', async () => {
    const tree = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });

    await (
      await deleteAccount()
    )();

    expect(await active(tree)).toEqual([]);
    expect(await ends(app)).toMatchObject([
      {
        tree_id: tree.root.claims['tree_id'],
        user_id: world.userId,
        whole_tree: true,
        ended_by: 'system',
        reason: 'account_deleted',
      },
    ]);
  });

  it.each([
    ['the deletion of its client', () => deleteClient(AGENT.id)],
    ['the suspension of its client', () => suspendClient(AGENT.id)],
    ['the deletion of the account', deleteAccount],
  ])(
    'leaves no live token when a refresh of a root races %s, and neither ends in a deadlock',
    async (_, prepare) => {
      for (let run = 0; run < RUNS; run++) {
        if (run > 0) {
          await resetE2eState(app);
          world = await createTreeWorld(app);
        }
        const root = await tokensOf(
          app,
          AGENT,
          await codeForm(app, world, AGENT)
        );
        const end = await prepare();
        const ahead = (run % 11) - 5;

        // A deadlock would fail the one, or be the other's 500.
        const [, refreshed] = await Promise.all([
          sleep(Math.max(0, ahead)).then((): Promise<unknown> => end()),
          sleep(Math.max(0, -ahead)).then((): Promise<LightMyRequestResponse> =>
            post(app, AGENT, refreshForm(root))
          ),
        ]);

        expect([200, 400, 401], refreshed.body).toContain(refreshed.statusCode);
        const { rows } = await app.dbPool.query<{ live: number }>(
          `SELECT (SELECT count(*) FROM refresh_tokens WHERE NOT revoked)::int
                + (SELECT count(*) FROM agent_token_ledger WHERE revoked_at IS NULL)::int AS live`
        );
        expect(defined(rows[0]).live, `run ${run}`).toBe(0);
        expect(await ends(app), `run ${run}`).toHaveLength(1);
      }
    },
    300_000
  );

  it.each([
    ['deleted', deleteClient],
    ['suspended', suspendClient],
  ])(
    'gives no node to a type that is %s while its exchange is under way',
    async (_, prepare) => {
      await setAudience(app, [AGENT.id, AIDE.id, API]);
      const { root } = await buildTree(app, world, { root: {} });
      const end = await prepare(AIDE.id);
      const { oauthClients } = app.repositories;
      const lock = oauthClients.lockForTreeToken.bind(oauthClients);
      // The type was read and its token signed; now the end commits.
      vi.spyOn(oauthClients, 'lockForTreeToken').mockImplementationOnce(
        async (...of) => {
          await end();
          return lock(...of);
        }
      );

      const refused = await post(app, AIDE, exchangeForm(root));

      expect(refused.statusCode, refused.body).toBe(400);
      expect(await recordedReason(app)).toBe(
        'subject_token_authority_tree_ended'
      );
      expect(await ledgerKinds(app)).toEqual(['root']);
      expect((await standing(app, { root })).active).toEqual(['root']);
    }
  );

  describe('a node of a type that may do less than before', () => {
    const DETAILS = [
      { type: AGENT_TASK_TYPE, purpose: 'Tidy the notes', ...RIGHTS },
    ];

    beforeEach(async () => {
      for (const type of [lead, worker])
        await registerAgentType(app, world, type, [API]);
    });

    it.each([
      [
        'the types its parent may start',
        'tree-lead',
        { spawnAllowlist: [] },
        'agent_type_not_in_spawn_allowlist',
      ],
      [
        'its registered rights',
        'tree-worker',
        { registeredRights: {} },
        'outside_registered_rights',
      ],
      [
        'its scopes',
        'tree-worker',
        { scopes: ['openid'] },
        'scope_not_allowed_for_client',
      ],
    ] satisfies readonly (readonly [
      what: string,
      clientId: string,
      change: ImportedChange,
      reason: string,
    ])[])(
      'keeps its token when %s shrink, and is refused its next renewal',
      async (_, clientId, change, reason) => {
        const tree = await buildTree(app, world, {
          root: { client: lead, key: leadKey, details: DETAILS },
          child: {
            from: 'root',
            client: worker,
            key: workerKey,
            details: DETAILS,
          },
        });

        await app.repositories.oauthClients.updateByImport(
          world.realm.id,
          await rowIdOf(clientId),
          change
        );

        expect((await standing(app, tree)).active).toEqual(['root', 'child']);
        expect(await ends(app)).toEqual([]);
        const renewal = await post(
          app,
          worker,
          await spawnForm(
            world,
            tree.root,
            { client: worker, key: workerKey },
            { claims: { authorization_details: DETAILS } }
          ),
          { key: workerKey }
        );
        expect(renewal.statusCode, renewal.body).toBe(400);
        expect(renewal.json()).not.toHaveProperty('access_token');
        expect(await recordedReason(app)).toBe(reason);
      }
    );
  });

  it('ranks the agent modes in the database as the token endpoint does', async () => {
    const { rows } = await app.dbPool.query<{ mode: string; rank: number }>(
      `SELECT mode, agent_mode_rank(mode) AS rank FROM unnest($1::text[]) AS mode`,
      [[...AGENT_MODES, 'superuser']]
    );
    expect(
      Object.fromEntries(rows.map(({ mode, rank }) => [mode, rank]))
    ).toEqual({ ...AGENT_MODE_RANK, superuser: 0 });
  });
});
