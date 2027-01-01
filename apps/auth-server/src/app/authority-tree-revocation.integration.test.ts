import { setTimeout as sleep } from 'node:timers/promises';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance } from 'fastify';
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

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  AIDE,
  API,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  exchangeForm,
  expectRefusal,
  post,
  recordedReason,
  refreshForm,
  refreshRowOf,
  setAudience,
  type Tokens,
  tokensOf,
  TREE_SETTINGS,
  type TreeClient,
  type TreeWorld,
} from '../testing/authority-trees';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { isJtiRevoked, revokedTokenOwner } from './helpers/token-revocation';
import { createAgentDenylistRepairJob } from './jobs/agent-denylist-repair';

/**
 * THE END OF AN AGENT'S TOKEN, WITH EVERYTHING UNDER IT (ADR-014 §6, ADR-015
 * Decision 1, #1702), end to end against a real Postgres and Redis: what one
 * revocation ends and what it leaves, that no mint goes on from what has ended, and
 * that neither a Redis that fails nor a spawn or a refresh at the same moment leaves
 * a token alive.
 *
 * Which rows the walk marks is in the database library's
 * `agent-tree-ends.integration.test.ts`, and every answer of the endpoint in
 * `routes/oauth/revoke.flow.test.ts`.
 *
 * The server of a suite runs its jobs, the repair of the denylist every ten seconds
 * among them. A test that needs an empty denylist keeps Redis from taking it.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** How often a race is run. */
const RUNS = 50;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;

beforeAll(async () => {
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

afterEach(() => {
  vi.restoreAllMocks();
});

/** A server on the suite's database, with the switch on or off. */
function boot(on: boolean): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...TREE_SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });
}

/** What the server answers `client`, which revokes the access token of `tokens`. */
const revoke = (
  app: FastifyInstance,
  tokens: Tokens,
  client: TreeClient = AGENT
) =>
  post(
    app,
    client,
    { token: tokens.access_token, token_type_hint: 'access_token' },
    { url: '/oauth/revoke' }
  );

/** {@link revoke}, answered as RFC 7009 §2.2 says: an empty 200, whatever it ended. */
async function revoked(...args: Parameters<typeof revoke>): Promise<void> {
  const response = await revoke(...args);
  expect(response.statusCode, response.body).toBe(200);
  expect(response.body).toBe('');
}

/** Which of `tokens` introspection has active, and which the denylist holds, by name. */
async function standing<Name extends string>(
  app: FastifyInstance,
  tokens: Readonly<Record<Name, BuiltToken>>
): Promise<{ active: string[]; denied: string[] }> {
  const active: string[] = [];
  const denied: string[] = [];
  for (const [name, token] of Object.entries<BuiltToken>(tokens)) {
    const response = await post(
      app,
      token.client,
      { token: token.access_token },
      { url: '/oauth/introspect' }
    );
    expect(response.statusCode, response.body).toBe(200);
    if (response.json<{ active: boolean }>().active) active.push(name);
    if (await isJtiRevoked(app, String(token.claims['jti']))) denied.push(name);
  }
  return { active, denied };
}

/** The records of what ended, oldest first. */
async function ends(app: FastifyInstance) {
  const { rows } = await app.dbPool.query<Record<string, unknown>>(
    `SELECT tree_id, realm_id, user_id, node_id, jti, whole_tree, ended_by, reason, announced_at
       FROM agent_tree_ends ORDER BY id`
  );
  return rows;
}

/** How many rows `table` has for which `condition` holds. */
async function count(
  app: FastifyInstance,
  table: 'agent_token_ledger' | 'refresh_tokens',
  condition: string
): Promise<number> {
  const { rows } = await app.dbPool.query<{ count: number }>(
    `SELECT count(*)::int AS count FROM ${table} WHERE ${condition}`
  );
  return defined(rows[0]).count;
}

describe('with AUTHORITY_TREE_ENABLED=true (#1702, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;
  let key: DpopTestKey;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
    key = await dpopTestKey();
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
  });

  /** Redis takes no entry of the denylist until the function it gives is called. */
  function denylistIsDown(): () => void {
    const failing = vi.spyOn(app.redis, 'pipeline').mockImplementation(() => {
      throw new Error('Connection is closed.');
    });
    return () => failing.mockRestore();
  }

  /** A root, two children, and a child of the first one that is of another agent. */
  async function family() {
    await setAudience(app, [AGENT.id, AIDE.id, API]);
    return buildTree(app, world, {
      root: {},
      first: { from: 'root' },
      second: { from: 'root' },
      grandchild: { from: 'first', client: AIDE },
    });
  }

  it('ends a child with everything it started, and leaves the root and the other child', async () => {
    const tree = await family();

    await revoked(app, tree.first);

    expect(await standing(app, tree)).toEqual({
      active: ['root', 'second'],
      denied: ['first', 'grandchild'],
    });
    // The search box finds each by whose token it was.
    for (const { claims, client } of [tree.first, tree.grandchild])
      expect(await revokedTokenOwner(app, String(claims['jti']))).toEqual({
        realmId: world.realm.id,
        clientId: client.id,
      });
    expect(await ends(app)).toEqual([
      {
        tree_id: tree.root.claims['tree_id'],
        realm_id: world.realm.id,
        user_id: world.userId,
        node_id: tree.first.row?.nodeId,
        jti: tree.first.claims['jti'],
        whole_tree: false,
        ended_by: `client:${AGENT.id}`,
        reason: 'client_revocation',
        announced_at: null,
      },
    ]);
    // The root goes on.
    await tokensOf(app, AGENT, refreshForm(tree.root));
    await tokensOf(app, AGENT, exchangeForm(tree.second));
  });

  it.each(['root', 'refreshed', 'narrowed'] as const)(
    "ends the whole tree when a token of the root's node is revoked: the %s one",
    async (name) => {
      const tree = await buildTree(app, world, {
        root: { key },
        refreshed: { from: 'root', by: 'refresh', key },
        narrowed: { from: 'refreshed', key },
      });

      await revoked(app, tree[name]);

      expect(await standing(app, tree)).toEqual({
        active: [],
        denied: ['root', 'refreshed', 'narrowed'],
      });
      expectRefusal(
        await post(app, AGENT, refreshForm(tree.refreshed), { key }),
        400,
        'invalid_grant'
      );
      expect(await refreshRowOf(app, tree.refreshed)).toMatchObject({
        revoked: true,
        revoked_reason: 'client_revocation',
      });
      expect(await ends(app)).toMatchObject([
        { jti: tree[name].claims['jti'], whole_tree: true },
      ]);
    }
  );

  it.each(['child', 'renewed', 'narrowed'] as const)(
    'ends every token a node held, before and after its renewal, when one is revoked: the %s one',
    async (name) => {
      const tree = await buildTree(app, world, {
        root: {},
        child: { from: 'root', key },
        renewed: { from: 'root', key },
        narrowed: { from: 'child', key },
      });

      await revoked(app, tree[name]);

      expect(await standing(app, tree)).toEqual({
        active: ['root'],
        denied: ['child', 'renewed', 'narrowed'],
      });
    }
  );

  it('refuses a spawn, a narrow and a renewal under an ended node, by the ledger alone', async () => {
    const { root, bare, child } = await buildTree(app, world, {
      root: {},
      bare: { from: 'root' },
      child: { from: 'root', key },
    });
    await revoked(app, bare);
    await revoked(app, child);
    denylistIsDown();
    await app.redis.flushdb();

    for (const [subject, by, reason] of [
      [bare, undefined, 'subject_token_authority_tree_ended'],
      [child, key, 'subject_token_authority_tree_ended'],
      // The parent is live, and the node of the key is not.
      [root, key, 'spawn_node_revoked'],
    ] as const) {
      expectRefusal(
        await post(app, AGENT, exchangeForm(subject), { key: by }),
        400,
        'invalid_request'
      );
      expect(await recordedReason(app)).toBe(reason);
    }
    expect(await count(app, 'agent_token_ledger', 'revoked_at IS NULL')).toBe(
      1
    );
  });

  it('answers 503 with Retry-After while Redis fails, has every token inactive all the same, and the job fills the denylist once Redis is back', async () => {
    const tree = await family();
    const redisIsBack = denylistIsDown();

    const unavailable = await revoke(app, tree.first);

    expectRefusal(unavailable, 503, 'temporarily_unavailable');
    expect(unavailable.headers['retry-after']).toBe('5');
    expect(await standing(app, tree)).toEqual({
      active: ['root', 'second'],
      denied: [],
    });

    redisIsBack();
    await createAgentDenylistRepairJob(app).run({
      signal: new AbortController().signal,
      now: () => Date.now(),
      log: app.log,
    });

    expect(await standing(app, tree)).toEqual({
      active: ['root', 'second'],
      denied: ['first', 'grandchild'],
    });
    for (const { claims } of [tree.first, tree.grandchild]) {
      const ttl = await app.redis.ttl(
        `revoked-access-token:${String(claims['jti'])}`
      );
      expect(ttl).toBeGreaterThan(0);
      expect(ttl).toBeLessThanOrEqual(
        Math.ceil(Number(claims['exp']) - Date.now() / 1000) + 1
      );
    }
  });

  it('writes the denylist for a client that tries again after a 503', async () => {
    const tree = await family();
    const redisIsBack = denylistIsDown();
    expectRefusal(
      await revoke(app, tree.first),
      503,
      'temporarily_unavailable'
    );
    redisIsBack();

    await revoked(app, tree.first);

    expect((await standing(app, tree)).denied).toEqual(['first', 'grandchild']);
    expect(await ends(app)).toHaveLength(1);
  });

  it('answers a second revocation 200 and records no second end', async () => {
    const tree = await family();
    await revoked(app, tree.first);
    await revoked(app, tree.first);
    expect(await ends(app)).toHaveLength(1);

    await revoked(app, tree.root);
    await revoked(app, tree.root);
    await revoked(app, tree.first);
    expect(await ends(app)).toHaveLength(2);

    const { rows } = await app.dbPool.query<{ user_id: string | null }>(
      `SELECT user_id FROM events
        WHERE type = 'urn:qauth:event:token.revoked:v1-rc.0' ORDER BY seq`
    );
    // Only what ended something names the person.
    expect(rows.map(({ user_id }) => user_id)).toEqual([
      world.userId,
      null,
      world.userId,
      null,
      null,
    ]);
  });

  it('answers 200 and changes nothing for a token of another client, one it was started from or started', async () => {
    const tree = await family();

    await revoked(app, tree.first, AIDE);
    await revoked(app, tree.grandchild, AGENT);

    expect(await standing(app, tree)).toEqual({
      active: ['root', 'first', 'second', 'grandchild'],
      denied: [],
    });
    expect(await ends(app)).toEqual([]);
  });

  /** Two requests at once, the one or the other a few milliseconds ahead. */
  async function race<A, B>(
    run: number,
    one: () => Promise<A>,
    other: () => Promise<B>
  ): Promise<[A, B]> {
    const ahead = (run % 11) - 5;
    return Promise.all([
      sleep(Math.max(0, ahead)).then(one),
      sleep(Math.max(0, -ahead)).then(other),
    ]);
  }

  it('leaves no live descendant when a spawn races the walk', async () => {
    const { root } = await buildTree(app, world, { root: {} });

    for (let run = 0; run < RUNS; run++) {
      const child = await tokensOf(app, AGENT, exchangeForm(root));
      const [ended, spawned] = await race(
        run,
        () => revoke(app, child),
        () => post(app, AGENT, exchangeForm(child))
      );

      expect(ended.statusCode, ended.body).toBe(200);
      if (spawned.statusCode !== 200) {
        expectRefusal(spawned, 400, 'invalid_request');
        continue;
      }
      const { access_token } = spawned.json<Tokens>();
      expect(
        await isJtiRevoked(app, String(decodeJwtClaims(access_token)['jti']))
      ).toBe(true);
    }

    expect(
      await count(app, 'agent_token_ledger', 'depth > 0 AND revoked_at IS NULL')
    ).toBe(0);
    expect(
      await count(app, 'agent_token_ledger', 'depth = 0 AND revoked_at IS NULL')
    ).toBe(1);
    expect(await ends(app)).toHaveLength(RUNS);
  }, 180_000);

  it('leaves no live refresh token when a refresh races the walk, and neither ends in a deadlock', async () => {
    for (let run = 0; run < RUNS; run++) {
      const { root } = await buildTree(app, world, { root: {} });
      const [ended, refreshed] = await race(
        run,
        () => revoke(app, root),
        () => post(app, AGENT, refreshForm(root))
      );

      // A deadlock would be the one or the other's 500.
      expect(ended.statusCode, ended.body).toBe(200);
      if (refreshed.statusCode !== 200)
        expectRefusal(refreshed, 400, 'invalid_grant');
    }

    expect(
      await count(app, 'refresh_tokens', 'tree_id IS NOT NULL AND NOT revoked')
    ).toBe(0);
    expect(await count(app, 'agent_token_ledger', 'revoked_at IS NULL')).toBe(
      0
    );
  }, 240_000);
});

describe('with AUTHORITY_TREE_ENABLED turned off again (#1702, real containers)', () => {
  it('revokes a token of a tree by itself, as one in no tree', async () => {
    const before = await boot(true);
    let tree: Record<'root' | 'child' | 'grandchild', BuiltToken>;
    try {
      await resetE2eState(before.app);
      const world = await createTreeWorld(before.app);
      tree = await buildTree(before.app, world, {
        root: {},
        child: { from: 'root' },
        grandchild: { from: 'child' },
      });
    } finally {
      await before.close();
    }

    const after = await boot(false);
    try {
      const { app } = after;
      await revoked(app, tree.child);
      await revoked(app, tree.root);

      expect(await standing(app, tree)).toEqual({
        active: ['grandchild'],
        denied: ['root', 'child'],
      });
      expect(
        await count(app, 'agent_token_ledger', 'revoked_at IS NOT NULL')
      ).toBe(0);
      expect(await refreshRowOf(app, tree.root)).toMatchObject({
        revoked: false,
      });
      expect(await ends(app)).toEqual([]);
    } finally {
      await after.close();
    }
  }, 240_000);
});
