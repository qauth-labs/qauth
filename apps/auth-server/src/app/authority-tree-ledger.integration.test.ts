import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  AIDE,
  API,
  APP,
  buildTree,
  type BuiltToken,
  codeForm,
  createTreeWorld,
  exchangeForm,
  idJagForm,
  ledgerKinds,
  PARTNER_ISSUER,
  post,
  recordedReason,
  refreshForm,
  refreshRowOf,
  setAudience,
  tokensOf,
  TREE_SETTINGS,
  type TreeWorld,
} from '../testing/authority-trees';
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

/**
 * THE LEDGER OF AN AUTHORITY TREE'S TOKENS (ADR-014 §2 and §6, #1686), end to
 * end against a real Postgres and Redis: each token of a tree has one row,
 * which its own claims and its place in the tree make up, and a token whose row
 * cannot be written is not handed out. Only a database can show the locks: an
 * exchange waits for whoever holds the row of its subject token, and two that
 * show a tree a new key at once make one node.
 *
 * That the grants outside a tree write no row is in
 * `authority-tree-tokens.integration.test.ts` and, for a CI job's exchange, in
 * `admin-ci-token-exchange.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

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

/** A server on the suite's database, with the switch on or off. */
function boot(on: boolean): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...TREE_SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });
}

/** What the row of a token says that the token says too. */
function asInLedger({ claims }: BuiltToken) {
  return {
    jti: claims['jti'],
    userId: claims['sub'],
    clientId: claims['client_id'],
    scope: String(claims['scope']).split(' '),
    aud: [claims['aud']].flat(),
    issuedAt: Number(claims['iat']) * 1000,
    expiresAt: Number(claims['exp']) * 1000,
  };
}

/** Hold an answer to a refusal, which carries no token. */
function expectRefusal(
  response: LightMyRequestResponse,
  status: number,
  error: string
): void {
  expect(response.statusCode, response.body).toBe(status);
  const body = response.json<Record<string, unknown>>();
  expect(body).toMatchObject({ error });
  for (const member of ['access_token', 'refresh_token', 'id_token'])
    expect(body).not.toHaveProperty(member);
}

describe('with AUTHORITY_TREE_ENABLED=true (#1686, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;
  let key: DpopTestKey;
  let otherKey: DpopTestKey;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
    key = await dpopTestKey();
    otherKey = await dpopTestKey();
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
  });

  const sql = (text: string, values: unknown[] = []) =>
    app.dbPool.query(text, values);

  /** Mark the row of a token revoked, or no longer. */
  async function setRevoked(
    { claims }: BuiltToken,
    revokedAt: number | null = Date.now()
  ): Promise<void> {
    const { rowCount } = await sql(
      'UPDATE agent_token_ledger SET revoked_at = $2 WHERE jti = $1',
      [claims['jti'], revokedAt]
    );
    expect(rowCount).toBe(1);
  }

  it('writes one row for each of a code grant, a refresh and an exchange, as its token says', async () => {
    const { root, refreshed, child } = await buildTree(app, world, {
      root: {},
      refreshed: { from: 'root', by: 'refresh' },
      child: {
        from: 'refreshed',
        form: { scope: 'read:notes', audience: AGENT.id },
      },
    });

    for (const token of [root, refreshed, child]) {
      expect(token.row).toMatchObject({
        ...asInLedger(token),
        treeId: root.claims['tree_id'],
        realmId: world.realm.id,
        userId: world.userId,
        instanceJkt: null,
        revokedAt: null,
      });
    }
    const nodeId = root.row?.nodeId;
    const noParent = { parentJti: null, parentNodeId: null, originJti: null };
    expect(root.row).toMatchObject({ kind: 'root', depth: 0, ...noParent });
    expect(refreshed.row).toMatchObject({
      kind: 'refresh',
      depth: 0,
      nodeId,
      ...noParent,
    });
    expect(child.row).toMatchObject({
      kind: 'spawn',
      depth: 1,
      parentJti: refreshed.claims['jti'],
      parentNodeId: nodeId,
      scope: ['read:notes'],
      aud: [AGENT.id],
    });
    expect(child.row?.nodeId).not.toBe(nodeId);
    expect(await ledgerKinds(app)).toEqual(['refresh', 'root', 'spawn']);
  });

  it("starts a tree from an ordinary client's token with that token as its origin", async () => {
    const { granted, delegated } = await buildTree(app, world, {
      granted: { client: APP },
      delegated: { from: 'granted', client: AGENT, key },
    });

    expect(granted.row).toBeUndefined();
    expect(delegated.row).toMatchObject({
      ...asInLedger(delegated),
      treeId: delegated.claims['tree_id'],
      kind: 'root',
      depth: 0,
      instanceJkt: key.thumbprint,
      originJti: granted.claims['jti'],
      originClientId: APP.id,
      parentJti: null,
    });
    expect(await ledgerKinds(app)).toEqual(['root']);
  });

  it('records an ID-JAG under the node of its subject token, and none for a token in no tree', async () => {
    const { root, assertion } = await buildTree(app, world, {
      root: {},
      assertion: { from: 'root', by: 'id-jag', key },
      granted: { client: APP },
      outside: { from: 'granted', by: 'id-jag', client: AGENT },
    });

    expect(assertion.claims).not.toHaveProperty('tree_id');
    expect(assertion.row).toMatchObject({
      ...asInLedger(assertion),
      treeId: root.claims['tree_id'],
      kind: 'id-jag',
      depth: 1,
      aud: [PARTNER_ISSUER],
      instanceJkt: key.thumbprint,
      parentJti: root.claims['jti'],
      parentNodeId: root.row?.nodeId,
    });
    expect(await ledgerKinds(app)).toEqual(['id-jag', 'root']);
  });

  it('keeps the tokens of one client under one key in one node, and gives any other token its own', async () => {
    await setAudience(app, [AGENT.id, AIDE.id, API]);
    const { root, child, narrowed, renewed, other, bare, aide } =
      await buildTree(app, world, {
        root: {},
        child: { from: 'root', key },
        narrowed: { from: 'child', key },
        renewed: { from: 'root', key },
        other: { from: 'root', key: otherKey },
        bare: { from: 'root' },
        aide: { from: 'child', client: AIDE, key },
      });

    const node = { nodeId: child.row?.nodeId, depth: 1 };
    expect(child.row).toMatchObject({ kind: 'spawn', ...node });
    expect(narrowed.row).toMatchObject({
      kind: 'narrow',
      ...node,
      parentJti: child.claims['jti'],
    });
    expect(renewed.row).toMatchObject({
      kind: 'spawn',
      ...node,
      parentJti: root.claims['jti'],
    });
    for (const token of [other, bare])
      expect(token.row).toMatchObject({ kind: 'spawn', depth: 1 });
    expect(aide.row).toMatchObject({ kind: 'spawn', depth: 2 });
    expect(
      new Set([root, child, other, bare, aide].map(({ row }) => row?.nodeId))
        .size
    ).toBe(5);
  });

  it("keeps a refresh in the root's node, whatever key it proves", async () => {
    const { root, refreshed, narrowed } = await buildTree(app, world, {
      root: { key },
      refreshed: { from: 'root', by: 'refresh', key: otherKey },
      narrowed: { from: 'refreshed', key: otherKey },
    });

    const node = { nodeId: root.row?.nodeId, depth: 0 };
    expect(root.row).toMatchObject({ instanceJkt: key.thumbprint, ...node });
    expect(refreshed.row).toMatchObject({
      kind: 'refresh',
      instanceJkt: otherKey.thumbprint,
      ...node,
    });
    expect(narrowed.row).toMatchObject({ kind: 'narrow', ...node });
  });

  it('hands out no token while its row cannot be written, and spends nothing', async () => {
    const { root } = await buildTree(app, world, { root: {} });
    const code = await codeForm(app, world, AGENT);
    const mints = [
      code,
      refreshForm(root),
      exchangeForm(root),
      idJagForm(root),
    ];

    await sql(`CREATE FUNCTION ledger_test_refuses() RETURNS trigger LANGUAGE plpgsql
      AS $$ BEGIN RAISE EXCEPTION 'the test refuses this row'; END $$`);
    try {
      await sql(`CREATE TRIGGER ledger_test_refuses BEFORE INSERT ON agent_token_ledger
        FOR EACH ROW EXECUTE FUNCTION ledger_test_refuses()`);
      for (const form of mints)
        expectRefusal(await post(app, AGENT, form), 500, 'server_error');
    } finally {
      await sql('DROP FUNCTION ledger_test_refuses() CASCADE');
    }
    expect(await ledgerKinds(app)).toEqual(['root']);

    for (const form of mints) await tokensOf(app, AGENT, form);
    expect(await ledgerKinds(app)).toEqual([
      'id-jag',
      'refresh',
      'root',
      'root',
      'spawn',
    ]);
  });

  it('refuses an exchange of a token whose row is revoked, and writes nothing', async () => {
    const { child } = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });
    await setRevoked(child);

    for (const form of [exchangeForm(child), idJagForm(child)]) {
      expectRefusal(await post(app, AGENT, form), 400, 'invalid_request');
      expect(await recordedReason(app)).toBe(
        'subject_token_authority_tree_ended'
      );
    }
    expect(await ledgerKinds(app)).toEqual(['root', 'spawn']);
  });

  it('refuses a refresh in a tree whose root is revoked, and does not rotate the refresh token', async () => {
    const { root } = await buildTree(app, world, { root: {} });
    await setRevoked(root);

    expectRefusal(
      await post(app, AGENT, refreshForm(root)),
      400,
      'invalid_grant'
    );

    expect(await recordedReason(app)).toBe('authority_tree_ended');
    expect(await refreshRowOf(app, root)).toMatchObject({ revoked: false });
    expect(await ledgerKinds(app)).toEqual(['root']);

    await setRevoked(root, null);
    await tokensOf(app, AGENT, refreshForm(root));
    expect(await ledgerKinds(app)).toEqual(['refresh', 'root']);
  });

  it('refuses every mint in a tree the ledger does not know', async () => {
    const { root } = await buildTree(app, world, { root: {} });
    await sql('DELETE FROM agent_token_ledger');

    for (const [form, error] of [
      [exchangeForm(root), 'invalid_request'],
      [idJagForm(root), 'invalid_request'],
      [refreshForm(root), 'invalid_grant'],
    ] as const)
      expectRefusal(await post(app, AGENT, form), 400, error);

    expect(await refreshRowOf(app, root)).toMatchObject({ revoked: false });
    expect(await ledgerKinds(app)).toEqual([]);
  });

  /**
   * What `requests` are answered that are made while another transaction holds
   * the row of `token`. Once all of them wait for a lock, it marks the row
   * revoked when `revoke` says so, and commits.
   */
  async function whileHeld(
    { claims }: BuiltToken,
    requests: readonly (() => Promise<LightMyRequestResponse>)[],
    { revoke = false }: { readonly revoke?: boolean } = {}
  ): Promise<LightMyRequestResponse[]> {
    const holder = await app.dbPool.connect();
    try {
      await holder.query('BEGIN');
      await holder.query(
        'SELECT 1 FROM agent_token_ledger WHERE jti = $1 FOR UPDATE',
        [claims['jti']]
      );
      const answers = Promise.all(requests.map((request) => request()));
      await expect
        .poll(
          async () => {
            const { rows } = await sql(
              `SELECT count(*)::int AS waiting FROM pg_stat_activity
                WHERE datname = current_database() AND wait_event_type = 'Lock'`
            );
            return rows[0]?.waiting;
          },
          { timeout: 10_000, interval: 10 }
        )
        .toBe(requests.length);
      if (revoke) {
        await holder.query(
          'UPDATE agent_token_ledger SET revoked_at = $2 WHERE jti = $1',
          [claims['jti'], Date.now()]
        );
      }
      await holder.query('COMMIT');
      return await answers;
    } finally {
      // Closed, not handed back: after a failure its transaction is open.
      holder.release(true);
    }
  }

  it('refuses an exchange that waited for the row of its subject token to be revoked', async () => {
    const { child } = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });

    const [answer] = await whileHeld(
      child,
      [() => post(app, AGENT, exchangeForm(child))],
      { revoke: true }
    );

    expectRefusal(defined(answer), 400, 'invalid_request');
    expect(await ledgerKinds(app)).toEqual(['root', 'spawn']);
  });

  it('makes one node of two exchanges at once that show the tree a new key', async () => {
    const { root, child } = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });

    // Of two tokens, so that the root's row alone makes them take turns.
    const answers = await whileHeld(
      root,
      [root, child].map(
        (subject) => () => post(app, AGENT, exchangeForm(subject), { key })
      )
    );

    expect(answers.map(({ statusCode }) => statusCode)).toEqual([200, 200]);
    const { rows } = await sql(
      `SELECT count(*)::int AS tokens, count(DISTINCT node_id)::int AS nodes
         FROM agent_token_ledger WHERE instance_jkt = $1`,
      [key.thumbprint]
    );
    expect(rows).toEqual([{ tokens: 2, nodes: 1 }]);
  });
});

describe('with AUTHORITY_TREE_ENABLED=false (#1686, real containers)', () => {
  it('writes no row for any grant', async () => {
    const server = await boot(false);
    const { app } = server;
    try {
      await resetE2eState(app);
      const tokens = await buildTree(app, await createTreeWorld(app), {
        approved: {},
        refreshed: { from: 'approved', by: 'refresh' },
        delegated: { from: 'refreshed' },
        assertion: { from: 'refreshed', by: 'id-jag' },
      });
      await tokensOf(app, AGENT, {
        grant_type: 'client_credentials',
        scope: 'read:notes',
      });

      expect(Object.keys(tokens)).toHaveLength(4);
      expect(await ledgerKinds(app)).toEqual([]);
    } finally {
      await server.close();
    }
  }, 240_000);
});
