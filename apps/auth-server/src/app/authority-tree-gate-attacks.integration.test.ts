import { setTimeout as sleep } from 'node:timers/promises';

import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  AIDE,
  API,
  askApproval,
  askAsNode,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  ends,
  exchangeForm,
  expectRefusal,
  ledgerKinds,
  ownerCall,
  post,
  recordedReason,
  refreshForm,
  registerAgentType,
  spawnForm,
  standing,
  type Tokens,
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
  decodeJwtClaims,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  readInteractionStep,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE GATES, THE LEDGER AND THE END OF A TREE, AS AN AGENT THAT WANTS MORE TRIES THEM
 * (ADR-014 §2 to §6, ADR-015 Decisions 1 to 3, #1787), end to end against a real
 * Postgres and Redis: an agent that gets a third one started which its own starter may
 * not, a statement used with the token of a neighbour, a root that changes its key, a
 * start at the moment the person ends the agent, and a tree that waits for the switch.
 *
 * The suites of the parts hold the rest: the assertion and its limits
 * (`spawn-assertion`), the rights (`agent-task-part`), the repeated refresh
 * (`authority-tree-repeated-refresh`), what ends a tree (`authority-tree-revocation`,
 * `authority-tree-client-end`), and who may (`authority-tree-node-revocation`,
 * `account-agent-sessions`). What a root is worth to a thief is in
 * `authority-tree-root-attacks`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const CONSENT = stepUrn('consent');
/** How often the race is run. */
const RUNS = 50;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** Starts its own type and `reviewer`. */
let lead: TreeClient;
/** Starts `tester`. */
let reviewer: TreeClient;
/** In the `aud` of a lead, and not on its list. */
let tester: TreeClient;
let key: DpopTestKey;
let otherKey: DpopTestKey;
let childKey: DpopTestKey;

beforeAll(async () => {
  const agentType = async (
    id: string,
    spawnAllowlist: readonly string[] = []
  ): Promise<TreeClient> => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    scopes: ['openid', 'read:notes'],
    assertionKey: await clientAssertionKey(),
    spawnAllowlist,
  });
  lead = await agentType('lead', ['lead', 'reviewer']);
  reviewer = await agentType('reviewer', ['tester']);
  tester = await agentType('tester');
  [key, otherKey, childKey] = [
    await dpopTestKey(),
    await dpopTestKey(),
    await dpopTestKey(),
  ];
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
const boot = (on: boolean): Promise<BootedAuthServer> =>
  bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...TREE_SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });

/** The person and the three agent types, in an emptied database. */
async function reset(app: FastifyInstance): Promise<TreeWorld> {
  await resetE2eState(app);
  const world = await createTreeWorld(app);
  for (const type of [lead, reviewer, tester])
    await registerAgentType(app, world, type, [
      lead.id,
      reviewer.id,
      tester.id,
      API,
    ]);
  return world;
}

const jtiOf = ({ claims }: BuiltToken) => String(claims['jti']);

describe('with AUTHORITY_TREE_ENABLED=true (#1787, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    world = await reset(app);
  });

  it('starts nobody two levels down whom the consent step did not name as an agent, though the aud of the root names them', async () => {
    const asked = await askApproval(app, world, lead);
    const { params } = await readInteractionStep(
      app,
      asked.interaction().interactionId
    );
    expect(params[CONSENT]).toMatchObject({
      audience: expect.arrayContaining([tester.id]),
      agent: {
        tree: {
          agents: [
            { client_id: lead.id, name: lead.id },
            { client_id: reviewer.id, name: reviewer.id },
          ],
        },
      },
    });

    const { root, child } = await buildTree(app, world, {
      root: { client: lead, key },
      child: { from: 'root', client: reviewer, key: childKey },
    });
    expect(root.claims['aud']).toContain(tester.id);
    // A reviewer may start a tester, but not for a lead.
    expect([child.claims['aud']].flat().sort()).toEqual(
      [API, reviewer.id].sort()
    );

    const under = { client: reviewer, key: otherKey };
    expectRefusal(
      await post(
        app,
        reviewer,
        { ...(await spawnForm(world, root, under)), audience: tester.id },
        { key: otherKey }
      ),
      400,
      'invalid_target'
    );
    expect(await recordedReason(app)).toBe('audience_outside_spawn_allowlist');
    expectRefusal(
      await post(
        app,
        tester,
        await spawnForm(world, child, { client: tester, key: otherKey }),
        { key: otherKey }
      ),
      400,
      'invalid_request'
    );
    expect(await recordedReason(app)).toBe('subject_token_audience_mismatch');
    expect(await ledgerKinds(app)).toEqual(['root', 'spawn']);
  });

  it('starts nobody by a statement for another token: that of a neighbour, or an earlier one of the same agent', async () => {
    const { root, refreshed, one, two } = await buildTree(app, world, {
      root: { client: lead, key },
      refreshed: { from: 'root', by: 'refresh', key },
      one: { from: 'refreshed', key: otherKey },
      two: { from: 'refreshed', key: await dpopTestKey() },
    });
    const child = { client: reviewer, key: childKey };
    const before = await ledgerKinds(app);

    for (const [signedBy, usedWith, reason] of [
      [one, two, 'spawn_assertion_key_mismatch'],
      [root, refreshed, 'spawn_assertion_ath'],
    ] as const) {
      const form = await spawnForm(world, signedBy, child);
      expectRefusal(
        await post(
          app,
          reviewer,
          { ...form, ...exchangeForm(usedWith) },
          { key: childKey }
        ),
        400,
        'invalid_request'
      );
      expect(await recordedReason(app)).toBe(reason);
    }
    expect(await ledgerKinds(app)).toEqual(before);
  });

  it('ends a root that proved another key at a refresh as the one agent it is, with what it started under each', async () => {
    const tree = await buildTree(app, world, {
      root: { client: lead, key },
      first: { from: 'root', key: childKey },
      moved: { from: 'root', by: 'refresh', key: otherKey },
      second: { from: 'moved', client: reviewer, key: await dpopTestKey() },
    });
    expect(tree.moved.row).toMatchObject({
      nodeId: tree.root.row?.nodeId,
      instanceJkt: otherKey.thumbprint,
    });

    const ended = await askAsNode(
      app,
      tree.moved,
      `/agent/v1-rc.0/tokens/${jtiOf(tree.root)}/revoke`
    );
    expect(ended.statusCode, ended.body).toBe(200);

    expect((await standing(app, tree)).active).toEqual([]);
    for (const under of [key, otherKey])
      expectRefusal(
        await post(app, lead, refreshForm(tree.moved), { key: under }),
        400,
        'invalid_grant'
      );
    expect(await ends(app)).toMatchObject([{ whole_tree: true }]);
  });

  it('leaves no agent alive that another starts by its statement while the person ends that one', async () => {
    const { root } = await buildTree(app, world, {
      root: { client: lead, key },
    });
    const started: Tokens[] = [];

    for (let run = 0; run < RUNS; run++) {
      const parentKey = await dpopTestKey();
      const startedKey = await dpopTestKey();
      const tokens = await tokensOf(
        app,
        lead,
        await spawnForm(world, root, { client: lead, key: parentKey }),
        { key: parentKey }
      );
      const claims = decodeJwtClaims(tokens.access_token);
      const start = await spawnForm(
        world,
        { ...tokens, client: lead, key: parentKey, claims, row: undefined },
        { client: reviewer, key: startedKey }
      );
      const end = await ownerCall(
        app,
        world,
        'POST',
        `/agent-tokens/${String(claims['jti'])}/revoke`
      );

      // The one or the other a few milliseconds ahead.
      const ahead = (run % 11) - 5;
      const [ended, answer] = await Promise.all([
        sleep(Math.max(0, ahead)).then(end),
        sleep(Math.max(0, -ahead)).then(() =>
          post(app, reviewer, start, { key: startedKey })
        ),
      ]);

      expect(ended.statusCode, ended.body).toBe(200);
      if (answer.statusCode === 200) started.push(answer.json<Tokens>());
      else expectRefusal(answer, 400, 'invalid_request');
    }

    for (const { access_token: token } of started) {
      const response = await post(
        app,
        reviewer,
        { token },
        { url: '/oauth/introspect' }
      );
      expect(response.body).toBe('{"active":false}');
    }
    const { rows } = await app.dbPool.query<{ depth: number }>(
      'SELECT depth FROM agent_token_ledger WHERE revoked_at IS NULL'
    );
    expect(rows).toEqual([{ depth: 0 }]);
    expect(await ends(app)).toHaveLength(RUNS);
  }, 180_000);
});

describe('when AUTHORITY_TREE_ENABLED is turned off and on again (#1787, real containers)', () => {
  /** What `use` gives, on a server of its own. */
  async function during<T>(
    on: boolean,
    use: (app: FastifyInstance) => Promise<T>
  ): Promise<T> {
    const server = await boot(on);
    try {
      return await use(server.app);
    } finally {
      await server.close();
    }
  }

  it('brings back no agent of a tree that ended meanwhile, and goes on with one that nobody refreshed', async () => {
    const before = await during(true, async (app) => {
      const world = await reset(app);
      const tree = await buildTree(app, world, {
        refreshed: { client: AGENT },
        ofRefreshed: { from: 'refreshed' },
        withdrawn: { client: lead, key },
        ofWithdrawn: { from: 'withdrawn', key: childKey },
        idle: { client: AIDE },
        ofIdle: { from: 'idle', client: AGENT },
      });
      expect((await standing(app, tree)).active).toEqual(Object.keys(tree));
      return { world, tree };
    });
    const { world, tree } = before;

    await during(false, async (app) => {
      expectRefusal(
        await post(app, AGENT, refreshForm(tree.refreshed)),
        400,
        'invalid_grant'
      );

      const { rows } = await app.dbPool.query<{ id: string }>(
        `SELECT c.id FROM oauth_consents c
           JOIN oauth_clients o ON o.id = c.oauth_client_id
          WHERE o.client_id = $1 AND c.revoked_at IS NULL`,
        [lead.id]
      );
      const withdraw = await ownerCall(
        app,
        world,
        'DELETE',
        `/consents/${defined(rows[0]).id}`
      );
      expect((await withdraw()).statusCode).toBe(204);

      // Nothing is made of a token of a tree, also of one that goes on later.
      expectRefusal(
        await post(app, AGENT, exchangeForm(tree.ofRefreshed)),
        400,
        'invalid_request'
      );
      expectRefusal(
        await post(app, AGENT, exchangeForm(tree.ofIdle)),
        400,
        'invalid_request'
      );
      expect(await recordedReason(app)).toBe(
        'subject_token_authority_tree_off'
      );
    });

    await during(true, async (app) => {
      expect((await standing(app, tree)).active).toEqual(['idle', 'ofIdle']);
      expect(await ends(app)).toMatchObject([
        { whole_tree: true, reason: 'authority_tree_off' },
        { whole_tree: true, reason: 'consent_revoked' },
      ]);
      expectRefusal(
        await post(app, AGENT, exchangeForm(tree.ofRefreshed)),
        400,
        'invalid_request'
      );
      expectRefusal(
        await post(app, lead, exchangeForm(tree.ofWithdrawn), {
          key: childKey,
        }),
        400,
        'invalid_request'
      );
      expectRefusal(
        await post(app, AGENT, refreshForm(tree.refreshed)),
        400,
        'invalid_grant'
      );
      expectRefusal(
        await post(app, lead, refreshForm(tree.withdrawn), { key }),
        400,
        'invalid_grant'
      );

      // ADR-014's Decision ends a tree at its next refresh, and this one had none.
      const goesOn = await tokensOf(app, AIDE, refreshForm(tree.idle));
      expect(decodeJwtClaims(goesOn.access_token)['tree_id']).toBe(
        tree.idle.claims['tree_id']
      );
    });
  }, 240_000);
});
