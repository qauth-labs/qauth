import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { exportJWK } from 'jose';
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
  APP,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  denylistIsDown,
  exchangeForm,
  expectRefusal,
  ledgerKinds,
  post,
  registerAgentType,
  spawnForm,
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
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import type { SpawnAssertionParts } from '../testing/spawn-assertion';

/**
 * HOW AN AGENT STARTS ANOTHER (ADR-014 §4, GATE 3d, #1694), end to end against a
 * real Postgres and Redis. An agent signs a spawn assertion with the key its token
 * is bound to, and the agent it names gets a token of the same tree under a key of
 * its own. Without the assertion a token never moves to another key.
 *
 * Every check of the assertion is `spawn-assertion.test.ts` of `server-dpop`'s;
 * here each is refused by the token endpoint, which writes one event and no row.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

type Form = Readonly<Record<string, string>>;

const NOTES = 'https://api.example.com/notes';
const TASKS = 'https://api.example.com/tasks';
const SCOPES = ['openid', 'read:notes', 'write:notes'];

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** Starts its own type and `reviewer`. */
let lead: TreeClient;
/** Starts nobody. */
let reviewer: TreeClient;
/** In the `aud` of a lead, and not on its list. */
let tester: TreeClient;
let key: DpopTestKey;
let childKey: DpopTestKey;
let otherKey: DpopTestKey;

beforeAll(async () => {
  const agentType = async (
    id: string,
    spawnAllowlist: readonly string[] = []
  ): Promise<TreeClient> => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    scopes: SCOPES,
    assertionKey: await clientAssertionKey(),
    spawnAllowlist,
  });
  lead = await agentType('lead', ['lead', 'reviewer']);
  reviewer = await agentType('reviewer');
  tester = await agentType('tester');
  [key, childKey, otherKey] = await Promise.all([
    dpopTestKey(),
    dpopTestKey(),
    dpopTestKey(),
  ]);
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [
    ...Object.keys(TREE_SETTINGS),
    'AUTHORITY_TREE_ENABLED',
    'AGENT_TREE_MAX_LIVE_NODES',
  ])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

afterEach(() => {
  vi.restoreAllMocks();
});

const boot = (settings: Form): Promise<BootedAuthServer> =>
  bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...TREE_SETTINGS,
    ...settings,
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
      NOTES,
      TASKS,
    ]);
  return world;
}

/** Why the server refused each token request so far, but for the nonce each first asks for. */
async function recordedReasons(app: FastifyInstance): Promise<unknown[]> {
  const { rows } = await app.dbPool.query<{ reason: string }>(
    `SELECT data->>'reason' AS reason FROM events
      WHERE type = 'urn:qauth:event:token.request_failed:v1-rc.0'
        AND data->>'error' <> 'use_dpop_nonce' ORDER BY seq`
  );
  return rows.map(({ reason }) => reason);
}

/** Change the row of a token in the ledger. */
async function changeRow(
  app: FastifyInstance,
  { claims }: BuiltToken,
  column: 'revoked_at' | 'expires_at',
  value: number | null
): Promise<void> {
  const { rowCount } = await app.dbPool.query(
    `UPDATE agent_token_ledger SET ${column} = $2 WHERE jti = $1`,
    [claims['jti'], value]
  );
  expect(rowCount).toBe(1);
}

describe('with AUTHORITY_TREE_ENABLED=true (#1694, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot({ AUTHORITY_TREE_ENABLED: 'true' });
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    world = await reset(app);
  });

  const rootOf = async (client = lead): Promise<BuiltToken> =>
    (await buildTree(app, world, { root: { client, key } })).root;

  /** What the server answers when `parent` starts `client`, under {@link childKey} unless it says otherwise. */
  async function spawn(
    parent: BuiltToken,
    client: TreeClient,
    {
      under = childKey,
      parts,
      form,
    }: {
      readonly under?: DpopTestKey;
      readonly parts?: SpawnAssertionParts;
      readonly form?: Form;
    } = {}
  ): Promise<LightMyRequestResponse> {
    return post(
      app,
      client,
      {
        ...(await spawnForm(world, parent, { client, key: under }, parts)),
        ...form,
      },
      { key: under }
    );
  }

  /** The claims of the token an answer gives. */
  const granted = (response: LightMyRequestResponse) => {
    expect(response.statusCode, response.body).toBe(200);
    return decodeJwtClaims(
      response.json<{ access_token: string }>().access_token
    );
  };

  it('starts a reviewer under a new key, in the tree of the lead and one deeper, and keeps what the lead signed', async () => {
    const { root, child } = await buildTree(app, world, {
      root: { client: lead, key },
      child: { from: 'root', client: reviewer, key: childKey },
    });

    expect(child.token_type).toBe('DPoP');
    expect(child).not.toHaveProperty('refresh_token');
    expect(child.claims).toMatchObject({
      sub: root.claims['sub'],
      client_id: reviewer.id,
      cnf: { jkt: childKey.thumbprint },
      tree_id: root.claims['tree_id'],
      scope: root.claims['scope'],
    });
    expect(Number(child.claims['exp'])).toBeLessThanOrEqual(
      Number(root.claims['exp'])
    );
    expect(child.row).toMatchObject({
      kind: 'spawn',
      depth: 1,
      clientId: reviewer.id,
      instanceJkt: childKey.thumbprint,
      parentJti: root.claims['jti'],
      parentNodeId: root.row?.nodeId,
      spawnReceipt: {
        iss: lead.id,
        sub: reviewer.id,
        aud: world.realm.issuer,
        cnf: { jkt: childKey.thumbprint },
        scope: root.claims['scope'],
      },
    });
    expect(Object.keys(defined(child.row?.spawnReceipt ?? undefined)).sort())
      // No signed text, and no claim beside these.
      .toEqual(
        ['ath', 'aud', 'cnf', 'exp', 'iat', 'iss', 'jti', 'scope', 'sub'].sort()
      );
    expect(JSON.stringify(child.row)).not.toContain('eyJ');
    expect(root.row?.spawnReceipt).toBeNull();
  });

  it('moves no token to another key without an assertion', async () => {
    const root = await rootOf();

    const forms: readonly Form[] = [{}, { spawn_assertion: '' }];
    for (const form of forms)
      expectRefusal(
        await post(
          app,
          reviewer,
          { ...exchangeForm(root), ...form },
          { key: childKey }
        ),
        400,
        'invalid_request'
      );

    expect(await recordedReasons(app)).toEqual([
      'subject_token_key_mismatch',
      'subject_token_key_mismatch',
    ]);
    expect(await ledgerKinds(app)).toEqual(['root']);
  });

  const now = () => Math.floor(Date.now() / 1000);
  const REFUSED: readonly [
    string,
    string,
    () => SpawnAssertionParts | Promise<SpawnAssertionParts>,
  ][] = [
    ['of the type JWT', 'typ', () => ({ header: { typ: 'JWT' } })],
    [
      'under a symmetric algorithm',
      'alg',
      () => ({ header: { alg: 'HS256' } }),
    ],
    [
      'with a private jwk',
      'private_key',
      async () => ({ header: { jwk: await exportJWK(key.privateKey) } }),
    ],
    ['without a jwk', 'jwk', () => ({ header: { jwk: undefined } })],
    [
      'of another key than that of the subject token',
      'key_mismatch',
      () => ({ header: { jwk: otherKey.jwk }, signWith: otherKey }),
    ],
    ['that another key signed', 'signature', () => ({ signWith: otherKey })],
    ['of another parent', 'iss', () => ({ claims: { iss: reviewer.id } })],
    ['for another child', 'sub', () => ({ claims: { sub: tester.id } })],
    [
      'with a second aud value',
      'aud',
      () => ({ claims: { aud: [world.realm.issuer, NOTES] } }),
    ],
    ['without iat', 'lifetime', () => ({ claims: { iat: undefined } })],
    ['without exp', 'lifetime', () => ({ claims: { exp: undefined } })],
    [
      'that lives 61 seconds',
      'lifetime',
      () => ({ claims: { iat: now(), exp: now() + 61 } }),
    ],
    [
      'that is over',
      'lifetime',
      () => ({ claims: { iat: now() - 180, exp: now() - 120 } }),
    ],
    ['without jti', 'jti', () => ({ claims: { jti: undefined } })],
    [
      'with the ath of another token',
      'ath',
      () => ({ claims: { ath: otherKey.thumbprint } }),
    ],
    [
      'for another key than that of the request',
      'cnf',
      () => ({ claims: { cnf: { jkt: otherKey.thumbprint } } }),
    ],
    ['without scope', 'scope', () => ({ claims: { scope: undefined } })],
    [
      'with a claim that nothing reads',
      'claims_not_allowed',
      () => ({ claims: { may_act: { sub: tester.id } } }),
    ],
  ];
  it.each(REFUSED)(
    'refuses an assertion %s, with one event and no row',
    async (_what, reason, parts) => {
      const root = await rootOf();
      // jose signs no HS256 with this key: the header alone says so.
      const wanted = await parts();
      const assertion = await spawnForm(
        world,
        root,
        { client: reviewer, key: childKey },
        reason === 'alg' ? {} : wanted
      );
      const form =
        reason === 'alg'
          ? {
              ...assertion,
              spawn_assertion: withHeader(
                defined(assertion['spawn_assertion']),
                defined(wanted.header)
              ),
            }
          : assertion;

      const refused = await post(app, reviewer, form, { key: childKey });

      expectRefusal(refused, 400, 'invalid_request');
      expect(refused.json()).toMatchObject({
        error_description: 'spawn_assertion is not accepted',
      });
      expect(await recordedReasons(app)).toEqual([`spawn_assertion_${reason}`]);
      expect(await ledgerKinds(app)).toEqual(['root']);
    }
  );

  it('takes an assertion for a move to another key alone: not under the own key, not beside an actor token, not for an unbound token', async () => {
    const { root, unbound, ordinary } = await buildTree(app, world, {
      root: { client: lead, key },
      unbound: {},
      ordinary: { client: APP },
    });

    expectRefusal(
      await spawn(root, lead, { under: key }),
      400,
      'invalid_request'
    );
    expectRefusal(
      await spawn(root, reviewer, {
        form: {
          actor_token: ordinary.access_token,
          actor_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        },
      }),
      400,
      'invalid_request'
    );
    const { spawn_assertion } = await spawnForm(world, root, {
      client: AGENT,
      key: childKey,
    });
    expectRefusal(
      await post(
        app,
        AGENT,
        { ...exchangeForm(unbound), spawn_assertion: defined(spawn_assertion) },
        { key: childKey }
      ),
      400,
      'invalid_request'
    );

    expect(await recordedReasons(app)).toEqual([
      'spawn_assertion_under_own_key',
      'spawn_assertion_with_actor_token',
      'spawn_assertion_subject_token_unbound',
    ]);
    expect(await ledgerKinds(app)).toEqual(['root', 'root']);
  });

  it('takes an assertion once, also of four requests at once', async () => {
    const root = await rootOf();
    const form = await spawnForm(world, root, {
      client: reviewer,
      key: childKey,
    });
    const send = () => post(app, reviewer, form, { key: childKey });

    const answers = await Promise.all([send(), send(), send(), send()]);

    expect(answers.map(({ statusCode }) => statusCode).sort()).toEqual([
      200, 400, 400, 400,
    ]);
    expectRefusal(await send(), 400, 'invalid_request');
    expect(await recordedReasons(app)).toEqual(
      Array(4).fill('spawn_assertion_replayed')
    );
    expect(await ledgerKinds(app)).toEqual(['root', 'spawn']);
  });

  it('answers 503 with Retry-After while the store of used assertions is down, and takes the same one once it is back', async () => {
    const root = await rootOf();
    const form = await spawnForm(world, root, {
      client: reviewer,
      key: childKey,
    });
    const { redis } = app;
    const set = redis.set.bind(redis) as (
      ...args: unknown[]
    ) => Promise<unknown>;
    const failing = vi.spyOn(redis, 'set').mockImplementation((async (
      ...args: unknown[]
    ) => {
      if (String(args[0]).startsWith('spawn-assertion:jti:'))
        throw new Error('Connection is closed.');
      return set(...args);
    }) as never);

    const unavailable = await post(app, reviewer, form, { key: childKey });
    expectRefusal(unavailable, 503, 'temporarily_unavailable');
    expect(unavailable.headers['retry-after']).toMatch(/^[1-9][0-9]*$/);
    expect(await recordedReasons(app)).toEqual([
      'spawn_assertion_replay_store_unavailable',
    ]);
    expect(await ledgerKinds(app)).toEqual(['root']);

    failing.mockRestore();
    granted(await post(app, reviewer, form, { key: childKey }));
  });

  it('spends no assertion on a request that is refused for another reason', async () => {
    const root = await rootOf();
    const form = await spawnForm(world, root, {
      client: reviewer,
      key: childKey,
    });
    for (const [more, error] of [
      [{ scope: 'admin:notes' }, 'invalid_scope'],
      [{ audience: 'https://other.example.com' }, 'invalid_target'],
    ] as const)
      expectRefusal(
        await post(app, reviewer, { ...form, ...more }, { key: childKey }),
        400,
        error
      );

    granted(await post(app, reviewer, form, { key: childKey }));
  });

  describe('which agents a type may start', () => {
    it('starts none of a type with an empty list, its own among them, though the aud names it', async () => {
      const { own, child } = await buildTree(app, world, {
        own: { client: reviewer, key },
        root: { client: lead, key },
        child: { from: 'root', client: reviewer, key: childKey },
      });

      for (const parent of [own, child]) {
        expect(parent.claims['aud']).toContain(reviewer.id);
        expectRefusal(
          await spawn(parent, reviewer, { under: otherKey }),
          400,
          'actor_unauthorized'
        );
        // A broken assertion is told first.
        expectRefusal(
          await spawn(parent, reviewer, {
            under: otherKey,
            parts: { header: { typ: 'JWT' } },
          }),
          400,
          'invalid_request'
        );
      }

      expect(await recordedReasons(app)).toEqual([
        'agent_type_not_in_spawn_allowlist',
        'spawn_assertion_typ',
        'agent_type_not_in_spawn_allowlist',
        'spawn_assertion_typ',
      ]);
      expect(await ledgerKinds(app)).toEqual(['root', 'root', 'spawn']);
    });

    it('starts none that the list does not name now, and tells that before what the request asks for', async () => {
      const root = await rootOf();

      expectRefusal(await spawn(root, tester), 400, 'actor_unauthorized');
      expectRefusal(
        await spawn(root, tester, { form: { scope: 'admin:notes' } }),
        400,
        'actor_unauthorized'
      );

      granted(await spawn(root, reviewer));
      await app.dbPool.query(
        `UPDATE oauth_clients SET spawn_allowlist = '["lead"]' WHERE client_id = $1`,
        [lead.id]
      );
      expectRefusal(await spawn(root, reviewer), 400, 'actor_unauthorized');

      // A tree that has ended is told first.
      await changeRow(app, root, 'revoked_at', Date.now());
      expectRefusal(await spawn(root, tester), 400, 'invalid_request');
    });
  });

  it('starts a lead below a lead four levels down, and no fifth', async () => {
    const keys = await Promise.all(Array.from({ length: 5 }, dpopTestKey));
    const { four } = await buildTree(app, world, {
      root: { client: lead, key },
      one: { from: 'root', key: keys[0] },
      two: { from: 'one', key: keys[1] },
      three: { from: 'two', key: keys[2] },
      four: { from: 'three', key: keys[3] },
    });
    expect(four.row).toMatchObject({ kind: 'spawn', depth: 4 });
    // All of one type, which is one actor however deep it is (#1700).
    expect(JSON.stringify(four.claims['act'])).toBe(
      JSON.stringify({
        iss: world.realm.issuer,
        sub: lead.id,
        sub_profile: 'ai_agent',
      })
    );

    expectRefusal(
      await spawn(four, lead, { under: defined(keys[4]) }),
      400,
      'invalid_request'
    );

    expect(await recordedReasons(app)).toEqual(['spawn_too_deep']);
    expect(await ledgerKinds(app)).toHaveLength(5);
  });

  describe('a key that names a node already', () => {
    it("joins the child to its node by a second assertion, under the parent's renewed token", async () => {
      const { root, child, refreshed, renewed } = await buildTree(app, world, {
        root: { client: lead, key },
        child: { from: 'root', client: reviewer, key: childKey },
        refreshed: { from: 'root', by: 'refresh', key },
        renewed: { from: 'refreshed', client: reviewer, key: childKey },
      });

      expect(renewed.row).toMatchObject({
        kind: 'spawn',
        nodeId: child.row?.nodeId,
        depth: 1,
        parentJti: refreshed.claims['jti'],
        parentNodeId: root.row?.nodeId,
      });
      expect(renewed.row?.spawnReceipt).not.toEqual(child.row?.spawnReceipt);
    });

    it('gives it to no other type, under no other parent, and to nobody once the node is revoked or over', async () => {
      const { root, child, sibling } = await buildTree(app, world, {
        root: { client: lead, key },
        child: { from: 'root', client: reviewer, key: childKey },
        sibling: { from: 'root', key: otherKey },
      });
      const refused = async (parent: BuiltToken, client: TreeClient) =>
        expectRefusal(await spawn(parent, client), 400, 'invalid_request');

      await refused(root, lead);
      await refused(sibling, reviewer);
      await changeRow(app, child, 'revoked_at', Date.now());
      await refused(root, reviewer);
      await changeRow(app, child, 'revoked_at', null);
      await changeRow(app, child, 'expires_at', Date.now() - 1);
      await refused(root, reviewer);

      expect(await recordedReasons(app)).toEqual([
        'spawn_node_of_another_client',
        'spawn_node_of_another_parent',
        'spawn_node_revoked',
        'spawn_node_expired',
      ]);
      expect(await ledgerKinds(app)).toEqual(['root', 'spawn', 'spawn']);
    });
  });

  it('neither starts nor renews a child of a parent whose row is revoked, with an empty Redis', async () => {
    const { root } = await buildTree(app, world, {
      root: { client: lead, key },
      child: { from: 'root', client: reviewer, key: childKey },
    });
    denylistIsDown(app);
    await changeRow(app, root, 'revoked_at', Date.now());
    await app.redis.flushdb();

    for (const under of [otherKey, childKey])
      expectRefusal(
        await spawn(root, reviewer, { under }),
        400,
        'invalid_request'
      );

    expect(await recordedReasons(app)).toEqual([
      'subject_token_authority_tree_ended',
      'subject_token_authority_tree_ended',
    ]);
    expect(await ledgerKinds(app)).toEqual(['root', 'spawn']);
  });

  describe('the most a child may have', () => {
    const read = { claims: { scope: 'read:notes' } };

    it('is the scope of the assertion, which a request without one gets', async () => {
      const root = await rootOf();
      expect(root.claims['scope']).toBe(SCOPES.join(' '));

      expectRefusal(
        await spawn(root, reviewer, {
          parts: read,
          form: { scope: 'read:notes write:notes' },
        }),
        400,
        'invalid_scope'
      );
      expect(await recordedReasons(app)).toEqual([
        'scope_exceeds_spawn_assertion',
      ]);
      expect(
        granted(await spawn(root, reviewer, { parts: read }))['scope']
      ).toBe('read:notes');

      // Nor does the assertion give what the parent does not have.
      expectRefusal(
        await spawn(root, reviewer, {
          parts: { claims: { scope: 'read:notes admin:notes' } },
        }),
        400,
        'invalid_scope'
      );
    });

    it('is the resource and the audience of the assertion, when it names them', async () => {
      const root = await rootOf();
      const parts = { claims: { resource: NOTES, audience: [reviewer.id] } };

      expectRefusal(
        await spawn(root, reviewer, { parts, form: { resource: TASKS } }),
        400,
        'invalid_target'
      );
      expect(await recordedReasons(app)).toEqual([
        'audience_outside_spawn_assertion',
      ]);
      const audOf = async (form?: Form) =>
        granted(await spawn(root, reviewer, { parts, form }))['aud'];
      expect(await audOf({ resource: NOTES })).toBe(NOTES);
      expect(await audOf()).toEqual([NOTES, reviewer.id]);
    });
  });
});

describe('with AGENT_TREE_MAX_LIVE_NODES=3 (#1694, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot({
      AUTHORITY_TREE_ENABLED: 'true',
      AGENT_TREE_MAX_LIVE_NODES: '3',
    });
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  it('starts no fourth node of a tree, renews those it has, and starts one again once another has ended', async () => {
    const world = await reset(app);
    const { root, child } = await buildTree(app, world, {
      root: { client: lead, key },
      child: { from: 'root', client: reviewer, key: childKey },
      second: { from: 'root', key: otherKey },
    });
    const fourthKey = await dpopTestKey();
    const start = async (under: DpopTestKey) =>
      post(
        app,
        reviewer,
        await spawnForm(world, root, { client: reviewer, key: under }),
        { key: under }
      );

    expectRefusal(await start(fourthKey), 400, 'invalid_request');
    expect(await recordedReasons(app)).toEqual(['spawn_too_many_nodes']);
    expect(await ledgerKinds(app)).toEqual(['root', 'spawn', 'spawn']);

    const renewed = await start(childKey);
    expect(renewed.statusCode, renewed.body).toBe(200);

    // A node is revoked whole: both of its tokens.
    await app.dbPool.query(
      'UPDATE agent_token_ledger SET revoked_at = $2 WHERE node_id = $1',
      [child.row?.nodeId, Date.now()]
    );
    const started = await start(fourthKey);
    expect(started.statusCode, started.body).toBe(200);
  });

  it('gives the last free place of a tree to one of four that ask at once', async () => {
    const world = await reset(app);
    const { root } = await buildTree(app, world, {
      root: { client: lead, key },
      child: { from: 'root', client: reviewer, key: childKey },
    });
    const keys = await Promise.all(Array.from({ length: 4 }, dpopTestKey));

    const answers = await Promise.all(
      keys.map(async (under) =>
        post(
          app,
          reviewer,
          await spawnForm(world, root, { client: reviewer, key: under }),
          { key: under }
        )
      )
    );

    expect(answers.map(({ statusCode }) => statusCode).sort()).toEqual([
      200, 400, 400, 400,
    ]);
    expect(await ledgerKinds(app)).toEqual(['root', 'spawn', 'spawn']);
  });
});

describe('with AUTHORITY_TREE_ENABLED=false (#1694, real containers)', () => {
  it('answers a request with a spawn assertion as one without it', async () => {
    const server = await boot({ AUTHORITY_TREE_ENABLED: 'false' });
    const { app } = server;
    try {
      const world = await reset(app);
      const { root } = await buildTree(app, world, {
        root: { client: lead, key },
      });
      const without = exchangeForm(root);
      const asserted = await spawnForm(world, root, {
        client: reviewer,
        key: childKey,
      });

      const answers = [];
      for (const form of [without, asserted])
        answers.push(await post(app, reviewer, form, { key: childKey }));
      for (const answer of answers)
        expectRefusal(answer, 400, 'invalid_request');
      expect(defined(answers[1]).body).toBe(defined(answers[0]).body);
      expect(await recordedReasons(app)).toEqual([
        'subject_token_key_mismatch',
        'subject_token_key_mismatch',
      ]);

      // Nor is it read where the exchange goes through, whatever it holds.
      for (const spawn_assertion of ['', 'x', 'x'.repeat(9000)]) {
        const answer = await post(
          app,
          lead,
          { ...without, spawn_assertion },
          { key }
        );
        expect(answer.statusCode, answer.body).toBe(200);
      }
      expect(await ledgerKinds(app)).toEqual([]);
    } finally {
      await server.close();
    }
  }, 240_000);
});

/** A compact JWT with another `header`, and the signature it had. */
function withHeader(
  token: string,
  header: Readonly<Record<string, unknown>>
): string {
  const [encoded, ...rest] = token.split('.');
  const before = JSON.parse(
    Buffer.from(defined(encoded), 'base64url').toString()
  ) as object;
  return [
    Buffer.from(JSON.stringify({ ...before, ...header })).toString('base64url'),
    ...rest,
  ].join('.');
}
