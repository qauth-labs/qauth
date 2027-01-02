import { createHash } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  APP,
  approve,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  denylistIsDown,
  ends,
  expectRefusal,
  post,
  recordedReason,
  refreshForm,
  refreshRowOf,
  registerAgentType,
  standing,
  type Tokens,
  tokensOf,
  TREE_SETTINGS,
  type TreeClient,
  type TreeStep,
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
import { createAgentDenylistRepairJob } from './jobs/agent-denylist-repair';

/**
 * A ROOT THAT LOST THE ANSWER OF ITS REFRESH SENDS THE SAME REFRESH TOKEN AGAIN
 * (ADR-015 Decision 2, #1729), end to end against a real Postgres and Redis: within
 * a minute and under the same key it gets a new pair, the pair that nobody used is
 * dead, and the tree goes on. Every other second use ends the tree as a replay.
 *
 * Each condition by itself is in `helpers/refresh-repeat.test.ts`, each answer of the
 * endpoint in `routes/oauth/token.test.ts`, and the locks in the database library's
 * `refresh-repeat.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const NOTES = 'https://api.example.com/notes';
/** How often the race is run. */
const RUNS = 50;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** An agent type that may start its own. */
let lead: TreeClient;
let key: DpopTestKey;
let otherKey: DpopTestKey;
let childKey: DpopTestKey;

beforeAll(async () => {
  lead = {
    id: 'lead',
    redirectUri: 'https://lead.example.com/callback',
    scopes: ['openid', 'read:notes'],
    assertionKey: await clientAssertionKey(),
    spawnAllowlist: ['lead'],
  };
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
function boot(on: boolean): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...TREE_SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });
}

/** A person, and the agent type that they approve. */
async function createWorld(app: FastifyInstance): Promise<TreeWorld> {
  await resetE2eState(app);
  const world = await createTreeWorld(app);
  await registerAgentType(app, world, lead, [lead.id, NOTES]);
  return world;
}

/** How many refresh tokens of any tree are live. */
async function liveRefreshTokens(app: FastifyInstance): Promise<number> {
  const { rows } = await app.dbPool.query<{ count: number }>(
    'SELECT count(*)::int AS count FROM refresh_tokens WHERE tree_id IS NOT NULL AND NOT revoked'
  );
  return defined(rows[0]).count;
}

describe('with AUTHORITY_TREE_ENABLED=true (#1729, real containers)', () => {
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
    world = await createWorld(app);
  });

  /** The refresh of `from` under the key of the root. Two of one token are a refresh and its repeat. */
  const refreshOf = (from: string): TreeStep => ({ from, by: 'refresh', key });
  /** The root of every tree here. A function: `beforeAll` makes the agent type and the keys. */
  const root = (): TreeStep => ({ client: lead, key });

  /** What the server answers the refresh token of `tokens`, sent once more. */
  const sendAgain = (
    tokens: Tokens,
    {
      under = key,
      form = {},
    }: { under?: DpopTestKey; form?: Record<string, string> } = {}
  ) => post(app, lead, { ...refreshForm(tokens), ...form }, { key: under });

  /** Let `seconds` go by since the refresh token of `tokens` was rotated. */
  async function letPass(tokens: Tokens, seconds: number): Promise<void> {
    const { rowCount } = await app.dbPool.query(
      `UPDATE refresh_tokens SET revoked_at = revoked_at - $2
        WHERE token_hash = $1 AND revoked`,
      [
        createHash('sha256')
          .update(defined(tokens.refresh_token))
          .digest('hex'),
        seconds * 1000,
      ]
    );
    expect(rowCount).toBe(1);
  }

  /** Hold `answer` to the refusal of a replay that ended the whole tree of `tree`. */
  async function expectTreeEnded(
    answer: Awaited<ReturnType<typeof sendAgain>>,
    tree: Readonly<Record<string, BuiltToken>>
  ): Promise<void> {
    expectRefusal(answer, 400, 'invalid_grant');
    expect(await recordedReason(app)).toBe('refresh_replay');
    expect((await standing(app, tree)).active).toEqual([]);
    expect(await liveRefreshTokens(app)).toBe(0);
    expect(await ends(app)).toMatchObject([
      { whole_tree: true, ended_by: 'system', reason: 'replay_detected' },
    ]);
  }

  it('gives a pair that works, leaves the lost one dead, and the tree with its children alive', async () => {
    const tree = await buildTree(app, world, {
      root: root(),
      child: { from: 'root', key: childKey },
      lost: refreshOf('root'),
      again: refreshOf('root'),
    });

    expect(await standing(app, tree)).toEqual({
      active: ['root', 'child', 'again'],
      denied: ['lost'],
    });
    expect(tree.again.row).toMatchObject({
      kind: 'refresh',
      nodeId: tree.root.row?.nodeId,
      instanceJkt: key.thumbprint,
      revokedAt: null,
    });
    expect(
      await app.repositories.agentTokenLedger.findByJti(
        world.realm.id,
        String(tree.lost.claims['jti'])
      )
    ).toMatchObject({
      revokedBy: 'system',
      revokeReason: 'refresh_repeated',
    });
    expect(await ends(app)).toEqual([]);
    const { rows } = await app.dbPool.query<{
      data: unknown;
      subject_id: string;
    }>(
      `SELECT data, subject_id FROM events
        WHERE type = 'urn:qauth:event:token.refresh_repeated:v1-rc.0'`
    );
    expect(rows).toEqual([
      {
        subject_id: world.userId,
        data: {
          refreshFamilyId: expect.stringMatching(/^[0-9a-f-]{36}$/),
          secondsSinceRotation: expect.any(Number),
        },
      },
    ]);

    // Nothing is made from the lost access token, and everything from the new one.
    expectRefusal(
      await post(
        app,
        lead,
        {
          grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
          subject_token: tree.lost.access_token,
          subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        },
        { key }
      ),
      400,
      'invalid_request'
    );
    await tokensOf(app, lead, refreshForm(tree.again), { key });
    expect(await ends(app)).toEqual([]);
  });

  it('takes a second repeat, and counts the minute from the first rotation', async () => {
    const tree = await buildTree(app, world, {
      root: root(),
      lost: refreshOf('root'),
    });

    await letPass(tree.root, 30);
    const once = await tokensOf(app, lead, refreshForm(tree.root), { key });
    await letPass(tree.root, 15);
    const twice = await tokensOf(app, lead, refreshForm(tree.root), { key });

    expect(await refreshRowOf(app, once)).toMatchObject({ revoked: true });
    expect(await refreshRowOf(app, twice)).toMatchObject({ revoked: false });
    expect(await liveRefreshTokens(app)).toBe(1);
    expect(await ends(app)).toEqual([]);

    await letPass(tree.root, 16);
    await expectTreeEnded(await sendAgain(tree.root), tree);
  });

  /** What makes a second use of the root's refresh token a replay, each in a tree with a child. */
  const REPLAYS: readonly (readonly [
    how: string,
    shape: () => Readonly<Record<string, TreeStep>>,
    repeat: (tree: Readonly<Record<string, BuiltToken>>) => Promise<unknown>,
  ])[] = [
    [
      'is under another key',
      () => ({ lost: refreshOf('root') }),
      (tree) => sendAgain(defined(tree['root']), { under: otherKey }),
    ],
    [
      'comes after 61 seconds',
      () => ({ lost: refreshOf('root') }),
      async (tree) => {
        await letPass(defined(tree['root']), 61);
        return sendAgain(defined(tree['root']));
      },
    ],
    [
      'comes after the new refresh token was used',
      () => ({ next: refreshOf('root'), nextButOne: refreshOf('next') }),
      (tree) => sendAgain(defined(tree['root'])),
    ],
    [
      'comes after the new access token started a child',
      () => ({
        next: refreshOf('root'),
        started: { from: 'next', key: otherKey },
      }),
      (tree) => sendAgain(defined(tree['root'])),
    ],
    [
      'comes after the new access token was narrowed to a leaf',
      () => ({ next: refreshOf('root'), leaf: { from: 'next', key } }),
      (tree) => sendAgain(defined(tree['root'])),
    ],
    [
      'is of the token before the last, though the last was repeated',
      () => ({
        next: refreshOf('root'),
        lost: refreshOf('next'),
        again: refreshOf('next'),
      }),
      (tree) => sendAgain(defined(tree['root'])),
    ],
    [
      'is of the refresh token of the lost answer',
      () => ({ lost: refreshOf('root'), again: refreshOf('root') }),
      (tree) => sendAgain(defined(tree['lost'])),
    ],
  ];

  it.each(REPLAYS)(
    'ends the tree as a replay when it %s',
    async (_how, shape, repeat) => {
      const tree = await buildTree<string>(app, world, {
        root: root(),
        child: { from: 'root', key: childKey },
        ...shape(),
      });
      expect(await ends(app)).toEqual([]);

      await expectTreeEnded(
        (await repeat(tree)) as Awaited<ReturnType<typeof sendAgain>>,
        tree
      );
    }
  );

  it('leaves the tree alive with one live refresh token when one is sent three times at once', async () => {
    let { root: current }: { root: Tokens } = await buildTree(app, world, {
      root: root(),
    });

    for (let run = 0; run < RUNS; run++) {
      const sent = current;
      const answers = await Promise.all([1, 2, 3].map(() => sendAgain(sent)));

      // A deadlock would be a 500, and a replay a 400.
      const given: Tokens[] = [];
      for (const answer of answers) {
        expect(answer.statusCode, `run ${run}: ${answer.body}`).toBe(200);
        given.push(answer.json<Tokens>());
      }
      expect(await liveRefreshTokens(app), `run ${run}`).toBe(1);
      const live: Tokens[] = [];
      for (const tokens of given)
        if (!(await refreshRowOf(app, tokens)).revoked) live.push(tokens);
      expect(live, `run ${run}`).toHaveLength(1);
      current = defined(live[0]);
    }

    expect(await ends(app)).toEqual([]);
    await tokensOf(app, lead, refreshForm(current), { key });
  }, 300_000);

  it('gives no more scope than the first refresh left, and ends nothing for asking', async () => {
    const tree = await buildTree(app, world, {
      root: root(),
      lost: { ...refreshOf('root'), form: { scope: 'read:notes' } },
    });

    expectRefusal(
      await sendAgain(tree.root, { form: { scope: 'openid read:notes' } }),
      400,
      'invalid_scope'
    );

    expect((await standing(app, tree)).active).toEqual(['root', 'lost']);
    expect(await sendAgain(tree.root).then((answer) => answer.json())).toEqual(
      expect.objectContaining({ scope: 'read:notes' })
    );
    expect(await ends(app)).toEqual([]);
  });

  it('is invalid_grant once the person has withdrawn their consent', async () => {
    const tree = await buildTree(app, world, {
      root: root(),
      lost: refreshOf('root'),
    });
    const { rows } = await app.dbPool.query<{
      id: string;
      oauth_client_id: string;
    }>(
      'SELECT id, oauth_client_id FROM oauth_consents WHERE user_id = $1 AND revoked_at IS NULL',
      [world.userId]
    );
    const consent = defined(rows[0]);
    // As `revokeConsentForUser` does it.
    await app.db.transaction(async (tx) => {
      await app.repositories.oauthConsents.revoke(
        world.realm.id,
        consent.id,
        tx
      );
      await app.repositories.refreshTokens.revokeAllForUserAndClient(
        world.userId,
        consent.oauth_client_id,
        'consent_revoked',
        tx
      );
    });

    expectRefusal(await sendAgain(tree.root), 400, 'invalid_grant');

    expect(await recordedReason(app)).toBe('refresh_replay');
    expect((await standing(app, tree)).active).toEqual([]);
    expect(await ends(app)).toMatchObject([{ reason: 'consent_revoked' }]);
  });

  it('is invalid_grant for a disabled account, whose tree ends as at any refresh', async () => {
    const tree = await buildTree(app, world, {
      root: root(),
      lost: refreshOf('root'),
    });
    await app.dbPool.query('UPDATE users SET enabled = false WHERE id = $1', [
      world.userId,
    ]);

    expectRefusal(await sendAgain(tree.root), 400, 'invalid_grant');

    expect(await recordedReason(app)).toBe('user_disabled');
    expect(await liveRefreshTokens(app)).toBe(0);
    expect(await ends(app)).toMatchObject([{ reason: 'user_disabled' }]);
  });

  it('ends the family of an ordinary client that sends one again, as before', async () => {
    const first = await approve(app, world, APP, { key });
    const second = await tokensOf(app, APP, refreshForm(first), { key });

    expectRefusal(
      await post(app, APP, refreshForm(first), { key }),
      400,
      'invalid_grant'
    );

    expect(await recordedReason(app)).toBe('refresh_replay');
    expect(await refreshRowOf(app, second)).toMatchObject({
      tree_id: null,
      revoked: true,
      revoked_reason: 'replay_detected',
    });
  });

  it('answers with a pair while Redis takes no entry of the denylist, and the job puts the lost token there', async () => {
    const before = await buildTree(app, world, {
      root: root(),
      lost: refreshOf('root'),
    });
    const redisIsBack = denylistIsDown(app);

    const again = await tokensOf(app, lead, refreshForm(before.root), { key });

    expect(await refreshRowOf(app, again)).toMatchObject({ revoked: false });
    // The ledger has it revoked from the commit on.
    expect(await standing(app, before)).toEqual({
      active: ['root'],
      denied: [],
    });

    redisIsBack();
    await createAgentDenylistRepairJob(app).run({
      signal: new AbortController().signal,
      now: () => Date.now(),
      log: app.log,
    });

    expect((await standing(app, before)).denied).toEqual(['lost']);
  });
});

describe('with AUTHORITY_TREE_ENABLED turned off again (#1729, real containers)', () => {
  it('ends the family of a tree for a repeat, as before', async () => {
    const on = await boot(true);
    let tree: Record<'root' | 'lost', BuiltToken>;
    try {
      const world = await createWorld(on.app);
      tree = await buildTree(on.app, world, {
        root: { client: lead, key },
        lost: { from: 'root', by: 'refresh', key },
      });
    } finally {
      await on.close();
    }

    const off = await boot(false);
    try {
      expectRefusal(
        await post(off.app, lead, refreshForm(tree.root), { key }),
        400,
        'invalid_grant'
      );

      expect(await recordedReason(off.app)).toBe('refresh_replay');
      expect(await refreshRowOf(off.app, tree.lost)).toMatchObject({
        revoked: true,
        revoked_reason: 'replay_detected',
      });
      expect(await ends(off.app)).toMatchObject([
        { whole_tree: true, reason: 'replay_detected' },
      ]);
    } finally {
      await off.close();
    }
  }, 240_000);
});
