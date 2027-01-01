import { randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import {
  AGENT_TASK_TYPE,
  type AgentRights,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  APP,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  detailsForm,
  exchangeForm,
  expectRefusal,
  ledgerKinds,
  post,
  recordedReason,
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

/**
 * WHAT A CHILD, OR A NARROWER TOKEN, MAY DO OF WHAT ITS PARENT MAY (ADR-014 §4(d)
 * and §5, #1710), end to end against a real Postgres and Redis. A person approves
 * the `authorization_details` of a lead; the lead names a part of them for a reviewer
 * in the assertion it signs, or for a narrower token of its own in the request.
 *
 * What the parser takes is `agent-task.test.ts` of `shared-validation`'s, and the
 * walks of the graph `authority-tree.agent-task-part` are in `spawn.flow.test.ts`.
 * That an exchange with the parameter is answered as before with the switch off is
 * in `authority-tree-off.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const type = AGENT_TASK_TYPE;
const NOTES = 'https://api.example.com/notes';
const TASKS = 'https://api.example.com/tasks';
const WIDGETS = 'https://git.example.com/acme/widgets';
const GEARS = 'https://git.example.com/acme/gears';
const DOCS = 'https://docs.example.com/acme';

/** Two places and two actions, which the person approves the lead for. */
const WIDE = { type, locations: [WIDGETS, GEARS], actions: ['read', 'write'] };
/** One of each. */
const ONE = { type, locations: [GEARS], actions: ['read'] };
const RIGHTS: AgentRights = {
  git: { actions: ['read', 'write'], locations: [WIDGETS, GEARS] },
  docs: { actions: ['read', 'write'], locations: [DOCS] },
};

let infra: E2eInfrastructure | undefined;
let server: BootedAuthServer | undefined;
let jwt: PemKeyPair;
let app: FastifyInstance;
let world: TreeWorld;
/** Starts a reviewer. */
let lead: TreeClient;
let reviewer: TreeClient;
let key: DpopTestKey;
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
    registeredRights: RIGHTS,
    spawnAllowlist,
  });
  lead = await agentType('lead', ['reviewer']);
  reviewer = await agentType('reviewer');
  key = await dpopTestKey();
  childKey = await dpopTestKey();
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  server = await bootAuthServer({
    ...baseEnvironment(infra, jwt),
    ...TREE_SETTINGS,
    AUTHORITY_TREE_ENABLED: 'true',
  });
  app = server.app;
}, 240_000);

afterAll(async () => {
  await server?.close();
  await infra?.teardown();
  for (const name of [...Object.keys(TREE_SETTINGS), 'AUTHORITY_TREE_ENABLED'])
    delete process.env[name];
});

beforeEach(async (context) => {
  if (infra === undefined) return context.skip();
  await resetE2eState(app);
  world = await createTreeWorld(app);
  for (const agent of [lead, reviewer])
    await registerAgentType(app, world, agent, [
      lead.id,
      reviewer.id,
      NOTES,
      TASKS,
    ]);
});

/** The two exchanges that name a part: for a child, and for a narrower token. */
const EXCHANGES = ['child', 'leaf'] as const;
type Exchange = (typeof EXCHANGES)[number];

/** The lead, approved for `details`. */
const approved = async (details: readonly object[] = [WIDE]) =>
  (await buildTree(app, world, { root: { client: lead, key, details } })).root;

/** What the server answers when `parent` starts a reviewer, or narrows its own token, naming `details`. */
async function ask(
  exchange: Exchange,
  parent: BuiltToken,
  details: unknown,
  form: Readonly<Record<string, string>> = {}
): Promise<LightMyRequestResponse> {
  if (exchange === 'leaf')
    return post(
      app,
      parent.client,
      { ...exchangeForm(parent), ...detailsForm(details), ...form },
      { key: parent.key }
    );
  const asked = await spawnForm(
    world,
    parent,
    { client: reviewer, key: childKey },
    { claims: { authorization_details: details } }
  );
  return post(app, reviewer, { ...asked, ...form }, { key: childKey });
}

/** What introspection answers the client of a token about it. */
async function introspected(
  client: TreeClient,
  access_token: string
): Promise<Record<string, unknown>> {
  const response = await post(
    app,
    client,
    { token: access_token },
    { url: '/oauth/introspect' }
  );
  expect(response.statusCode, response.body).toBe(200);
  return response.json<Record<string, unknown>>();
}

/** The `authorization_details` of a token: in the answer, the claim, the row and introspection, which all agree. */
async function detailsOf(token: BuiltToken): Promise<unknown> {
  const { authorization_details: answered } = token;
  expect(token.claims['authorization_details']).toEqual(answered);
  expect(token.row?.authorizationDetails ?? undefined).toEqual(answered);
  const inspected = await introspected(token.client, token.access_token);
  expect(inspected).toMatchObject({ active: true });
  expect(inspected['authorization_details']).toEqual(answered);
  return answered;
}

/** Hold an answer to a refusal for `reason`, which gives no token and leaves no row. */
async function expectRefused(
  response: LightMyRequestResponse,
  reason: string,
  error = 'invalid_authorization_details'
): Promise<void> {
  expectRefusal(response, 400, error);
  expect(await recordedReason(app)).toBe(reason);
  expect(await ledgerKinds(app)).toEqual(['root']);
}

const EXCEEDS = 'authorization_details_exceed_subject_token';

/** The operator registers the type of `client` for `rights`. */
async function register(
  client: TreeClient,
  rights: AgentRights
): Promise<void> {
  const { rowCount } = await app.dbPool.query(
    'UPDATE oauth_clients SET registered_rights = $2 WHERE client_id = $1',
    [client.id, JSON.stringify(rights)]
  );
  expect(rowCount).toBe(1);
}

describe('with AUTHORITY_TREE_ENABLED=true (#1710, real containers)', () => {
  it('starts a child with one of the two places and one of the two actions, and says which token caused it', async () => {
    const named = { ...ONE, purpose: 'Review the release', task: 'review' };
    const { root, child } = await buildTree(app, world, {
      root: {
        client: lead,
        key,
        details: [{ ...WIDE, purpose: 'Release', task: 'release' }],
      },
      child: {
        from: 'root',
        client: reviewer,
        key: childKey,
        details: [named],
      },
    });

    // Another purpose than its parent's, which no rule reads.
    expect(await detailsOf(child)).toEqual([
      { ...named, caused_by: root.claims['jti'] },
    ]);
    expect(child.row).toMatchObject({
      kind: 'spawn',
      parentJti: root.claims['jti'],
      // As the lead signed it.
      spawnReceipt: { authorization_details: [named] },
    });
    // The parent keeps what it had.
    expect(await detailsOf(root)).toEqual([
      { ...WIDE, purpose: 'Release', task: 'release' },
    ]);
  });

  it('narrows a token to the objects its agent names, for the one resource it is for', async () => {
    const docs = { type, locations: [DOCS], actions: ['read'] };
    const { root, leaf, child, own } = await buildTree(app, world, {
      root: { client: lead, key, details: [WIDE, docs] },
      leaf: { from: 'root', key, details: [docs], form: { resource: NOTES } },
      child: { from: 'root', client: reviewer, key: childKey, details: [WIDE] },
      own: {
        from: 'child',
        key: childKey,
        details: [ONE],
        form: { resource: TASKS },
      },
    });

    expect(await detailsOf(leaf)).toEqual([docs]);
    expect(leaf.claims['aud']).toBe(NOTES);
    expect(leaf.row).toMatchObject({ kind: 'narrow', spawnReceipt: null });
    expect(JSON.stringify(leaf.claims)).not.toContain(WIDGETS);
    // The token that caused the child, and not the one the leaf is made from.
    expect(own.row).toMatchObject({
      kind: 'narrow',
      parentJti: child.claims['jti'],
    });
    expect(await detailsOf(own)).toEqual([
      { ...ONE, caused_by: root.claims['jti'] },
    ]);
  });

  it('gives a child and a narrower token that name nothing none', async () => {
    const { child, leaf } = await buildTree(app, world, {
      root: { client: lead, key, details: [WIDE] },
      child: { from: 'root', client: reviewer, key: childKey },
      leaf: { from: 'root', key },
    });

    for (const token of [child, leaf]) {
      expect(token.claims).not.toHaveProperty('authorization_details');
      expect(token.row?.authorizationDetails).toBeNull();
      expect(token).not.toHaveProperty('authorization_details');
      const inspected = await introspected(token.client, token.access_token);
      expect(inspected).toMatchObject({ active: true });
      expect(inspected).not.toHaveProperty('authorization_details');
    }
    // And there is nothing to pass on.
    expectRefusal(
      await ask('leaf', leaf, [ONE]),
      400,
      'invalid_authorization_details'
    );
    expect(await recordedReason(app)).toBe(EXCEEDS);
  });

  describe.each(EXCHANGES)('refuses a %s', (exchange) => {
    it.each<[string, object]>([
      ['a place the token lacks', { ...ONE, locations: [GEARS, DOCS] }],
      ['an action it lacks', { ...ONE, actions: ['read', 'delete'] }],
      ['a place in another case', { ...ONE, locations: [GEARS.toUpperCase()] }],
      ['a place with a slash at its end', { ...ONE, locations: [`${GEARS}/`] }],
      [
        'a percent-encoded place',
        { ...ONE, locations: [GEARS.replace('gears', '%67ears')] },
      ],
      ['an action in another case', { ...ONE, actions: ['READ'] }],
    ])('%s', async (_what, object) => {
      await expectRefused(
        await ask(exchange, await approved(), [object]),
        EXCEEDS
      );
    });

    it('the place of one object with the action of another', async () => {
      const a = { type, locations: [WIDGETS], actions: ['read'] };
      const b = { type, locations: [GEARS], actions: ['write'] };
      await expectRefused(
        await ask(exchange, await approved([a, b]), [
          { type, locations: [WIDGETS], actions: ['write'] },
        ]),
        EXCEEDS
      );
    });

    it.each([
      ['caused_by', randomUUID()],
      ['session_ref', 'session 7'],
    ])('a %s', async (member, value) => {
      await expectRefused(
        await ask(exchange, await approved(), [{ ...ONE, [member]: value }]),
        'authorization_details_invalid'
      );
    });

    it('whatever it names of a token in no tree', async () => {
      // An ordinary app's token, which names the lead in its audience and is bound to a key.
      await app.dbPool.query(
        'UPDATE oauth_clients SET audience = $2 WHERE client_id = $1',
        [APP.id, JSON.stringify([lead.id, reviewer.id])]
      );
      const { root } = await buildTree(app, world, {
        root: { client: APP, key },
      });
      expect(root.row).toBeUndefined();

      const refused = await ask(
        exchange,
        exchange === 'leaf' ? { ...root, client: lead } : root,
        [ONE]
      );
      if (exchange === 'leaf') {
        expectRefusal(refused, 400, 'invalid_authorization_details');
        expect(await recordedReason(app)).toBe(EXCEEDS);
      } else {
        // An ordinary app starts no agent, and that is told first.
        expectRefusal(refused, 400, 'actor_unauthorized');
      }
      expect(await ledgerKinds(app)).toEqual([]);
    });
  });

  it('refuses a child a right its type is not registered for, though its parent holds it', async () => {
    await register(reviewer, { git: { actions: ['read'] } });
    const root = await approved();

    const refused = await ask('child', root, [{ ...ONE, actions: ['write'] }]);

    await expectRefused(refused, 'outside_registered_rights');
    // It is not told which one.
    expect(refused.body).not.toContain('write');
    const read = await ask('child', root, [ONE]);
    expect(read.statusCode, read.body).toBe(200);
  });

  it('leaves a right that an operator takes away on the token that has it, and gives it to no further one', async () => {
    const write = { ...ONE, actions: ['write'] };
    const { root, child } = await buildTree(app, world, {
      root: { client: lead, key, details: [WIDE] },
      child: {
        from: 'root',
        client: reviewer,
        key: childKey,
        details: [write],
      },
    });
    const before = await ledgerKinds(app);
    await register(reviewer, { git: { actions: ['read'] } });

    expect(await detailsOf(child)).toEqual([
      { ...write, caused_by: root.claims['jti'] },
    ]);
    // Its next narrower token, and its next renewal.
    // Each is read before the next is sent: the reason is the newest event's.
    for (const [exchange, subject] of [
      ['leaf', child],
      ['child', root],
    ] as const) {
      const refused = await ask(exchange, subject, [write]);
      expectRefusal(refused, 400, 'invalid_authorization_details');
      expect(await recordedReason(app)).toBe('outside_registered_rights');
    }
    expect(await ledgerKinds(app)).toEqual(before);
    // The lead's type still has it.
    const own = await ask('leaf', root, [write]);
    expect(own.statusCode, own.body).toBe(200);
  });

  it('takes the parameter beside no assertion, and has not used that one up', async () => {
    const root = await approved();
    const form = await spawnForm(
      world,
      root,
      { client: reviewer, key: childKey },
      { claims: { authorization_details: [ONE] } }
    );

    await expectRefused(
      await post(
        app,
        reviewer,
        { ...form, ...detailsForm([ONE]) },
        { key: childKey }
      ),
      'spawn_assertion_with_authorization_details',
      'invalid_request'
    );

    const child = await post(app, reviewer, form, { key: childKey });
    expect(child.statusCode, child.body).toBe(200);
    const { access_token } = child.json<{ access_token: string }>();
    expect(decodeJwtClaims(access_token)['authorization_details']).toEqual([
      { ...ONE, caused_by: root.claims['jti'] },
    ]);
  });

  it('asks the row of the token, whatever became of it since', async () => {
    const root = await approved();
    await app.dbPool.query(
      'UPDATE agent_token_ledger SET authorization_details = $2 WHERE jti = $1',
      [root.claims['jti'], JSON.stringify([ONE])]
    );
    expect(root.claims['authorization_details']).toEqual([WIDE]);

    await expectRefused(
      await ask('child', root, [{ ...ONE, actions: ['write'] }]),
      EXCEEDS
    );
    const child = await ask('child', root, [ONE]);
    expect(child.statusCode, child.body).toBe(200);
  });
});
