import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  AGENT,
  APP,
  approve,
  buildTree,
  codeForm,
  createTreeWorld,
  ends,
  exchangeForm,
  expectRefusal,
  OWNER_EMAIL,
  ownerCall,
  post,
  refreshForm,
  refreshRowOf,
  standing,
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
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * A PERSON WHO SIGNS OUT KEEPS THEIR AGENTS (#1726; ADR-014 decision 1, ADR-015
 * Question 1), against a real Postgres and Redis. At each sign-out the person makes:
 *
 * - the tree of an agent goes on and refreshes, and an app of the same sign-in ends;
 * - an agent's refresh token in no tree ends, and so does the tree of a client whose
 *   metadata document no longer says that it is an agent;
 * - when someone else makes the call for the person, every tree ends;
 * - with the switch off, everything ends.
 *
 * The end-session endpoint ends refresh tokens only for a session that no browser
 * holds, and spares the same ones.
 *
 * That an admin's sign-out, a realm-wide one and "this wasn't me" end the trees is in
 * `authority-tree-revocation.integration.test.ts`, with every other cause, and that the
 * admin's two routes do in `admin-user-data.integration.test.ts`. Which tokens each
 * method of the repository leaves alone is in the database library's
 * `agent-tree-grant-end.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

// The metadata documents the server fetches, answered here.
const { egressGet } = vi.hoisted(() => ({ egressGet: vi.fn() }));
vi.mock('./helpers/egress-get', () => ({ egressGet }));

const documentedClient = (host: string): TreeClient => ({
  id: `https://${host}/oauth/client.json`,
  redirectUri: `https://${host}/callback`,
  scopes: ['openid'],
});
/** A client that says it is an agent only since the person allowed it, so its grant has no tree. */
const LATE_AGENT = documentedClient('late.example.com');
/** A client that was an agent when the person allowed it, and is none any more. */
const FORMER_AGENT = documentedClient('former.example.com');

/** The clients whose document says now that they are an agent. */
const declared = new Set<string>();

function serveDocuments(): void {
  egressGet.mockImplementation(async (_fastify: unknown, url: string) => ({
    status: 200,
    body: JSON.stringify({
      client_id: url,
      client_name: 'Documented client',
      redirect_uris: [new URL('/callback', url).href],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      ...(declared.has(url) ? { is_agent: true } : {}),
    }),
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
    },
  }));
}

/** The browser session the person allowed `tokens` in. */
const sessionOf = (tokens: Tokens): string =>
  String(decodeJwtClaims(defined(tokens.id_token))['sid']);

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
const boot = (on: boolean): Promise<BootedAuthServer> =>
  bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...TREE_SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });

/** A sign-out of the person: what it is, why what it ends says it ended, and its call. */
const SIGN_OUTS: readonly (readonly [
  name: string,
  reason: string,
  call: (
    sid: string
  ) => readonly [
    method: 'POST' | 'DELETE',
    path: string,
    payload?: Record<string, unknown>,
  ],
])[] = [
  [
    'ending one session',
    'session_ended',
    (sid) => ['DELETE', `/sessions/${sid}`],
  ],
  ['signing out everywhere', 'logout', () => ['POST', '/sessions/end-all']],
  [
    'signing out everywhere else',
    'logout',
    () => ['POST', '/sessions/end-all', { keepCurrent: true }],
  ],
];

type Call = ReturnType<(typeof SIGN_OUTS)[number][2]>;

/** Make the call of a sign-out, as the person unless `act` names who acts for them. */
async function signOut(
  app: FastifyInstance,
  world: TreeWorld,
  [method, path, payload]: Call,
  act?: { readonly sub: string }
): Promise<void> {
  const send = await ownerCall(app, world, method, path, { payload, act });
  const response = await send();
  expect(response.statusCode, response.body).toBe(204);
}

describe('with AUTHORITY_TREE_ENABLED=true (#1726, real containers)', () => {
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
    await resetE2eState(app);
    world = await createTreeWorld(app);
    declared.clear();
    serveDocuments();
  });

  it.each(SIGN_OUTS)(
    'leaves the tree of an agent alone and ends an app of the same sign-in: %s',
    async (_, reason, call) => {
      const tree = await buildTree(app, world, {
        root: {},
        child: { from: 'root' },
      });
      const ordinary = await approve(app, world, APP);
      const sid = sessionOf(tree.root);
      expect(sessionOf(ordinary)).toBe(sid);

      await signOut(app, world, call(sid));

      const session = await app.repositories.sessions.findById(
        world.realm.id,
        sid
      );
      expect(session?.revokedAt).not.toBeNull();
      expect(await refreshRowOf(app, ordinary)).toMatchObject({
        revoked: true,
        revoked_reason: reason,
      });
      expectRefusal(
        await post(app, APP, refreshForm(ordinary)),
        400,
        'invalid_grant'
      );
      expect(await standing(app, tree)).toEqual({
        active: ['root', 'child'],
        denied: [],
      });
      expect(await ends(app)).toEqual([]);
      // The agent goes on: it refreshes, and gives of what it got.
      const refreshed = await tokensOf(app, AGENT, refreshForm(tree.root));
      await tokensOf(app, AGENT, exchangeForm(refreshed));
      expect(decodeJwtClaims(refreshed.access_token)['tree_id']).toBe(
        tree.root.claims['tree_id']
      );
    }
  );

  it.each(SIGN_OUTS)(
    'ends an agent’s refresh token in no tree, and the tree of a client that is no agent any more: %s',
    async (_, reason, call) => {
      declared.add(FORMER_AGENT.id);
      const late = await approve(app, world, LATE_AGENT);
      const former = await approve(app, world, FORMER_AGENT);
      const treeId = decodeJwtClaims(former.access_token)['tree_id'];
      declared.clear();
      declared.add(LATE_AGENT.id);
      // The server reads a document at each request of its client.
      const lateNow = await tokensOf(app, LATE_AGENT, refreshForm(late));
      const formerNow = await tokensOf(app, FORMER_AGENT, refreshForm(former));
      const isAgentNow = async ({ id }: TreeClient) =>
        (await app.repositories.oauthClients.findByClientId(world.realm.id, id))
          ?.isAgent;
      expect(await isAgentNow(LATE_AGENT)).toBe(true);
      expect(await isAgentNow(FORMER_AGENT)).toBe(false);
      expect(await refreshRowOf(app, lateNow)).toMatchObject({
        tree_id: null,
        revoked: false,
      });
      expect(await refreshRowOf(app, formerNow)).toMatchObject({
        tree_id: treeId,
        revoked: false,
      });

      // A documented client holds no scope, so it has no ID token that names the
      // session. An app the person allows in the same browser has one.
      const ordinary = await approve(app, world, APP);
      await signOut(app, world, call(sessionOf(ordinary)));

      for (const tokens of [lateNow, formerNow])
        expect(await refreshRowOf(app, tokens)).toMatchObject({
          revoked: true,
          revoked_reason: reason,
        });
      expect(await ends(app)).toMatchObject([
        { tree_id: treeId, whole_tree: true, ended_by: 'system', reason },
      ]);
    }
  );

  it.each(SIGN_OUTS)(
    'ends every tree when someone else makes the call for the person: %s',
    async (_, reason, call) => {
      const tree = await buildTree(app, world, {
        root: {},
        child: { from: 'root' },
      });

      await signOut(app, world, call(sessionOf(tree.root)), {
        sub: 'acts-for-the-person',
      });

      expect((await standing(app, tree)).active).toEqual([]);
      expect(await ends(app)).toMatchObject([
        { tree_id: tree.root.claims['tree_id'], whole_tree: true, reason },
      ]);
    }
  );

  it('leaves the tree alone when the app of a session that no browser holds signs out of it', async () => {
    const agentCode = await codeForm(app, world, AGENT);
    const appCode = await codeForm(app, world, APP);
    // As a sign-up leaves its session: a code redeemed in it links its refresh
    // tokens to it, which is how the endpoint finds them (#1144).
    const { rowCount } = await app.dbPool.query(
      "UPDATE sessions SET kind = 'registration' WHERE user_id = $1",
      [world.userId]
    );
    expect(rowCount).toBe(1);
    const root = await tokensOf(app, AGENT, agentCode);
    const ordinary = await tokensOf(app, APP, appCode);

    const response = await app.inject({
      method: 'GET',
      url: `/oauth/end-session?${new URLSearchParams({
        id_token_hint: defined(ordinary.id_token),
      }).toString()}`,
    });

    expect(response.statusCode, response.body).toBe(200);
    const session = await app.repositories.sessions.findById(
      world.realm.id,
      sessionOf(ordinary)
    );
    expect(session?.revokedAt).not.toBeNull();
    expect(await refreshRowOf(app, ordinary)).toMatchObject({
      revoked: true,
      revoked_reason: 'session_ended',
    });
    expect(await ends(app)).toEqual([]);
    await tokensOf(app, AGENT, refreshForm(root));
  });
});

describe('with AUTHORITY_TREE_ENABLED turned off again (#1726, real containers)', () => {
  it('ends every refresh token of the account at both sign-outs, those of trees too', async () => {
    const before = await boot(true);
    let world: TreeWorld;
    let first: Tokens[];
    let second: Tokens[];
    try {
      const { app } = before;
      await resetE2eState(app);
      world = await createTreeWorld(app);
      first = [
        await approve(app, world, AGENT),
        await approve(app, world, APP),
      ];
      const elsewhere = {
        ...world,
        jar: await signInWithPassword(app, OWNER_EMAIL),
      };
      second = [
        await approve(app, elsewhere, AGENT),
        await approve(app, elsewhere, APP),
      ];
    } finally {
      await before.close();
    }
    const sid = sessionOf(defined(first[0]));
    expect(sessionOf(defined(second[0]))).not.toBe(sid);

    const after = await boot(false);
    try {
      const { app } = after;
      const reasonsOf = async (tokens: readonly Tokens[]) =>
        Promise.all(
          tokens.map(
            async (one) => (await refreshRowOf(app, one)).revoked_reason
          )
        );

      await signOut(app, world, ['DELETE', `/sessions/${sid}`]);
      expect(await reasonsOf(first)).toEqual([
        'session_ended',
        'session_ended',
      ]);
      expect(await reasonsOf(second)).toEqual([null, null]);

      await signOut(app, world, ['POST', '/sessions/end-all']);
      expect(await reasonsOf(second)).toEqual(['logout', 'logout']);
      expect(await ends(app)).toMatchObject([
        { whole_tree: true, reason: 'session_ended' },
        { whole_tree: true, reason: 'logout' },
      ]);
    } finally {
      await after.close();
    }
  }, 240_000);
});
