import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  APP,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  registerAgentType,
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

/**
 * HOW LONG A TREE'S TOKENS LIVE (ADR-014 §6, ADR-008 §5, #1703), end to end against
 * a real Postgres and Redis. A resource that checks a token by itself accepts it until
 * it expires, so a token's lifetime is the time a revocation may take to work there.
 * Every access token of a tree lives at most 300 seconds, 900 in development, and at
 * most the window of a resource in its `aud` that `AGENT_RESOURCE_REVOCATION_WINDOWS`
 * lists.
 *
 * What the server answers while `AUTHORITY_TREE_ENABLED` is off, as recorded before
 * any of the tree was built, is `authority-tree-off.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

type Environment = 'development' | 'staging' | 'production';

/** The resource with a window of its own, and one without. */
const LISTED = 'https://r.example';
const OTHER = 'https://api.example.com/tasks';
const SETTINGS: Readonly<Record<string, string>> = {
  ...TREE_SETTINGS,
  AGENT_RESOURCE_REVOCATION_WINDOWS: `${LISTED}|60`,
};
/** The seconds a suite's requests may take, by which a child lives shorter than its parent did. */
const SLACK = 30;

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
/** An agent type that roots a tree, and the one it may start. */
let lead: TreeClient;
let reviewer: TreeClient;
let key: DpopTestKey;
let childKey: DpopTestKey;

beforeAll(async () => {
  const agentType = async (id: string): Promise<TreeClient> => ({
    id,
    redirectUri: `https://${id}.example.com/callback`,
    scopes: ['openid', 'read:notes'],
    assertionKey: await clientAssertionKey(),
  });
  reviewer = await agentType('tree-reviewer');
  lead = { ...(await agentType('tree-lead')), spawnAllowlist: [reviewer.id] };
  key = await dpopTestKey();
  childKey = await dpopTestKey();
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [...Object.keys(SETTINGS), 'AUTHORITY_TREE_ENABLED'])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** A server on the suite's database, with the switch on or off. */
function boot(on: boolean): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...SETTINGS,
    AUTHORITY_TREE_ENABLED: String(on),
  });
}

/**
 * The person and the clients, in an emptied database whose realm and clients are of
 * `environment`. The agent types' tokens are for `resources`; those of the app name
 * {@link AGENT} and both resources.
 */
async function worldOf(
  app: FastifyInstance,
  environment: Environment,
  resources: readonly string[] = [OTHER]
): Promise<TreeWorld> {
  await resetE2eState(app);
  const world = await createTreeWorld(app);
  for (const client of [lead, reviewer])
    await registerAgentType(app, world, client, [client.id, ...resources]);
  await app.dbPool.query(
    'UPDATE oauth_clients SET audience = $2 WHERE client_id = $1',
    [APP.id, JSON.stringify([AGENT.id, LISTED, OTHER])]
  );
  await app.dbPool.query(
    'UPDATE oauth_clients SET environment = $2 WHERE realm_id = $1',
    [world.realm.id, environment]
  );
  await app.dbPool.query(
    'UPDATE realms SET max_environment_laxity = $2 WHERE id = $1',
    [world.realm.id, environment]
  );
  app.realmHostCache.clear();
  return world;
}

/** The realm's access tokens live `seconds` from now on. */
async function setRealmLifetime(
  app: FastifyInstance,
  { realm }: TreeWorld,
  seconds: number
): Promise<void> {
  const { version } = defined(await app.policyStore.get(realm.id));
  await app.policyStore.update(
    realm.id,
    { tokens: { accessTokenLifespanSeconds: seconds } },
    { expectedVersion: version }
  );
  app.realmHostCache.clear();
}

/** How long a token lives, as its claims and its answer say alike. */
function lifetimeOf({ claims, expires_in }: BuiltToken): number {
  const seconds = Number(claims['exp']) - Number(claims['iat']);
  // An exchange reads the clock before it signs: its token may be a moment shorter.
  const moment = Number(expires_in) - seconds;
  expect(moment).toBeGreaterThanOrEqual(0);
  expect(moment).toBeLessThanOrEqual(5);
  return seconds;
}

const kindOf = ({ row }: BuiltToken) => row?.kind;

/** Hold a token made from `parent` to at most `seconds`, and to the end of `parent`. */
function expectChildLifetime(
  child: BuiltToken,
  parent: BuiltToken,
  seconds: number
): void {
  expect(lifetimeOf(child)).toBeLessThanOrEqual(seconds);
  expect(lifetimeOf(child)).toBeGreaterThan(seconds - SLACK);
  expect(Number(child.claims['exp'])).toBeLessThanOrEqual(
    Number(parent.claims['exp'])
  );
}

describe('with AUTHORITY_TREE_ENABLED=true (#1703, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  it.each<[Environment, number]>([
    ['production', 300],
    ['staging', 300],
    ['development', 900],
  ])(
    'lets a root, a refreshed, a spawned and a narrowed token of a %s realm live %i seconds',
    async (environment, seconds) => {
      const world = await worldOf(app, environment);

      const { root, refreshed, spawned, narrowed } = await buildTree(
        app,
        world,
        {
          root: { client: lead, key },
          refreshed: { from: 'root', by: 'refresh', key },
          spawned: { from: 'refreshed', client: reviewer, key: childKey },
          narrowed: { from: 'refreshed', key, form: { resource: OTHER } },
        }
      );

      expect([root, refreshed].map(lifetimeOf)).toEqual([seconds, seconds]);
      expectChildLifetime(spawned, refreshed, seconds);
      expectChildLifetime(narrowed, refreshed, seconds);
      expect([root, refreshed, spawned, narrowed].map(kindOf)).toEqual([
        'root',
        'refresh',
        'spawn',
        'narrow',
      ]);
    }
  );

  it('gives a tree the lifetime of its realm where that is shorter', async () => {
    const world = await worldOf(app, 'production');
    await setRealmLifetime(app, world, 120);

    const { root, refreshed } = await buildTree(app, world, {
      root: { client: lead, key },
      refreshed: { from: 'root', by: 'refresh', key },
    });

    expect([root, refreshed].map(lifetimeOf)).toEqual([120, 120]);
  });

  it('gives a child at most what its parent has left', async () => {
    const world = await worldOf(app, 'production');
    // The parent's client alone: the child's own tokens live 300 seconds.
    await app.dbPool.query(
      'UPDATE oauth_clients SET access_token_lifespan_seconds = 40 WHERE client_id = $1',
      [lead.id]
    );

    const { root, spawned } = await buildTree(app, world, {
      root: { client: lead, key },
      spawned: { from: 'root', client: reviewer, key: childKey },
    });

    expect(lifetimeOf(root)).toBe(40);
    expectChildLifetime(spawned, root, 40);
  });

  it('holds a leaf for a listed resource to its window in development too, and no leaf for another', async () => {
    const world = await worldOf(app, 'development');

    const { ordinary, listed, other } = await buildTree(app, world, {
      ordinary: { client: APP },
      listed: { from: 'ordinary', client: AGENT, form: { resource: LISTED } },
      other: { from: 'ordinary', client: AGENT, form: { resource: OTHER } },
    });

    expect(lifetimeOf(listed)).toBe(60);
    expect(lifetimeOf(other)).toBe(900);
    // The app is no agent: its token names the listed resource, and lives as before.
    expect(ordinary.claims['aud']).toContain(LISTED);
    expect(lifetimeOf(ordinary)).toBe(28_800);
  });

  it('holds every token that names a listed resource to its window, the root and its refresh too', async () => {
    const world = await worldOf(app, 'production', [LISTED, OTHER]);

    const { root, refreshed, spawned } = await buildTree(app, world, {
      root: { client: lead, key },
      refreshed: { from: 'root', by: 'refresh', key },
      spawned: { from: 'refreshed', client: reviewer, key: childKey },
    });

    expect([root, refreshed].map(lifetimeOf)).toEqual([60, 60]);
    expectChildLifetime(spawned, refreshed, 60);
  });
});

describe('with AUTHORITY_TREE_ENABLED=false (#1703, real containers)', () => {
  it('lets every token live as before, for a listed resource too', async () => {
    const server = await boot(false);
    const { app } = server;
    try {
      const world = await worldOf(app, 'production', [LISTED]);

      const { root, refreshed, listed } = await buildTree(app, world, {
        root: { client: lead, key },
        refreshed: { from: 'root', by: 'refresh', key },
        listed: { from: 'refreshed', key, form: { resource: LISTED } },
      });

      expect([root, refreshed].map(lifetimeOf)).toEqual([900, 900]);
      expectChildLifetime(listed, refreshed, 900);
      expect(listed.row).toBeUndefined();
    } finally {
      await server.close();
    }
  }, 240_000);
});
