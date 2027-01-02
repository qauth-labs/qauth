import type { KeyObject } from 'node:crypto';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';

import { createTestEgressClient } from '@qauth-labs/fastify-plugin-egress';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  AGENT_TASK_TYPE,
  CREDENTIAL_SERVICE_AUDIENCE,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  askAsNode,
  buildTree,
  type BuiltToken,
  createTreeWorld,
  denylistIsDown,
  nodeProof,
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
import {
  EXAMPLE_ADAPTER,
  EXAMPLE_ADAPTER_PACKAGE,
  type ExampleCodeHost,
  type ExampleHostProgram,
  loadExampleCodeHost,
  startExampleHostProgram,
} from '../testing/example-code-host';

/**
 * THE CREDENTIAL SERVICE (ADR-014 §9, ADR-016 §3, ADR-015 Decision 6, #1716), end to
 * end: a person approves an agent, the agent narrows its token to the service, and the
 * server gets it a credential of a code host that runs as a program of its own, through
 * the example adapter. Against a real Postgres and Redis.
 *
 * Every answer of the route is walked in `routes/credentials/credentials.test.ts`. Here
 * is what only the whole can show: that a refused request never reaches the host, what
 * a credential leaves in the database and the logs, and what a store does that fails.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const NOTES = 'https://api.example.com/notes';
const PATH = `/credentials/v1-rc.0/${EXAMPLE_ADAPTER}`;
const SETTINGS: Readonly<Record<string, string>> = {
  ...TREE_SETTINGS,
  AUTHORITY_TREE_ENABLED: 'true',
  PLUGIN_API_ENABLED: 'true',
  AGENT_CREDENTIAL_ADAPTERS: EXAMPLE_ADAPTER_PACKAGE,
};

/** What the service answers a request it grants. */
interface Given {
  readonly credential: string;
  readonly expiresAt: string;
  readonly credentialId: string;
  readonly upstreamGrantId: string;
  readonly usage: {
    readonly gitUsername: string | null;
    readonly deletion: { readonly method: string; readonly url: string };
  };
}

/** A request the host received. */
interface Received {
  readonly method: string;
  readonly path: string;
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly body: string;
}

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
let example: ExampleCodeHost;
let host: ExampleHostProgram;
/** The CA certificates this process trusts without the host's. */
let trusted: string[];
/** The app on the host that is the server's identity there, and its key. */
let identity: { readonly id: string; readonly key: KeyObject };
/** Two repositories on one account, and one on another. */
let one: string;
let two: string;
let foreign: string;
let lead: TreeClient;
let strangerKey: DpopTestKey;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  strangerKey = await dpopTestKey();
  lead = {
    id: 'lead',
    redirectUri: 'https://lead.example.com/callback',
    scopes: ['openid', 'read:notes'],
    assertionKey: await clientAssertionKey(),
    registeredRights: {
      [EXAMPLE_ADAPTER]: {
        actions: ['sources:read', 'tasks:read', 'tasks:write'],
      },
    },
    // Its own name is in the `aud` of its root: without it, it narrows nothing.
    spawnAllowlist: ['lead'],
  };

  example = await loadExampleCodeHost();
  host = await startExampleHostProgram();
  trusted = getCACertificates('default');
  setDefaultCACertificates([...trusted, host.certificate]);
  const { publicKey, privateKey } = example.newAppKey();
  const app = await host.control('add-app', {
    name: 'qauth',
    public_key: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  });
  identity = { id: defined(app['id']), key: privateKey };
  const accountWith = async (login: string, names: readonly string[]) => {
    const account = await host.control('add-account', { login });
    for (const name of names)
      await host.control('add-repository', { account_id: account['id'], name });
    await host.control('install', {
      app_id: app['id'],
      account_id: account['id'],
    });
    return names.map((name) => `${host.origin}/${login}/${name}`);
  };
  [one = '', two = ''] = await accountWith('acme', ['one', 'two']);
  [foreign = ''] = await accountWith('globex', ['three']);
}, 240_000);

afterAll(async () => {
  if (trusted !== undefined) setDefaultCACertificates(trusted);
  await host?.stop();
  await infra?.teardown();
  for (const name of Object.keys(SETTINGS)) delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** Everything the server of the running suite logged. */
let logged: string[] = [];

/** Boot a server whose identity on the example host is {@link identity}. */
const boot = (settings: Readonly<Record<string, string>>) => {
  logged = [];
  return bootAuthServer(
    { ...baseEnvironment(defined(infra), jwt), ...settings },
    {
      egressClientFactory: createTestEgressClient,
      logStream: { write: (line) => void logged.push(line) },
      logLevel: 'debug',
      credentialService: {
        ...example.packages,
        findIdentity: async () => ({
          upstreamId: identity.id,
          config: { origin: host.origin },
          signAppAssertion: async (claims) =>
            example.signAssertion(identity.key, { ...claims }),
        }),
      },
    }
  );
};

/** What the host was asked for so far. */
async function received(): Promise<Received[]> {
  const { body } = await host.ask({
    method: 'GET',
    url: `${host.origin}/control/requests`,
  });
  return (JSON.parse(Buffer.from(body).toString()) as { requests: Received[] })
    .requests;
}

/** What the host was asked while `act` ran. */
async function receivedDuring(
  act: () => Promise<unknown>
): Promise<readonly Received[]> {
  const before = (await received()).length;
  await act();
  return (await received()).slice(before);
}

describe('with an adapter loaded (#1716, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(SETTINGS);
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
    await registerAgentType(app, world, lead, [
      NOTES,
      CREDENTIAL_SERVICE_AUDIENCE,
    ]);
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await host?.control('set-fault', { kind: 'none' });
  });

  /**
   * A root the person approved for the service and another resource, and the token the
   * agent narrowed it to, for what `rights` say.
   */
  async function agent({
    locations = [one, two],
    actions = ['sources:read', 'tasks:write'],
    resource = CREDENTIAL_SERVICE_AUDIENCE,
  }: {
    readonly locations?: readonly string[];
    readonly actions?: readonly string[];
    readonly resource?: string;
  } = {}) {
    const key = await dpopTestKey();
    return buildTree(app, world, {
      root: {
        client: lead,
        key,
        resources: [NOTES, CREDENTIAL_SERVICE_AUDIENCE],
        details: [
          {
            type: AGENT_TASK_TYPE,
            locations: [one, two, foreign],
            actions: ['sources:read', 'tasks:read', 'tasks:write'],
          },
        ],
      },
      leaf: {
        from: 'root',
        key,
        details: [{ type: AGENT_TASK_TYPE, locations, actions }],
        form: { resource },
      },
    });
  }

  /** What a request says otherwise than the holder of its token would. */
  interface Otherwise {
    readonly resources?: readonly string[];
    readonly permissions?: readonly string[];
    readonly headers?: Readonly<Record<string, string>>;
    readonly address?: string;
  }

  /** Ask for a credential with `token`: to read the sources of {@link one}. */
  async function ask(
    token: Pick<BuiltToken, 'access_token' | 'key'>,
    {
      resources = [one],
      permissions = ['sources:read'],
      headers,
      address = '192.0.2.1',
    }: Otherwise = {}
  ): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'POST',
      url: PATH,
      remoteAddress: address,
      headers: {
        authorization: `DPoP ${token.access_token}`,
        dpop: await nodeProof(token, PATH),
        ...headers,
      },
      payload: { resources, permissions },
    });
  }

  /** The record of the service, oldest first. */
  async function vends(): Promise<Record<string, unknown>[]> {
    const { rows } = await app.dbPool.query<Record<string, unknown>>(
      'SELECT * FROM credential_vends ORDER BY id'
    );
    return rows;
  }

  const jtiOf = ({ claims }: BuiltToken) => String(claims['jti']);

  /** Hold an answer to a refusal, which has no credential. */
  function expectProblem(
    response: LightMyRequestResponse,
    status: number,
    code: string
  ): void {
    expect(response.statusCode, response.body).toBe(status);
    expect(response.json()).toMatchObject({ status, code });
    expect(response.json()).not.toHaveProperty('credential');
  }

  /** Every row of every table, and every line of the log. */
  async function everythingKept(): Promise<string> {
    const { rows: tables } = await app.dbPool.query<{ name: string }>(
      `SELECT table_name AS name FROM information_schema.tables
        WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`
    );
    const kept = [...logged];
    for (const { name } of tables) {
      const { rows } = await app.dbPool.query<{ row: string }>(
        `SELECT t::text AS row FROM "${name}" t`
      );
      kept.push(...rows.map(({ row }) => `${name}: ${row}`));
    }
    return kept.join('\n');
  }

  it('gives a credential within the ceiling, which works at the host, and leaves one granted row and no trace of it', async () => {
    const { leaf } = await agent();

    const answer = await ask(leaf);

    expect(answer.statusCode, answer.body).toBe(200);
    expect(answer.headers['cache-control']).toBe('no-store');
    const given = answer.json<Given>();
    expect(Date.parse(given.expiresAt)).toBeGreaterThan(Date.now());
    const record = await vends();
    expect(Number(record[0]?.['expires_at'])).toBe(Date.parse(given.expiresAt));
    expect(record).toEqual([
      expect.objectContaining({
        jti: jtiOf(leaf),
        tree_id: leaf.claims['tree_id'],
        realm_id: world.realm.id,
        client_id: lead.id,
        jkt: leaf.key?.thumbprint,
        agent_id: null,
        adapter: EXAMPLE_ADAPTER,
        resources: [one],
        permissions: ['sources:read'],
        decision: 'granted',
        reason: null,
        credential_id: given.credentialId,
        upstream_grant_id: given.upstreamGrantId,
        deleted_at: null,
      }),
    ]);

    const kept = await everythingKept();
    // The search reads the record and the log: both have the id of the credential.
    expect(kept).toContain('credential_vends: (');
    expect(logged.join('\n')).toContain(given.credentialId);
    expect(kept).not.toContain(given.credential);

    // It is the host's own: the host takes it for the call that deletes it.
    const deleted = await host.ask({
      ...given.usage.deletion,
      headers: { authorization: `Bearer ${given.credential}` },
    });
    expect(deleted.status).toBe(204);
  });

  it.each<
    [string, number, string, () => Promise<[BuiltToken, Otherwise?]>, string?]
  >([
    [
      'a resource outside the locations of its token',
      403,
      'resource_outside_ceiling',
      async () => [
        (await agent({ locations: [one] })).leaf,
        { resources: [two] },
      ],
    ],
    [
      'a permission outside the actions of its token',
      403,
      'permission_outside_ceiling',
      async () => [
        (await agent({ actions: ['sources:read'] })).leaf,
        { permissions: ['tasks:write'] },
      ],
    ],
    [
      'a right its type lost after the token was made',
      403,
      'outside_registered_rights',
      async () => {
        const { leaf } = await agent();
        const { rowCount } = await app.dbPool.query(
          'UPDATE oauth_clients SET registered_rights = $2 WHERE client_id = $1',
          [
            lead.id,
            JSON.stringify({ [EXAMPLE_ADAPTER]: { actions: ['tasks:read'] } }),
          ]
        );
        expect(rowCount).toBe(1);
        return [leaf];
      },
    ],
    [
      'no resource',
      422,
      'unprocessable_content',
      async () => [(await agent()).leaf, { resources: [] }],
      'empty_list',
    ],
    [
      'no permission',
      422,
      'unprocessable_content',
      async () => [(await agent()).leaf, { permissions: [] }],
      'empty_list',
    ],
    [
      'anything with a token the ledger has no row of',
      401,
      'invalid_access_token',
      async () => {
        const { leaf } = await agent();
        const { rowCount } = await app.dbPool.query(
          'DELETE FROM agent_token_ledger WHERE jti = $1',
          [jtiOf(leaf)]
        );
        expect(rowCount).toBe(1);
        return [leaf];
      },
      'token_unknown',
    ],
    [
      'anything with a token whose row is revoked and that the denylist does not have',
      401,
      'invalid_access_token',
      async () => {
        const { root, leaf } = await agent();
        denylistIsDown(app);
        const ended = await askAsNode(
          app,
          root,
          `/agent/v1-rc.0/sessions/${String(root.claims['tree_id'])}/revoke`
        );
        expect(ended.statusCode, ended.body).toBe(503);
        return [leaf];
      },
      'token_revoked',
    ],
    [
      'anything with a token for another resource',
      401,
      'invalid_access_token',
      async () => [(await agent({ resource: NOTES })).leaf],
      'token_for_another_audience',
    ],
    [
      'anything with a token for the service and another resource',
      401,
      'invalid_access_token',
      async () => [(await agent()).root],
      'token_for_another_audience',
    ],
  ])(
    'refuses %s with %i %s, with one row that says why, and the host hears nothing',
    async (_, status, code, make, reason = code) => {
      const [token, otherwise] = await make();
      let answer: LightMyRequestResponse | undefined;

      const calls = await receivedDuring(async () => {
        answer = await ask(token, otherwise);
      });

      expectProblem(defined(answer), status, code);
      expect(calls).toEqual([]);
      expect(await vends()).toEqual([
        expect.objectContaining({
          jti: jtiOf(token),
          decision: 'refused',
          reason,
          credential_id: null,
          deleted_at: null,
        }),
      ]);
    }
  );

  it.each<
    [string, string, (leaf: BuiltToken) => Promise<Otherwise['headers']>]
  >([
    [
      'the same token as Bearer',
      'invalid_access_token',
      async ({ access_token }) => ({ authorization: `Bearer ${access_token}` }),
    ],
    [
      'a proof by another key',
      'invalid_access_token',
      async (leaf) => ({
        dpop: await nodeProof({ ...leaf, key: strangerKey }, PATH),
      }),
    ],
    [
      'a proof for another URL',
      'invalid_dpop_proof',
      async (leaf) => ({ dpop: await nodeProof(leaf, `${PATH}-two`) }),
    ],
  ])(
    'refuses %s with 401 %s, and records nothing',
    async (_, code, headers) => {
      const { leaf } = await agent();
      const sent = await headers(leaf);

      const calls = await receivedDuring(async () =>
        expectProblem(await ask(leaf, { headers: sent }), 401, code)
      );

      expect(calls).toEqual([]);
      expect(await vends()).toEqual([]);
    }
  );

  it('refuses a proof that is sent again with 401, and records the first request alone', async () => {
    const { leaf } = await agent();
    const headers = { dpop: await nodeProof(leaf, PATH) };
    expect((await ask(leaf, { headers })).statusCode).toBe(200);

    const calls = await receivedDuring(async () =>
      expectProblem(await ask(leaf, { headers }), 401, 'invalid_dpop_proof')
    );

    expect(calls).toEqual([]);
    expect(await vends()).toHaveLength(1);
  });

  it.each(['not-found', 'rate-limited', 'forbidden', 'silent'])(
    'gives no credential when a read at the host is %s, and asks for none',
    async (kind) => {
      const { leaf } = await agent();
      await host.control('set-fault', { kind });

      const calls = await receivedDuring(async () =>
        expectProblem(await ask(leaf), 502, 'upstream_unavailable')
      );

      expect(calls.length).toBeGreaterThan(0);
      for (const { method } of calls) expect(method).toBe('GET');
      expect(await vends()).toEqual([
        expect.objectContaining({
          decision: 'refused',
          reason: 'upstream_unavailable',
          credential_id: null,
        }),
      ]);
    },
    60_000
  );

  it('answers no credential when its row cannot be written, and deletes it at the host', async () => {
    const { leaf } = await agent();
    await app.dbPool.query(
      `ALTER TABLE credential_vends ADD CONSTRAINT test_takes_no_grant
         CHECK (decision <> 'granted')`
    );
    onTestFinished(async () => {
      await app.dbPool.query(
        'ALTER TABLE credential_vends DROP CONSTRAINT test_takes_no_grant'
      );
    });

    const calls = await receivedDuring(async () =>
      expectProblem(await ask(leaf), 500, 'internal_error')
    );

    const deletion = defined(calls.at(-1));
    expect(deletion).toMatchObject({ method: 'DELETE', path: '/api/token' });
    const credential = defined(
      deletion.headers['authorization']?.replace('Bearer ', '')
    );
    // Gone at the host: it takes the credential for nothing any more.
    const again = await host.ask({
      method: 'DELETE',
      url: `${host.origin}/api/token`,
      headers: { authorization: `Bearer ${credential}` },
    });
    expect(again.status).toBe(401);
    expect(await vends()).toEqual([]);
    expect(await everythingKept()).not.toContain(credential);
  });

  it('takes 120 requests from an address in a minute, whoever makes them, and then 429', async () => {
    const { leaf } = await agent();
    const before = await Promise.all(
      Array.from({ length: 120 }, () =>
        ask(leaf, { headers: { authorization: 'DPoP none' } })
      )
    );
    for (const { statusCode } of before) expect(statusCode).toBe(401);

    const over = await ask(leaf);

    expectProblem(over, 429, 'too_many_requests');
    expect(Number(over.headers['retry-after'])).toBeGreaterThan(0);
    expect(await vends()).toEqual([]);
    expect((await ask(leaf, { address: '192.0.2.2' })).statusCode).toBe(200);
  });

  it('takes 60 requests from the nodes of a client in a tree in a minute, from whatever address, and then 429', async () => {
    const { leaf } = await agent();
    // One after the other: a tree has at most 8 under way.
    for (let call = 1; call <= 60; call++) {
      const { statusCode } = await ask(leaf, {
        resources: [],
        address: `192.0.2.${call}`,
      });
      expect(statusCode).toBe(422);
    }

    const calls = await receivedDuring(async () =>
      expectProblem(
        await ask(leaf, { address: '198.51.100.1' }),
        429,
        'too_many_requests'
      )
    );

    expect(calls).toEqual([]);
    expect(await vends()).toHaveLength(60);
    // Another tree of the same client has a count of its own.
    const other = await agent();
    expect((await ask(other.leaf)).statusCode).toBe(200);
  });

  /** Redis answers no count of a request. */
  const countsAreDown = () =>
    vi
      .spyOn(
        app.redis as unknown as {
          rateLimit(...args: unknown[]): void;
        },
        'rateLimit'
      )
      .mockImplementation((...args) => {
        const done = args.at(-1) as (error: Error) => void;
        done(new Error('Connection is closed.'));
      });

  /** Redis remembers no proof. */
  function proofsAreDown() {
    const set = app.redis.set.bind(app.redis) as (
      ...args: unknown[]
    ) => Promise<unknown>;
    return vi.spyOn(app.redis, 'set').mockImplementation((async (
      ...args: unknown[]
    ) => {
      if (String(args[0]).startsWith('dpop-jti:'))
        throw new Error('Connection is closed.');
      return set(...args);
    }) as never);
  }

  it.each([
    ['counts requests', countsAreDown],
    ['remembers used proofs', proofsAreDown],
  ])(
    'answers 503 with Retry-After while the store that %s does not answer, and takes the same token once it does',
    async (_, goDown) => {
      const { leaf } = await agent();
      const failing = goDown();

      const calls = await receivedDuring(async () => {
        const unavailable = await ask(leaf);
        expectProblem(unavailable, 503, 'service_unavailable');
        expect(unavailable.headers['retry-after']).toBe('5');
      });

      expect(calls).toEqual([]);
      expect(await vends()).toEqual([]);
      failing.mockRestore();
      expect((await ask(leaf)).statusCode).toBe(200);
    }
  );
});

/** What `url` answers as a path that no route serves, but for the path and the id of the request. */
async function unknownPathOf(app: FastifyInstance, url: string) {
  const answer = await app.inject({
    method: 'POST',
    url,
    payload: { resources: ['x'], permissions: ['y'] },
  });
  const { trace_id: _, ...problem } = JSON.parse(
    answer.body.replaceAll(url, '<the path>')
  ) as Record<string, unknown>;
  return { status: answer.statusCode, problem };
}

describe('with PLUGIN_API_ENABLED=false (#1716, real containers)', () => {
  it('does not load a listed adapter, says so and why in the log, and answers its path 404', async () => {
    const server = await boot({ ...SETTINGS, PLUGIN_API_ENABLED: 'false' });
    try {
      const { app } = server;
      expect(app.credentialService.adapters.size).toBe(0);
      const line = logged.find(
        (one) =>
          one.includes(EXAMPLE_ADAPTER_PACKAGE) && one.includes('"reason"')
      );
      expect(line).toContain('PLUGIN_API_ENABLED');
      expect((await unknownPathOf(app, PATH)).status).toBe(404);
    } finally {
      await server.close();
    }
  }, 240_000);
});

describe('with AUTHORITY_TREE_ENABLED=false (#1716, real containers)', () => {
  it('answers like an unknown path', async () => {
    const server = await boot({ ...SETTINGS, AUTHORITY_TREE_ENABLED: 'false' });
    try {
      const { app } = server;
      const answer = await unknownPathOf(app, PATH);
      expect(answer.status).toBe(404);
      expect(answer).toEqual(await unknownPathOf(app, '/no-such/path/at-all'));
    } finally {
      await server.close();
    }
  }, 240_000);
});
