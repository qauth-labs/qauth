import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

import * as contract from '@qauth-labs/shared-account-contract';
import {
  componentValidator,
  describeErrors,
} from '@qauth-labs/shared-account-contract/src/testing/schema-validator';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  AGENT,
  APP,
  approve,
  buildTree,
  codeForm,
  createTreeWorld,
  denylistIsDown,
  exchangeForm,
  expectRefusal,
  idJagForm,
  post,
  recordedReason,
  refreshForm,
  refreshRowOf,
  spawnForm,
  standing,
  type Tokens,
  tokensOf,
  TREE_SETTINGS,
  type TreeWorld,
} from '../testing/authority-trees';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  decideDeviceAuthorization,
  deviceCodeHash,
} from './helpers/device-authorization';

/**
 * THE END OF EVERYTHING A PERSON'S AGENTS HOLD, BY ONE CALL (#1727; ADR-014 §1, §6 and
 * decision 1, ADR-015 Decisions 1 and 6 and question 12), against a real Postgres and
 * Redis, over trees made as agents make them. One case per acceptance criterion:
 *
 * - three trees and a refresh family of an agent in none end with one call, and an
 *   ordinary app's family and the browser session live on;
 * - an agent's code and device code from before are `invalid_grant`, an ordinary app's
 *   token from before is `invalid_request`, and those from after it start a tree;
 * - a code redeemed, and a token exchanged, while the call runs leave no live tree, and
 *   neither ends in a deadlock;
 * - with the count of the sign-in used up, a read is 429 and this call is 200;
 * - while the denylist cannot be written the call is 503, every token is inactive all
 *   the same, and the same call later is 200;
 * - a node that still runs cannot spawn, narrow or refresh.
 *
 * Who is refused the call, and that it works with a sign-in that is hours old, is in
 * `account-agent-sessions.integration.test.ts` with the other routes; an admin's token
 * in `admin-act-chain-tokens.integration.test.ts`; the SQL in the database library's
 * `agent-trees-end.integration.test.ts`; and every answer in
 * `routes/account/agent-sessions.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const SESSIONS = `${contract.ACCOUNT_API_PREFIX}/agent-sessions`;
const NOTHING = { endedSessions: 0, endedNodes: 0, lastTokenExpiresAt: null };
/** How often a race is run. */
const RUNS = 50;

const components = componentValidator(contract.ACCOUNT_OPENAPI);

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [
    ...Object.keys(TREE_SETTINGS),
    'AUTHORITY_TREE_ENABLED',
    'RATE_LIMIT_MAX',
  ])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** A server on the suite's database, with the Authority Tree on. */
function boot(
  environment: Record<string, string> = {}
): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    ...TREE_SETTINGS,
    AUTHORITY_TREE_ENABLED: 'true',
    ...environment,
  });
}

/** The person's own token for the account API. */
const accountToken = (
  app: FastifyInstance,
  realmId: string,
  userId: string
): Promise<string> =>
  signTestAccessToken(
    app,
    { id: realmId },
    {
      sub: userId,
      clientId: 'account-console',
      aud: contract.ACCOUNT_API_AUDIENCE,
      scope: 'qauth:account:read qauth:account:write',
      amr: ['pwd'],
    }
  );

const call = (
  app: FastifyInstance,
  bearer: string,
  method: 'GET' | 'POST',
  url: string
): Promise<LightMyRequestResponse> =>
  app.inject({ method, url, headers: { authorization: `Bearer ${bearer}` } });

interface SessionsEnd {
  readonly endedSessions: number;
  readonly endedNodes: number;
  readonly lastTokenExpiresAt: string | null;
}

/** The body of a 200, held to the contract. */
function ended(response: LightMyRequestResponse): SessionsEnd {
  expect(response.statusCode, response.body).toBe(200);
  const body = response.json<SessionsEnd>();
  const validate = components.schema('AgentSessionsEnd');
  expect(validate(body), describeErrors(validate)).toBe(true);
  return body;
}

describe('POST /agent-sessions/revoke-all (#1727, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let world: TreeWorld;
  let key: DpopTestKey;
  /** The person's own token. */
  let bearer: string;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot();
    app = server.app;
    key = await dpopTestKey();
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app);
    world = await createTreeWorld(app);
    bearer = await accountToken(app, world.realm.id, world.userId);
  });

  const endEverything = () =>
    call(app, bearer, 'POST', `${SESSIONS}/revoke-all`);

  /** How many rows `table` has for which `condition` holds. */
  async function count(
    table: 'agent_token_ledger' | 'refresh_tokens' | 'sessions',
    condition: string
  ): Promise<number> {
    const { rows } = await app.dbPool.query<{ count: number }>(
      `SELECT count(*)::int AS count FROM ${table} WHERE ${condition}`
    );
    return defined(rows[0]).count;
  }

  /** The data of the events the calls recorded about the person, in order. */
  async function endEvents(): Promise<unknown[]> {
    const { rows } = await app.dbPool.query<{ data: unknown }>(
      `SELECT data FROM events
        WHERE type = 'urn:qauth:event:user.agent_sessions_ended:v1-rc.0'
          AND subject_id = $1 ORDER BY seq`,
      [world.userId]
    );
    return rows.map(({ data }) => data);
  }

  /**
   * The request that collects the tokens of a device authorization of the agent which
   * the person approved, written as the code-entry page writes the approval. No device
   * grant starts a tree, so its refresh family is one of an agent in none.
   */
  async function approvedDevice(): Promise<Readonly<Record<string, string>>> {
    const started = await post(
      app,
      AGENT,
      { scope: AGENT.scopes.join(' ') },
      { url: '/oauth/device_authorization' }
    );
    expect(started.statusCode, started.body).toBe(200);
    const { device_code } = started.json<{ device_code: string }>();
    const client = defined(
      await app.repositories.oauthClients.findByClientId(
        world.realm.id,
        AGENT.id
      )
    );
    const approval = {
      grantId: randomUUID(),
      userId: world.userId,
      remembered: true,
      agentClient: true,
    };
    await app.repositories.authorizationCodes.create({
      id: approval.grantId,
      code: randomUUID(),
      issuedVia: 'device_authorization',
      oauthClientId: client.id,
      userId: world.userId,
      redirectUri: null,
      codeChallenge: null,
      codeChallengeMethod: null,
      scopes: [...AGENT.scopes],
      remembered: true,
      agentClient: true,
      expiresAt: Date.now() + 600_000,
    });
    expect(
      await decideDeviceAuthorization(
        app.redis,
        world.realm.id,
        deviceCodeHash(device_code),
        {
          kind: 'approved',
          approval: {
            ...approval,
            authTime: Date.now(),
            amr: ['pwd'],
            upstream: null,
            assuranceLevel: null,
            sessionExpiresAt: null,
          },
        }
      )
    ).toBe('decided');
    return {
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      device_code,
    };
  }

  it('ends three trees and an agent in none, and leaves an ordinary app and the browser session', async () => {
    const first = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
      grandchild: { from: 'child', key },
    });
    const second = await buildTree(app, world, { root: {} });
    const third = await buildTree(app, world, {
      app: { client: APP },
      started: { from: 'app', client: AGENT },
    });
    const outside = await tokensOf(app, AGENT, await approvedDevice());
    expect(await refreshRowOf(app, outside)).toMatchObject({
      tree_id: null,
      revoked: false,
    });
    const tokens = {
      root: first.root,
      child: first.child,
      grandchild: first.grandchild,
      lone: second.root,
      started: third.started,
    };
    const lastExpiry = Math.max(
      ...Object.values(tokens).map(({ row }) => defined(row).expiresAt)
    );

    expect(ended(await endEverything())).toEqual({
      endedSessions: 3,
      endedNodes: 5,
      lastTokenExpiresAt: new Date(lastExpiry).toISOString(),
    });

    expect(await standing(app, tokens)).toEqual({
      active: [],
      denied: Object.keys(tokens),
    });
    for (const agents of [first.root, second.root, outside]) {
      expect(await refreshRowOf(app, agents)).toMatchObject({
        revoked: true,
        revoked_reason: 'owner_revocation',
      });
      expectRefusal(
        await post(app, AGENT, refreshForm(agents)),
        400,
        'invalid_grant'
      );
    }
    await tokensOf(app, APP, refreshForm(third.app));
    expect(
      await count('sessions', "kind = 'browser' AND revoked_at IS NULL")
    ).toBe(1);
    expect(await endEvents()).toEqual([
      { endedSessions: 3, endedNodes: 5, endedRefreshFamilies: 1 },
    ]);
  });

  it('refuses afterwards what an agent was given before, and takes what it is given after', async () => {
    const code = await codeForm(app, world, AGENT);
    const device = await approvedDevice();
    const ofApp = await approve(app, world, APP);

    // Nothing was live, and the time is kept all the same.
    expect(ended(await endEverything())).toEqual(NOTHING);

    for (const form of [code, device])
      expectRefusal(await post(app, AGENT, form), 400, 'invalid_grant');
    for (const form of [exchangeForm(ofApp), idJagForm(ofApp)]) {
      expectRefusal(await post(app, AGENT, form), 400, 'invalid_request');
      expect(await recordedReason(app)).toBe(
        'issued_before_agent_sessions_ended'
      );
    }
    expect(await count('agent_token_ledger', 'true')).toBe(0);
    expect(await endEvents()).toEqual([]);

    // Past the margin for the whole seconds of `iat`.
    await sleep(2_100);
    const newer = await tokensOf(app, APP, refreshForm(ofApp));
    await tokensOf(app, AGENT, exchangeForm(newer));
    await tokensOf(app, AGENT, await codeForm(app, world, AGENT));
    expect(await count('agent_token_ledger', "kind = 'root'")).toBe(2);
  });

  describe('while an agent gets its access', () => {
    /** The call and a token request at once, the one or the other a few milliseconds ahead. */
    async function race(
      run: number,
      request: () => Promise<LightMyRequestResponse>
    ): Promise<LightMyRequestResponse> {
      const ahead = (run % 11) - 5;
      const [end, answer] = await Promise.all([
        sleep(Math.max(0, ahead)).then(endEverything),
        sleep(Math.max(0, -ahead)).then(request),
      ]);
      // A deadlock would be the one or the other's 500.
      ended(end);
      return answer;
    }

    /** The person never ended anything, so that each run starts as the first one does. */
    const forget = () =>
      app.dbPool.query('UPDATE users SET agent_sessions_revoked_at = NULL');

    const expectNoLiveTree = async (run: number) => {
      expect(
        await count('agent_token_ledger', 'revoked_at IS NULL'),
        `run ${run}`
      ).toBe(0);
      expect(
        await count('refresh_tokens', 'tree_id IS NOT NULL AND NOT revoked'),
        `run ${run}`
      ).toBe(0);
    };

    it('leaves no live tree of a code that is redeemed', async () => {
      for (let run = 0; run < RUNS; run++) {
        await forget();
        const code = await codeForm(app, world, AGENT);
        const answer = await race(run, () => post(app, AGENT, code));
        if (answer.statusCode !== 200)
          expectRefusal(answer, 400, 'invalid_grant');
        await expectNoLiveTree(run);
      }
    }, 300_000);

    it('leaves no live tree of an ordinary app’s token that is exchanged', async () => {
      const subject: Tokens = await approve(app, world, APP);
      for (let run = 0; run < RUNS; run++) {
        await forget();
        const answer = await race(run, () =>
          post(app, AGENT, exchangeForm(subject))
        );
        if (answer.statusCode !== 200)
          expectRefusal(answer, 400, 'invalid_request');
        await expectNoLiveTree(run);
      }
      expect((await refreshRowOf(app, subject)).revoked).toBe(false);
    }, 300_000);
  });

  it('answers 503 while the denylist cannot be written, with every token inactive all the same, and 200 once it can', async () => {
    const one = await buildTree(app, world, {
      root: {},
      child: { from: 'root' },
    });
    const two = await buildTree(app, world, { root: {} });
    const tokens = { root: one.root, child: one.child, other: two.root };
    const redisIsBack = denylistIsDown(app);

    const unavailable = await endEverything();

    expect(unavailable.statusCode, unavailable.body).toBe(503);
    expect(unavailable.headers['retry-after']).toBe('5');
    expect(unavailable.json()).toMatchObject({ code: 'service_unavailable' });
    expect(await standing(app, tokens)).toEqual({ active: [], denied: [] });

    redisIsBack();
    expect(ended(await endEverything())).toEqual(NOTHING);
    expect(await standing(app, tokens)).toEqual({
      active: [],
      denied: Object.keys(tokens),
    });
    expect(await endEvents()).toHaveLength(1);
  });

  it('answers 503, and has ended nothing, while the cache does not say whether the token is revoked', async () => {
    const { root } = await buildTree(app, world, { root: {} });
    const reading = vi
      .spyOn(app.redis, 'exists')
      .mockRejectedValue(new Error('Connection is closed.'));
    onTestFinished(() => reading.mockRestore());

    const unavailable = await endEverything();

    expect(unavailable.statusCode, unavailable.body).toBe(503);
    expect(unavailable.headers['retry-after']).toBe('5');
    reading.mockRestore();
    expect(await standing(app, { root })).toEqual({
      active: ['root'],
      denied: [],
    });
    expect(ended(await endEverything())).toMatchObject({ endedSessions: 1 });
  });

  it('lets a node that still runs neither spawn, nor narrow, nor refresh', async () => {
    const { root, node } = await buildTree(app, world, {
      root: {},
      node: { from: 'root', key },
    });
    const childKey = await dpopTestKey();
    const spawn = await spawnForm(world, node, {
      client: AGENT,
      key: childKey,
    });

    expect(ended(await endEverything())).toMatchObject({
      endedSessions: 1,
      endedNodes: 2,
    });

    expectRefusal(
      await post(app, AGENT, spawn, { key: childKey }),
      400,
      'invalid_request'
    );
    expectRefusal(
      await post(
        app,
        AGENT,
        { ...exchangeForm(node), scope: 'read:notes' },
        { key }
      ),
      400,
      'invalid_request'
    );
    expectRefusal(
      await post(app, AGENT, refreshForm(root)),
      400,
      'invalid_grant'
    );
    expect(await count('agent_token_ledger', 'revoked_at IS NULL')).toBe(0);
  });
});

describe('the count of requests of a sign-in (#1727, real containers)', () => {
  const LIMIT = 3;
  let server: BootedAuthServer | undefined;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot({ RATE_LIMIT_MAX: String(LIMIT) });
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  it('refuses a read once it is used up, and never this call', async () => {
    const { app } = defined(server);
    await resetE2eState(app);
    const realm = defined(
      (await app.repositories.realms.findByName(E2E_REALM_NAME)) ?? undefined
    );
    const userId = await registerPasswordAccount(app, 'counted@example.test');
    const bearer = await accountToken(app, realm.id, userId);

    for (let n = 0; n < LIMIT; n += 1)
      expect((await call(app, bearer, 'GET', SESSIONS)).statusCode).toBe(200);
    expect((await call(app, bearer, 'GET', SESSIONS)).statusCode).toBe(429);

    for (let n = 0; n < 2 * LIMIT; n += 1)
      expect(
        ended(await call(app, bearer, 'POST', `${SESSIONS}/revoke-all`))
      ).toEqual(NOTHING);
    // A call without a good token counts for its address, as on every other route.
    const unknown = async () =>
      (await call(app, 'no-token', 'POST', `${SESSIONS}/revoke-all`))
        .statusCode;
    for (let n = 0; n < LIMIT; n += 1) expect(await unknown()).toBe(401);
    expect(await unknown()).toBe(429);
    ended(await call(app, bearer, 'POST', `${SESSIONS}/revoke-all`));
  });
});
