import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  AGENT_TASK_TYPE,
  type AgentRights,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { type DpopTestKey, dpopTestKey } from '../testing/admin-dpop';
import {
  allowApproval,
  answerApproval,
  askApproval,
  type AskedApproval,
  createTreeWorld,
  tokensOf,
  TREE_SETTINGS,
  type TreeClient,
  type TreeWorld,
} from '../testing/authority-trees';
import { clientAssertionKey, clientJwks } from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type InteractionAnswerResult,
  type PemKeyPair,
  readInteractionStep,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE MOST AN AGENT TYPE MAY EVER HOLD (`registered_rights`, ADR-014 §4(d) and
 * §5, #1701), end to end against a real Postgres and Redis.
 * An operator writes it in a realm file and runs the seed command, and the agent
 * says in `authorization_details` what it wants to do.
 *
 * A request within it reaches the consent step. One beyond it never does: it is
 * refused at the redirect URI with no interaction stored, and one that was
 * within it when the person saw it, and no longer is when they answer, gives no
 * code.
 *
 * `authority-tree-details.flow.integration.test.ts` walks the graph of it. That
 * no registration can set it is in `spawn-allowlist.integration.test.ts`, and how
 * an import plans a change of it in `admin-realm-import-plan.integration.test.ts`.
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const type = AGENT_TASK_TYPE;
const WIDGETS = 'https://git.example.com/acme/widgets';
const GEARS = 'https://git.example.com/acme/gears';
const BOARD = 'https://board.example.com/acme';
/** Who runs the seed command. */
const OPERATOR = Object.freeze({
  name: 'seed-operator',
  uid: 4343,
  loginUid: 1000,
  sudoUser: null,
  host: 'db-host-1',
});

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;
let server: BootedAuthServer | undefined;
let app: FastifyInstance;
let world: TreeWorld;
let agent: TreeClient;
/** The DPoP key the agent proves at each token request (#1691). */
let key: DpopTestKey;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
  key = await dpopTestKey();
  agent = {
    id: 'release-agent',
    redirectUri: 'https://release.example.com/callback',
    assertionKey: await clientAssertionKey(),
    scopes: ['openid', 'read:notes'],
  };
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
});

/** Run the seed command on a file that holds the agent type alone, with `fields`. */
async function seed(
  fields: Readonly<Record<string, unknown>>
): Promise<{ code: number; stderr: string }> {
  const { runSeedProcess } =
    await import('./helpers/seed-oauth-clients-command');
  const dir = mkdtempSync(join(tmpdir(), 'qauth-registered-rights-'));
  const manifest = join(dir, 'realm.json');
  const entry = {
    client_id: agent.id,
    name: 'Release agent',
    is_agent: true,
    max_agent_mode: 'readonly',
    token_endpoint_auth_method: 'private_key_jwt',
    jwks: clientJwks(defined(agent.assertionKey)),
    scopes: agent.scopes,
    grant_types: ['authorization_code', 'refresh_token'],
    redirect_uris: [agent.redirectUri],
    ...fields,
  };
  writeFileSync(
    manifest,
    JSON.stringify({ realm: E2E_REALM_NAME, clients: [entry] })
  );
  const err: string[] = [];
  try {
    const code = await runSeedProcess(
      [`--manifest=${manifest}`, '--sync'],
      {
        DATABASE_URL: defined(infra).postgres.connectionString,
        AUTHORITY_TREE_ENABLED: 'true',
      },
      { out: () => undefined, err: (line) => err.push(line) },
      { operator: () => OPERATOR }
    );
    return { code, stderr: err.join('\n') };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The operator registers the agent type for `rights`, in place of what it had. */
async function register(rights?: AgentRights): Promise<void> {
  const { code, stderr } = await seed({ registered_rights: rights });
  expect(code, stderr).toBe(0);
}

interface Asked {
  readonly actions: string[];
  readonly locations: string[];
}

/** The agent asks for `objects`. */
const ask = (objects?: readonly (Asked | { readonly purpose: string })[]) =>
  askApproval(
    app,
    world,
    agent,
    objects === undefined
      ? {}
      : {
          authorization_details: JSON.stringify(
            objects.map((object) => ({ type, ...object }))
          ),
        }
  );

/** The rights the consent step shows of what was `asked`, each under the adapters that hold it (#1714). */
async function shownRights(asked: AskedApproval): Promise<unknown> {
  const { step, params } = await readInteractionStep(
    app,
    asked.interaction().interactionId
  );
  expect(step).toBe(stepUrn('consent'));
  const shown = params[stepUrn('consent')]?.['agent'] as {
    readonly tree?: { readonly rights: unknown };
  };
  return shown.tree?.rights;
}

/** What the last refused authorization request recorded. */
async function recorded(): Promise<unknown> {
  const { rows } = await app.dbPool.query<{ data: unknown }>(
    `SELECT data FROM events
      WHERE type = 'urn:qauth:event:authorization.failed:v1-rc.0'
      ORDER BY seq DESC LIMIT 1`
  );
  return rows[0]?.data;
}

const interactions = async () =>
  (await app.redis.keys('*'))
    .filter((name) => name.includes('interaction'))
    .sort();

async function codes(): Promise<number> {
  const { rows } = await app.dbPool.query('SELECT 1 FROM authorization_codes');
  return rows.length;
}

/** What the client is told of a request beyond its rights: never which right it was. */
const told = () => ({
  error: 'invalid_authorization_details',
  error_description:
    'authorization_details asks for more than this agent type is registered for',
  state: 'tree-state',
  iss: world.realm.issuer,
});

describe('with AUTHORITY_TREE_ENABLED=true (#1701, real containers)', () => {
  const RIGHTS: AgentRights = {
    git: {
      actions: ['contents:read', 'contents:write'],
      locations: [WIDGETS, GEARS],
    },
    board: { actions: ['cards:read'] },
    nowhere: { actions: ['deploy'], locations: [] },
  };
  const READ = { actions: ['contents:read'], locations: [WIDGETS] };
  /** `right`, as the consent step shows it under `adapter`. */
  const under = (adapter: string, right: Asked) => ({
    adapters: [adapter],
    ...right,
  });

  it('shows the person a request within the rights, and the agent gets what they approve', async () => {
    await register(RIGHTS);
    const asked = await ask([READ]);
    expect(await shownRights(asked)).toEqual([under('git', READ)]);

    const tokens = await tokensOf(
      app,
      agent,
      await allowApproval(app, agent, asked),
      { key }
    );
    expect(tokens).toMatchObject({
      authorization_details: [{ type, ...READ }],
    });
  });

  it.each<[string, Asked[], string[]]>([
    [
      'all an adapter holds',
      [
        {
          actions: ['contents:write', 'contents:read'],
          locations: [GEARS, WIDGETS],
        },
      ],
      ['git'],
    ],
    [
      'any place, of an adapter that lists none',
      [{ actions: ['cards:read'], locations: [BOARD, 'anywhere-at-all'] }],
      ['board'],
    ],
    [
      'two adapters, an object for each',
      [READ, { actions: ['cards:read'], locations: [BOARD] }],
      ['git', 'board'],
    ],
  ])('takes %s', async (_what, objects, adapters) => {
    await register(RIGHTS);
    expect(await shownRights(await ask(objects))).toEqual(
      objects.map((object, n) => under(defined(adapters[n]), object))
    );
  });

  it.each<[string, AgentRights | undefined, Asked[], Asked[]]>([
    [
      'an action outside them',
      RIGHTS,
      [{ ...READ, actions: ['contents:read', 'contents:delete'] }],
      [{ ...READ, actions: ['contents:read', 'contents:delete'] }],
    ],
    [
      'a place outside them',
      RIGHTS,
      [{ ...READ, locations: [WIDGETS, `${WIDGETS}-2`] }],
      [{ ...READ, locations: [WIDGETS, `${WIDGETS}-2`] }],
    ],
    [
      'one object outside them beside one within',
      RIGHTS,
      [READ, { actions: ['cards:write'], locations: [BOARD] }],
      [{ actions: ['cards:write'], locations: [BOARD] }],
    ],
    [
      'any place of an adapter with an empty list',
      RIGHTS,
      [{ actions: ['deploy'], locations: [WIDGETS] }],
      [{ actions: ['deploy'], locations: [WIDGETS] }],
    ],
    [
      'the action of one adapter at the place of another',
      {
        a: { actions: ['read'], locations: [WIDGETS] },
        b: { actions: ['write'], locations: [GEARS] },
      },
      [
        { actions: ['write'], locations: [WIDGETS] },
        { actions: ['read', 'write'], locations: [WIDGETS, GEARS] },
        { actions: ['write'], locations: [GEARS] },
      ],
      [
        { actions: ['write'], locations: [WIDGETS] },
        { actions: ['read', 'write'], locations: [WIDGETS, GEARS] },
      ],
    ],
    ['anything, of a type registered for none', undefined, [READ], [READ]],
  ])(
    'refuses %s at the redirect URI, with no interaction stored',
    async (_what, rights, objects, outsideRights) => {
      await register(rights);
      const before = await interactions();

      const { response } = await ask(objects);

      expect(response.statusCode, response.body).toBe(302);
      const location = new URL(String(response.headers['location']));
      expect(location.href.split('?')[0]).toBe(agent.redirectUri);
      expect(Object.fromEntries(location.searchParams)).toEqual(told());
      expect(await interactions()).toEqual(before);
      expect(await recorded()).toEqual({
        error: 'invalid_authorization_details',
        reason: 'outside_registered_rights',
        outsideRights,
      });
    }
  );

  it('asks a type registered for nothing for consent where its request asks for no right', async () => {
    await register();
    expect(await shownRights(await ask())).toEqual([]);
    const asked = await ask([{ purpose: 'Look around' }]);
    expect(await shownRights(asked)).toEqual([]);

    const tokens = await tokensOf(
      app,
      agent,
      await allowApproval(app, agent, await ask()),
      { key }
    );
    expect(tokens).not.toHaveProperty('authorization_details');
  });

  it.each<[string, AgentRights | undefined]>([
    ['the action', { git: { actions: ['contents:write'] } }],
    ['the place', { git: { actions: ['contents:read'], locations: [GEARS] } }],
    ['every right', undefined],
  ])(
    'gives no code once the operator took %s away while the person read',
    async (_what, left) => {
      await register(RIGHTS);
      const asked = await ask([READ]);
      expect(await shownRights(asked)).toEqual([under('git', READ)]);
      await register(left);

      const answered = await answerApproval(app, asked);

      expect(answered.statusCode, answered.body).toBe(200);
      const answer = answered.json<InteractionAnswerResult>();
      if (answer.result !== 'redirect')
        throw new Error(`the answer goes on at ${answer.interaction.step}`);
      expect(Object.fromEntries(new URL(answer.location).searchParams)).toEqual(
        told()
      );
      expect(await codes()).toBe(0);
      expect(await recorded()).toEqual({
        error: 'invalid_authorization_details',
        reason: 'outside_registered_rights',
        outsideRights: [READ],
      });
    }
  );

  it('gives the code where the operator took away only what the request does not ask for', async () => {
    await register(RIGHTS);
    const asked = await ask([READ]);
    await register({ git: READ });
    await allowApproval(app, agent, asked);
    expect(await codes()).toBe(1);
  });

  it('stores nothing of a realm file that registers rights for a client that is no agent type', async () => {
    for (const fields of [
      { is_agent: false, max_agent_mode: undefined },
      { max_agent_mode: undefined },
    ]) {
      const { code, stderr } = await seed({
        ...fields,
        registered_rights: RIGHTS,
      });
      expect(code).not.toBe(0);
      expect(stderr).toContain('/clients/0/registered_rights: ');
    }
    expect(
      await app.repositories.oauthClients.findByClientId(
        world.realm.id,
        agent.id
      )
    ).toBeUndefined();
  });
});
