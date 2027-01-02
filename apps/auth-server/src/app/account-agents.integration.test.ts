import { createHash, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import * as contract from '@qauth-labs/shared-account-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { PNG } from 'pngjs';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

/** How many pictures the booted servers gave to the picture thread. */
const thread = vi.hoisted(() => ({ pictures: 0 }));
type Reencoder = typeof import('./admin/images/png-reencoder');
vi.mock('./admin/images/png-reencoder', async (importOriginal) => ({
  ...(await importOriginal<Reencoder>()),
  reencodePngAside: async (
    ...given: Parameters<Reencoder['reencodePngAside']>
  ) => {
    thread.pictures += 1;
    // At the call: this factory runs once, and every boot has modules of its own,
    // whose error classes the routes look for.
    const { reencodePngAside } = await vi.importActual<Reencoder>(
      './admin/images/png-reencoder'
    );
    return reencodePngAside(...given);
  },
}));

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  signedInSession,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  chunkTypes,
  OTHER_FORMATS,
  rgbaPng,
  textChunk,
} from '../testing/png-fixtures';

/**
 * A PERSON'S AGENTS ON THE ACCOUNT API (#1664, their pictures #1675; ADR-014 §13,
 * ADR-015 Decisions 3, 6 and 8), against a real Postgres and Redis, one case per acceptance
 * criterion:
 *
 * - a verified account creates an agent and reads it back; an unverified one is
 *   refused and recorded once, whether `REQUIRE_VERIFIED_ACCOUNT` is on or off;
 * - another person's agent is 404 on every route;
 * - a token with `tree_id` is refused on every operation of the account and the
 *   developer contracts and on every `/api/*` alias, and one with `act` on every
 *   agent route;
 * - a change of the root ceiling only lowers it, a stale `If-Match` is refused,
 *   and the handle stays as it is from the first binding on;
 * - a call over a route's limit is 429, and a picture over it reaches no picture
 *   thread;
 * - a picture is stored as the server wrote it, without the chunks beside its
 *   pixels, and one that is no PNG or too large is refused;
 * - with the switch off, each route answers like a path that does not exist.
 *
 * The same rules over agents kept in memory, and how a body is checked, are in
 * `routes/account/agents.test.ts`. That an account with an agent is not deleted
 * is in `account-deletion.integration.test.ts` and
 * `admin-users-delete.integration.test.ts`; that a process of the `api` role
 * answers as a single one, in `database-users.integration.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..');
const AGENTS = `${contract.ACCOUNT_API_PREFIX}/agents`;
const MERGE_PATCH = 'application/merge-patch+json';
const SOME_ID = '0b9f7d4e-5c1a-4f7e-9d2b-3a6c8e1f0a42';
const CEILING = {
  scopes: ['openid', 'widgets:read'],
  rights: {
    'code-host': {
      locations: ['https://git.example.com/acme/widgets'],
      actions: ['contents:read', 'contents:write'],
    },
  },
};
const SETTINGS = ['DPOP_ENABLED', 'AUTHORITY_TREE_ENABLED'];

type Method = 'GET' | 'POST' | 'PATCH' | 'DELETE';

/** One operation of a contract: its method, its path with ids filled in, and its name. */
interface Operation {
  readonly method: Method;
  readonly url: string;
  readonly name: string;
  /** A body it takes, for one that reads its body before its token. */
  readonly body?: unknown;
}

const filled = (path: string) => path.replace(/\{[^}]+\}/g, SOME_ID);

/** Every operation an OpenAPI document of the repository lists under `prefix`. */
function operationsOf(file: string, prefix: string): Operation[] {
  const { paths } = JSON.parse(readFileSync(join(REPO_ROOT, file), 'utf8')) as {
    paths: Record<string, Record<string, unknown>>;
  };
  return Object.entries(paths)
    .filter(([path]) => path.startsWith(prefix))
    .flatMap(([path, item]) =>
      Object.keys(item).map((method) => ({
        method: method.toUpperCase() as Method,
        url: filled(path),
        name: `${method.toUpperCase()} ${path}`,
      }))
    );
}

const ACCOUNT_OPERATIONS: readonly Operation[] =
  contract.ACCOUNT_OPERATIONS.map(({ id, method, path }) => ({
    method: method.toUpperCase() as Method,
    url: `${contract.ACCOUNT_API_PREFIX}${filled(path)}`,
    name: id,
  }));
const DEVELOPER_OPERATIONS = operationsOf(
  'apps/docs-site/public/openapi-developer.json',
  '/developer/'
);
/**
 * The bodies of the aliases that take one: unlike the families, they check the
 * body before the token. A new alias with a body fails the test until it is here.
 */
const ALIAS_BODIES: Readonly<Record<string, unknown>> = {
  'POST /api/clients/': {
    name: 'App',
    redirectUris: ['https://app.example.com/callback'],
  },
  'PATCH /api/clients/{id}': { name: 'App' },
  'POST /api/clients/{clientId}/api-keys': { name: 'laptop' },
};
const ALIASES = operationsOf('apps/docs-site/public/openapi.json', '/api/').map(
  (operation) => ({ ...operation, body: ALIAS_BODIES[operation.name] })
);

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of [...SETTINGS, 'REQUIRE_VERIFIED_ACCOUNT'])
    delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** A server on the suite's database, with the switch of the Authority Tree on or off. */
function boot(
  on: boolean,
  settings: Record<string, string> = {}
): Promise<BootedAuthServer> {
  return bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    DPOP_ENABLED: 'true',
    AUTHORITY_TREE_ENABLED: String(on),
    ...settings,
  });
}

/** What the cases do on one booted server. */
function worldOf(app: () => FastifyInstance) {
  let accounts = 0;

  const realmId = async () =>
    defined(await app().repositories.realms.findByName(E2E_REALM_NAME)).id;

  /** A password account, its address confirmed unless it says otherwise. */
  const person = (emailVerified = true) =>
    registerPasswordAccount(
      app(),
      `agents-${++accounts}-${randomUUID()}@example.com`,
      E2E_PASSWORD,
      { emailVerified }
    );

  /** A token of the person for an API family, of a sign-in a moment ago. */
  async function token(
    userId: string,
    claims: {
      aud?: string;
      clientId?: string;
      scope?: string;
      treeId?: string;
      act?: { sub: string };
    } = {}
  ): Promise<string> {
    const realm = await realmId();
    const authTime = (Math.floor(Date.now() / 1000) - 5) * 1000;
    const session = {
      sid: await signedInSession(app(), realm, userId, { authTime }),
    };
    return signTestAccessToken(
      app(),
      { id: realm },
      {
        sub: userId,
        clientId: 'account-console',
        aud: contract.ACCOUNT_API_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        authTime,
        amr: ['pwd'],
        ...session,
        ...claims,
      }
    );
  }

  function call(
    bearer: string,
    method: Method,
    url: string,
    {
      body,
      ifMatch,
      mediaType = method === 'PATCH' ? MERGE_PATCH : 'application/json',
    }: { body?: unknown; ifMatch?: string; mediaType?: string } = {}
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method,
      url,
      headers: {
        authorization: `Bearer ${bearer}`,
        ...(ifMatch === undefined ? {} : { 'if-match': ifMatch }),
        ...(body === undefined ? {} : { 'content-type': mediaType }),
      },
      ...(body === undefined ? {} : { payload: JSON.stringify(body) }),
    });
  }

  /** Create an agent with `bearer`: its id, its path and its `ETag`. */
  async function agentOf(
    bearer: string,
    rest: Record<string, unknown> = {}
  ): Promise<{ id: string; url: string; etag: string }> {
    const response = await call(bearer, 'POST', AGENTS, {
      body: { handle: 'release-bot', displayName: 'Release bot', ...rest },
    });
    expect(response.statusCode, response.body).toBe(201);
    const { id } = response.json<{ id: string }>();
    return {
      id,
      url: `${AGENTS}/${id}`,
      etag: String(response.headers.etag),
    };
  }

  /** The events about the person whose name starts with `user.agent_`, in order. */
  async function agentEvents(userId: string) {
    const { rows } = await app().dbPool.query<{ type: string; data: unknown }>(
      `SELECT type, data FROM events
        WHERE subject_id = $1 AND type LIKE 'urn:qauth:event:user.agent\\_%' ORDER BY seq`,
      [userId]
    );
    return rows.map(({ type, data }) => ({
      name: type.replace('urn:qauth:event:', '').replace(':v1-rc.0', ''),
      data,
    }));
  }

  return { realmId, person, token, call, agentOf, agentEvents };
}

/** The body of an upload of `picture`. */
const pictured = (picture: Buffer) => ({ image: picture.toString('base64') });

/** Every route of an agent, with a body it takes. */
const agentRoutes = (url: string) =>
  [
    ['GET', AGENTS, undefined],
    ['POST', AGENTS, { handle: 'another', displayName: 'Another' }],
    ['GET', url, undefined],
    ['PATCH', url, { displayName: 'Changed' }],
    ['POST', `${url}/deactivate`, undefined],
    ['POST', `${url}/reactivate`, undefined],
    ['POST', `${url}/avatar`, pictured(rgbaPng(2, 2))],
    ['DELETE', `${url}/avatar`, undefined],
  ] as const;

describe.each(['true', 'false'])(
  'who may own an agent, with REQUIRE_VERIFIED_ACCOUNT=%s (#1664, real containers)',
  (requireVerified) => {
    let server: BootedAuthServer | undefined;
    const world = worldOf(() => defined(server).app);

    beforeAll(async () => {
      if (infra === undefined) return;
      server = await boot(true, { REQUIRE_VERIFIED_ACCOUNT: requireVerified });
    }, 240_000);

    afterAll(async () => {
      await server?.close();
    });

    beforeEach(async () => {
      await resetE2eState(defined(server).app);
    });

    it('is a verified account, which reads its agent back', async () => {
      const owner = await world.person();
      const bearer = await world.token(owner);
      const { id, url, etag } = await world.agentOf(bearer, {
        description: 'Prepares the releases.',
        profileVisibility: 'private',
        rootCeiling: CEILING,
      });

      const read = await world.call(bearer, 'GET', url);
      expect(read.statusCode, read.body).toBe(200);
      expect(read.headers.etag).toBe(etag);
      expect(read.headers['cache-control']).toBe('no-store');
      expect(read.json()).toMatchObject({
        id,
        handle: 'release-bot',
        handleFixed: false,
        displayName: 'Release bot',
        description: 'Prepares the releases.',
        profileVisibility: 'private',
        active: true,
        rootCeiling: CEILING,
      });
      expect((await world.call(bearer, 'GET', AGENTS)).json()).toEqual({
        items: [read.json()],
        nextCursor: null,
      });
      expect(await world.agentEvents(owner)).toEqual([
        {
          name: 'user.agent_created',
          data: { agentId: id, handle: 'release-bot' },
        },
      ]);
    });

    it('is no account whose address was never confirmed, which is recorded once', async () => {
      const unverified = await world.person(false);
      const bearer = await world.token(unverified);
      const response = await world.call(bearer, 'POST', AGENTS, {
        body: { handle: 'release-bot', displayName: 'Release bot' },
      });
      expect(response.statusCode, response.body).toBe(403);
      expect(response.json()).toMatchObject({ code: 'forbidden' });
      expect(await world.agentEvents(unverified)).toEqual([
        {
          name: 'user.agent_ownership_refused',
          data: {
            action: 'agent_creation',
            reason: 'account_not_verified',
            primaryIdentity: 'password',
          },
        },
      ]);
      expect((await world.call(bearer, 'GET', AGENTS)).json()).toMatchObject({
        items: [],
      });
    });
  }
);

describe('the agents of a person (#1664, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let owner: string;
  let bearer: string;
  const app = () => defined(server).app;
  const world = worldOf(app);

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app());
    owner = await world.person();
    bearer = await world.token(owner);
  });

  it('are 404 to anybody else on every route, and stay as they are', async () => {
    const { id, url, etag } = await world.agentOf(bearer);
    const before = (await world.call(bearer, 'GET', url)).json();
    const stranger = await world.token(await world.person());

    for (const [method, path, body] of agentRoutes(url).slice(2)) {
      for (const target of [path, path.replace(id, randomUUID())]) {
        const response = await world.call(stranger, method, target, {
          body,
          ifMatch: etag,
        });
        expect(response.statusCode, `${method} ${target}`).toBe(404);
        expect(response.json()).toMatchObject({ code: 'not_found' });
      }
    }
    expect((await world.call(stranger, 'GET', AGENTS)).json()).toMatchObject({
      items: [],
    });
    expect((await world.call(bearer, 'GET', url)).json()).toEqual(before);
  });

  it('are no agent’s to read or change: its tokens are refused on every route', async () => {
    const { url, etag } = await world.agentOf(bearer);
    const ofTree = await world.token(owner, { treeId: randomUUID() });
    const delegated = await world.token(owner, { act: { sub: 'an-agent' } });
    for (const [method, path, body] of agentRoutes(url)) {
      const options = { body, ifMatch: etag };
      const inTree = await world.call(ofTree, method, path, options);
      expect(inTree.statusCode, `${method} ${path}`).toBe(401);
      expect(inTree.json()).toMatchObject({ code: 'invalid_access_token' });
      const acting = await world.call(delegated, method, path, options);
      expect(acting.statusCode, `${method} ${path}`).toBe(403);
      expect(acting.json()).toMatchObject({ code: 'delegated_token_refused' });
    }
    expect((await world.agentEvents(owner)).map(({ name }) => name)).toEqual([
      'user.agent_created',
    ]);
  });

  it('take a lower ceiling, and store nothing of a change that adds to it', async () => {
    const { url, etag } = await world.agentOf(bearer, {
      rootCeiling: CEILING,
    });
    const change = (rootCeiling: unknown, ifMatch: string) =>
      world.call(bearer, 'PATCH', url, {
        ifMatch,
        body: { displayName: 'Changed', rootCeiling },
      });
    for (const [what, wider] of [
      ['a scope', { scopes: [...CEILING.scopes, 'widgets:write'] }],
      [
        'a location',
        {
          rights: {
            'code-host': { locations: ['https://git.example.com/acme'] },
          },
        },
      ],
      ['an action', { rights: { 'code-host': { actions: ['admin'] } } }],
    ] as const) {
      const response = await change(wider, etag);
      expect(response.statusCode, what).toBe(422);
      const read = await world.call(bearer, 'GET', url);
      expect(read.headers.etag, what).toBe(etag);
      expect(read.json(), what).toMatchObject({
        displayName: 'Release bot',
        rootCeiling: CEILING,
      });
    }

    const lowered = await change(
      {
        scopes: ['openid'],
        rights: { 'code-host': { actions: ['contents:read'] } },
      },
      etag
    );
    expect(lowered.statusCode, lowered.body).toBe(200);
    const read = await world.call(bearer, 'GET', url);
    expect(read.json()).toMatchObject({
      displayName: 'Changed',
      rootCeiling: {
        scopes: ['openid'],
        rights: {
          'code-host': {
            locations: CEILING.rights['code-host'].locations,
            actions: ['contents:read'],
          },
        },
      },
    });
  });

  it('are changed once per version, also by two calls at the same time', async () => {
    const { url, etag } = await world.agentOf(bearer);
    const rename = (displayName: string) =>
      world.call(bearer, 'PATCH', url, {
        ifMatch: etag,
        body: { displayName },
      });
    const both = await Promise.all([rename('First'), rename('Second')]);
    expect(both.map(({ statusCode }) => statusCode).sort()).toEqual([200, 412]);
    const stale = await rename('Third');
    expect(stale.statusCode).toBe(412);
    expect(stale.json()).toMatchObject({ code: 'precondition_failed' });
    expect(
      (await world.agentEvents(owner)).filter(
        ({ name }) => name === 'user.agent_changed'
      )
    ).toHaveLength(1);
  });

  it('change their handle until the first binding, and keep it from then on', async () => {
    const { id, url, etag } = await world.agentOf(bearer);
    const renamed = await world.call(bearer, 'PATCH', url, {
      ifMatch: etag,
      body: { handle: 'builder' },
    });
    expect(renamed.statusCode, renamed.body).toBe(200);
    expect(renamed.json()).toMatchObject({ handle: 'builder' });

    await app().dbPool.query(
      `INSERT INTO agent_bindings (agent_id, realm_id, platform, external_id, adapter_ref, proof)
       VALUES ($1, $2, 'code-host', '1', 'main', '{}')`,
      [id, await world.realmId()]
    );
    const bound = await world.call(bearer, 'GET', url);
    expect(bound.json()).toMatchObject({ handleFixed: true });
    const ifMatch = String(bound.headers.etag);
    const refused = await world.call(bearer, 'PATCH', url, {
      ifMatch,
      body: { handle: 'other', displayName: 'Changed' },
    });
    expect(refused.statusCode, refused.body).toBe(409);
    expect(refused.json()).toMatchObject({ code: 'conflict' });
    expect((await world.call(bearer, 'GET', url)).json()).toEqual(bound.json());
  });

  it('never share a handle, also when two people take it at the same time', async () => {
    const neighbour = await world.token(await world.person());
    const answers = await Promise.all(
      [bearer, neighbour].map((by) =>
        world.call(by, 'POST', AGENTS, {
          body: { handle: 'release-bot', displayName: 'Release bot' },
        })
      )
    );
    expect(answers.map(({ statusCode }) => statusCode).sort()).toEqual([
      201, 409,
    ]);
  });

  it('leave the handle they had before a change to others', async () => {
    const { url, etag } = await world.agentOf(bearer);
    const renamed = await world.call(bearer, 'PATCH', url, {
      ifMatch: etag,
      body: { handle: 'builder' },
    });
    expect(renamed.statusCode, renamed.body).toBe(200);
    await world.agentOf(await world.token(await world.person()));
  });

  it('are a hundred at most for one person, also when two are created at the same time', async () => {
    const { MAX_AGENTS_PER_PERSON } = await import('./helpers/account-agents');
    const realm = await world.realmId();
    for (let n = 1; n < MAX_AGENTS_PER_PERSON; n += 1)
      await app().repositories.agents.create(realm, {
        handle: `agent-${n}`,
        displayName: 'One of many',
        ownerUserId: owner,
      });
    const create = (handle: string) =>
      world.call(bearer, 'POST', AGENTS, {
        body: { handle, displayName: 'One more' },
      });
    const both = await Promise.all([create('last-one'), create('one-more')]);
    expect(both.map(({ statusCode }) => statusCode).sort()).toEqual([201, 403]);
    expect(await app().repositories.agents.countByOwner(realm, owner)).toBe(
      MAX_AGENTS_PER_PERSON
    );
    await world.agentOf(await world.token(await world.person()));
  });

  it('are switched off and on, each recorded once', async () => {
    const { id, url } = await world.agentOf(bearer);
    for (const [verb, active] of [
      ['deactivate', false],
      ['deactivate', false],
      ['reactivate', true],
    ] as const) {
      const response = await world.call(bearer, 'POST', `${url}/${verb}`);
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toMatchObject({ id, active });
    }
    const data = { agentId: id, handle: 'release-bot' };
    expect(await world.agentEvents(owner)).toEqual([
      { name: 'user.agent_created', data },
      { name: 'user.agent_deactivated', data },
      { name: 'user.agent_reactivated', data },
    ]);
  });

  it('are counted by person: a call over the route’s limit is 429', async () => {
    // Read from the module graph the booted app loaded.
    const { AGENT_PERSON_LIMITS } =
      await import('./helpers/account-agent-limits');
    const { max } = AGENT_PERSON_LIMITS['account.agents.create'];
    for (let n = 0; n < max; n += 1) {
      const response = await world.call(bearer, 'POST', AGENTS, { body: {} });
      expect(response.statusCode).toBe(400);
    }
    const over = await world.call(bearer, 'POST', AGENTS, {
      body: { handle: 'release-bot', displayName: 'Release bot' },
    });
    expect(over.statusCode, over.body).toBe(429);
    expect(Number(over.headers['retry-after'])).toBeGreaterThan(0);
    expect((await world.call(bearer, 'GET', AGENTS)).json()).toMatchObject({
      items: [],
    });
    const neighbour = await world.token(await world.person());
    await world.agentOf(neighbour);
  });

  describe('the picture of one (#1675)', () => {
    const MARKER = 'qauth-agent-avatar-marker-7d20c1';

    /** The stored PNG of an agent's picture, and its SHA-256. */
    const storedOf = async (id: string) =>
      app().repositories.agentAvatars.findImage(await world.realmId(), id);
    const upload = (url: string, picture: Buffer) =>
      world.call(bearer, 'POST', `${url}/avatar`, { body: pictured(picture) });

    it('is stored as the server wrote it: the pixels that were sent, and no chunk beside them', async () => {
      const { id, url } = await world.agentOf(bearer);
      const sent = rgbaPng(40, 24, {
        before: [textChunk('Comment', MARKER)],
        trailing: Buffer.from(MARKER, 'latin1'),
      });
      const response = await upload(url, sent);
      expect(response.statusCode, response.body).toBe(200);

      const stored = defined(await storedOf(id));
      expect(stored.image.equals(sent)).toBe(false);
      expect(chunkTypes(stored.image)).toEqual(['IHDR', 'IDAT', 'IEND']);
      expect(stored.image.includes(MARKER)).toBe(false);
      // The same pixels in a file without the rest: pngjs reads no bytes after IEND.
      const pixels = PNG.sync.read(rgbaPng(40, 24)).data;
      expect(PNG.sync.read(stored.image).data.equals(pixels)).toBe(true);
      const sha256 = createHash('sha256').update(stored.image).digest('hex');
      expect(stored.sha256).toBe(sha256);
      expect(response.json()).toMatchObject({
        width: 40,
        height: 24,
        size: stored.image.length,
        sha256,
      });
      expect((await world.agentEvents(owner)).at(-1)).toEqual({
        name: 'user.agent_avatar_uploaded',
        data: { agentId: id, handle: 'release-bot', sha256 },
      });
    });

    it('is one: each upload takes the place of the last, also of one at the same time, until it is removed', async () => {
      const { id, url } = await world.agentOf(bearer);
      const both = await Promise.all([
        upload(url, rgbaPng(4, 4)),
        upload(url, rgbaPng(6, 6)),
      ]);
      expect(both.map(({ statusCode }) => statusCode)).toEqual([200, 200]);
      const { sha256 } = defined(await storedOf(id));
      expect(
        both.map((response) => response.json<{ sha256: string }>().sha256)
      ).toContain(sha256);

      const removed = await world.call(bearer, 'DELETE', `${url}/avatar`);
      expect(removed.statusCode, removed.body).toBe(204);
      expect(await storedOf(id)).toBeUndefined();
      const again = await world.call(bearer, 'DELETE', `${url}/avatar`);
      expect(again.statusCode).toBe(404);
      const recorded = await world.agentEvents(owner);
      expect(recorded.map(({ name }) => name)).toEqual([
        'user.agent_created',
        'user.agent_avatar_uploaded',
        'user.agent_avatar_uploaded',
        'user.agent_avatar_removed',
      ]);
      expect(recorded.at(-1)?.data).toEqual({
        agentId: id,
        handle: 'release-bot',
        sha256,
      });
    });

    it('is no SVG, no JPEG and nothing over 512 KiB', async () => {
      const { id, url } = await world.agentOf(bearer);
      for (const type of ['image/svg+xml', 'image/jpeg'] as const) {
        const refused = await upload(url, OTHER_FORMATS[type]);
        expect(refused.statusCode, type).toBe(422);
        expect(refused.json(), type).toMatchObject({
          code: 'unprocessable_content',
          errors: [{ pointer: '/image', reason: 'invalid_format' }],
        });
      }
      const small = rgbaPng(8, 8);
      const before = thread.pictures;
      // The first is over the picture's limit, the second over the body's.
      for (const length of [512 * 1024 + 1, 700 * 1024]) {
        const padded = Buffer.concat([
          small,
          Buffer.alloc(length - small.length),
        ]);
        const refused = await upload(url, padded);
        expect(refused.statusCode, String(length)).toBe(413);
        expect(refused.json()).toMatchObject({ code: 'content_too_large' });
      }
      expect(thread.pictures).toBe(before);
      expect(await storedOf(id)).toBeUndefined();
      expect((await world.agentEvents(owner)).map(({ name }) => name)).toEqual([
        'user.agent_created',
      ]);
    });

    it('over the limit of the route is 429, and reaches no picture thread', async () => {
      const { url } = await world.agentOf(bearer);
      // Read from the module graph the booted app loaded.
      const { AGENT_PERSON_LIMITS } =
        await import('./helpers/account-agent-limits');
      const { max } = AGENT_PERSON_LIMITS['account.agents.avatar.upload'];
      const before = thread.pictures;
      for (let n = 0; n < max; n += 1)
        expect((await upload(url, rgbaPng(2, 2))).statusCode).toBe(200);
      expect(thread.pictures).toBe(before + max);
      const over = await upload(url, rgbaPng(2, 2));
      expect(over.statusCode, over.body).toBe(429);
      expect(Number(over.headers['retry-after'])).toBeGreaterThan(0);
      expect(thread.pictures).toBe(before + max);
    });
  });

  describe('a token of an Authority Tree', () => {
    const developer = {
      aud: 'urn:qauth:aud:developer:v1-rc.1',
      clientId: 'system',
      scope: 'qauth:developer:read qauth:developer:write',
    };

    it.each([
      ['the account contract', ACCOUNT_OPERATIONS, {}, 30],
      ['the developer contract', DEVELOPER_OPERATIONS, developer, 20],
      ['the `/api/*` aliases', ALIASES, developer, 8],
    ] as const)(
      'is refused on every operation of %s',
      async (_what, operations, claims, atLeast) => {
        expect(operations.length).toBeGreaterThanOrEqual(atLeast);
        // A root's token from before #1700, which has no act chain, and one with.
        const tokens = [
          await world.token(owner, { ...claims, treeId: randomUUID() }),
          await world.token(owner, {
            ...claims,
            treeId: randomUUID(),
            act: { sub: 'an-agent' },
          }),
        ];
        const ordinary = await world.token(owner, claims);
        for (const { method, url, name, body } of operations as Operation[]) {
          for (const ofTree of tokens) {
            const response = await world.call(ofTree, method, url, {
              body,
              mediaType: 'application/json',
            });
            expect(response.statusCode, `${name}: ${response.body}`).toBe(401);
            expect(response.json(), name).toMatchObject({
              code: 'invalid_access_token',
            });
          }
          if (method !== 'GET') continue;
          // The same token in no tree is let in, so it is the tree that counts.
          const response = await world.call(ordinary, method, url);
          expect([200, 400, 404], `${name}: ${response.body}`).toContain(
            response.statusCode
          );
        }
      }
    );
  });
});

describe('with AUTHORITY_TREE_ENABLED=false (#1664, real containers)', () => {
  let server: BootedAuthServer | undefined;
  const app = () => defined(server).app;
  const world = worldOf(app);

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(false);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app());
  });

  it('answers each agent route like a path that does not exist', async () => {
    const bearer = await world.token(await world.person());
    const withoutRequest = (response: LightMyRequestResponse, url: string) => {
      const { trace_id: _trace, ...rest } =
        response.json<Record<string, unknown>>();
      return JSON.parse(
        JSON.stringify({ status: response.statusCode, ...rest }).replaceAll(
          url,
          '<the path>'
        )
      ) as unknown;
    };
    for (const [method, url, body] of agentRoutes(`${AGENTS}/${SOME_ID}`)) {
      const nowhere = url.replace('/agents', '/nothing-here');
      const options = { body, ifMatch: '*' };
      const answer = await world.call(bearer, method, url, options);
      const unknown = await world.call(bearer, method, nowhere, options);
      expect(answer.statusCode, `${method} ${url}`).toBe(404);
      expect(withoutRequest(answer, url)).toEqual(
        withoutRequest(unknown, nowhere)
      );
    }
  });

  it('reads no `tree_id`: a token that carries one is any other token', async () => {
    const owner = await world.person();
    const ofTree = await world.token(owner, { treeId: randomUUID() });
    const response = await world.call(
      ofTree,
      'GET',
      `${contract.ACCOUNT_API_PREFIX}/sign-in-methods`
    );
    expect(response.statusCode, response.body).toBe(200);
  });
});
