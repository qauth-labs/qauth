import { createHash, randomUUID } from 'node:crypto';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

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
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { rgbaPng } from '../testing/png-fixtures';

/**
 * THE PUBLIC PROFILE OF AN AGENT (#1666; ADR-014 §13, ADR-016 §1 and §5),
 * against a real Postgres and Redis, one case per acceptance criterion:
 *
 * - the page and the JSON of a public agent carry the members of the profile, and
 *   neither carries an id, a scope, a client, a model or an address;
 * - a private agent is answered as a handle nobody has, in every form, and that of
 *   a disabled account is gone too;
 * - with two realms, each profile names its own realm's host, and a handle of one
 *   is 404 on the host of the other;
 * - markup is shown as text;
 * - the picture is a PNG with `nosniff`, and an agent with none has 404;
 * - a call over the limit is 429;
 * - with the switch off, each route answers like a path that does not exist.
 *
 * How the form is chosen, what is read for a private agent and what a database that
 * fails leaves behind are in `routes/agent-profile.test.ts`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const OTHER = { name: 'other', host: 'other.example.com' };
const BROWSER = 'text/html,application/xhtml+xml,*/*;q=0.8';
const JSON_TYPE = 'application/json';
const SETTINGS = ['DPOP_ENABLED', 'AUTHORITY_TREE_ENABLED'];
const PICTURE = rgbaPng(16, 8);

interface Realm {
  readonly id: string;
  readonly host: string;
}

/** What an agent of a case differs in from the one every case starts from. */
interface AgentTraits {
  readonly handle?: string;
  readonly displayName?: string;
  readonly description?: string;
  readonly profileVisibility?: 'public' | 'private';
  /** The name in its owner's profile; `null` for none. */
  readonly ownerName?: string | null;
}

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair;

beforeAll(async () => {
  if (!(await requireDockerOrSkip())) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
  for (const name of SETTINGS) delete process.env[name];
});

beforeEach((context) => {
  if (infra === undefined) context.skip();
});

/** A server on the suite's database, with the switch of the Authority Tree on or off. */
const boot = (on: boolean): Promise<BootedAuthServer> =>
  bootAuthServer({
    ...baseEnvironment(defined(infra), jwt),
    DPOP_ENABLED: 'true',
    AUTHORITY_TREE_ENABLED: String(on),
  });

/** The default realm, and the host it is served on. */
async function defaultRealm(app: FastifyInstance): Promise<Realm> {
  const { id, issuer } = defined(
    await app.repositories.realms.findByName(E2E_REALM_NAME)
  );
  return { id, host: new URL(defined(issuer ?? undefined)).host };
}

/** An agent of the realm with an owner of its own, a picture and a platform identity. */
async function agentIn(
  app: FastifyInstance,
  realm: Realm,
  { ownerName = 'Ada Lovelace', ...traits }: AgentTraits = {}
) {
  const { agents, agentAvatars, agentBindings, userAttributes } =
    app.repositories;
  const address = `owner-${randomUUID()}@example.com`;
  const ownerUserId = await registerPasswordAccount(
    app,
    address,
    E2E_PASSWORD,
    { host: realm.host }
  );
  if (ownerName !== null)
    await userAttributes.upsertMany(ownerUserId, [
      {
        source: 'self_reported',
        attrKey: 'name',
        attrValue: ownerName,
        verified: false,
        expiresAt: null,
      },
    ]);
  const agent = await agents.create(realm.id, {
    handle: 'release-bot',
    displayName: 'Release bot',
    description: 'Prepares the releases.',
    rootCeiling: { scopes: ['widgets:read'], rights: {} },
    ...traits,
    ownerUserId,
  });
  if (agent === 'handle_taken') throw new Error('the handle is taken');
  await agentAvatars.put(
    realm.id,
    agent.id,
    {
      width: 16,
      height: 8,
      image: PICTURE,
      sha256: createHash('sha256').update(PICTURE).digest('hex'),
    },
    null
  );
  const externalId = randomUUID();
  defined(
    await agentBindings.create(realm.id, agent.id, {
      platform: 'code-host',
      externalId,
      upstreamId: '1234567',
      externalLogin: 'release-bot[bot]',
      externalEmail: `${externalId}@users.example.com`,
      adapterRef: `key-${externalId}`,
      proof: {},
    })
  );
  return { agentId: agent.id, ownerUserId, address, externalId };
}

/** The answer, without what names the request itself. */
function comparable(
  { statusCode, headers, body }: LightMyRequestResponse,
  handle: string
) {
  const {
    date: _date,
    'x-request-id': _requestId,
    'x-ratelimit-remaining': _left,
    'x-ratelimit-reset': _reset,
    // It holds the nonces of this one answer.
    'content-security-policy': policy,
    ...kept
  } = headers;
  return {
    statusCode,
    headers: {
      ...kept,
      'content-security-policy': String(policy).replaceAll(
        /'nonce-[^']+'/g,
        'a nonce'
      ),
    },
    body: body
      .replaceAll(handle, '<handle>')
      .replaceAll(/"trace_id":"[^"]+"/g, '"trace_id"'),
  };
}

describe('the public profile of an agent (#1666, real containers)', () => {
  let server: BootedAuthServer | undefined;
  let home: Realm;
  const app = () => defined(server).app;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(true);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  beforeEach(async () => {
    await resetE2eState(app());
    home = await defaultRealm(app());
  });

  const open = (accept: string, handle = 'release-bot', at = home.host) =>
    app().inject({
      url: `/agents/${handle}`,
      headers: { host: at, accept },
    });
  const load = (handle = 'release-bot', at = home.host) =>
    app().inject({
      url: `/agents/${handle}/avatar.png`,
      headers: { host: at },
    });

  it('carries its members on the page and in JSON', async () => {
    await agentIn(app(), home);

    const json = await open(JSON_TYPE);
    expect(json.statusCode, json.body).toBe(200);
    expect(json.headers).toMatchObject({
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'public, max-age=60, must-revalidate',
    });
    expect(String(json.headers.vary)).toContain('Accept');
    const profile = json.json<{ avatar: string; statement: string }>();
    expect(profile).toEqual({
      format: 'qauth-agent-profile/1-rc.0',
      name: `release-bot@${home.host}`,
      displayName: 'Release bot',
      description: 'Prepares the releases.',
      avatar: expect.stringMatching(/\/agents\/release-bot\/avatar\.png$/),
      active: true,
      owner: { displayName: 'Ada Lovelace' },
      bindings: [{ platform: 'code-host', externalLogin: 'release-bot[bot]' }],
      statement: expect.stringContaining(
        'confirms no commit, message or action that names the agent elsewhere'
      ),
    });
    expect(new URL(profile.avatar).host).toBe(home.host);

    const page = await open(BROWSER);
    expect(page.statusCode, page.body).toBe(200);
    expect(page.headers['content-type']).toBe('text/html; charset=utf-8');
    for (const shown of [
      'Release bot',
      `release-bot@${home.host}`,
      'Prepares the releases.',
      '/agents/release-bot/avatar.png',
      'Ada Lovelace',
      'Active',
      'code-host',
      'release-bot[bot]',
      profile.statement,
    ])
      expect(page.body).toContain(shown);
  });

  it('carries no id, scope, client, model or address in either form', async () => {
    const { agentId, ownerUserId, address, externalId } = await agentIn(
      app(),
      home,
      { ownerName: null }
    );
    // As an admin or an import names an account, and not the person in their profile.
    await app().dbPool.query(
      `UPDATE users SET first_name = 'Augusta', last_name = 'King' WHERE id = $1`,
      [ownerUserId]
    );
    for (const accept of [BROWSER, JSON_TYPE]) {
      const { statusCode, body } = await open(accept);
      expect(statusCode, body).toBe(200);
      for (const hidden of [
        agentId,
        ownerUserId,
        address,
        externalId,
        '1234567',
        'Augusta',
        'King',
        'users.example.com',
        'widgets:read',
      ])
        expect(body).not.toContain(hidden);
      expect(body).not.toMatch(/tree_?id|jti|scope|client_?id|model/i);
    }
    expect((await open(JSON_TYPE)).json()).toMatchObject({
      owner: { displayName: null },
    });
    expect((await open(BROWSER)).body).toContain(
      'a verified account of this issuer'
    );
  });

  it('answers a private agent as a handle nobody has', async () => {
    await agentIn(app(), home, {
      handle: 'private-bot',
      profileVisibility: 'private',
    });
    for (const answered of [
      (handle: string) => open(BROWSER, handle),
      (handle: string) => open(JSON_TYPE, handle),
      (handle: string) => load(handle),
    ]) {
      const isPrivate = comparable(
        await answered('private-bot'),
        'private-bot'
      );
      // As long as the other, for the same Content-Length.
      const unknown = comparable(await answered('another-bot'), 'another-bot');
      expect(isPrivate.statusCode).toBe(404);
      expect(isPrivate).toEqual(unknown);
    }
  });

  it('has no page while its owner’s account is disabled', async () => {
    const { ownerUserId } = await agentIn(app(), home);
    for (const [enabled, statusCode] of [
      [false, 404],
      [true, 200],
    ] as const) {
      await app().dbPool.query('UPDATE users SET enabled = $2 WHERE id = $1', [
        ownerUserId,
        enabled,
      ]);
      for (const answer of [
        await open(BROWSER),
        await open(JSON_TYPE),
        await load(),
      ])
        expect(answer.statusCode).toBe(statusCode);
    }
  });

  it('is of the realm whose host is asked, and names that host', async () => {
    const { realm: created } =
      await app().repositories.realms.createWithPrimaryHost(
        { name: OTHER.name, issuer: `https://${OTHER.host}`, enabled: true },
        OTHER.host
      );
    const other = { id: created.id, host: OTHER.host };
    await agentIn(app(), home, { displayName: 'Of the first' });
    await agentIn(app(), other, { displayName: 'Of the other' });
    await agentIn(app(), other, { handle: 'only-there' });

    for (const [realm, displayName] of [
      [home, 'Of the first'],
      [other, 'Of the other'],
    ] as const) {
      const response = await open(JSON_TYPE, 'release-bot', realm.host);
      expect(response.json()).toMatchObject({
        name: `release-bot@${realm.host}`,
        displayName,
      });
      expect((await open(BROWSER, 'release-bot', realm.host)).body).toContain(
        `release-bot@${realm.host}`
      );
    }
    for (const answer of [
      await open(BROWSER, 'only-there'),
      await open(JSON_TYPE, 'only-there'),
      await load('only-there'),
    ])
      expect(answer.statusCode).toBe(404);
    expect((await load('only-there', other.host)).statusCode).toBe(200);
  });

  it('shows markup as text', async () => {
    await agentIn(app(), home, {
      displayName: '<script>alert("name")</script>',
      description: '<img src=x onerror=alert("description")>',
    });
    const { body } = await open(BROWSER);
    expect(body).not.toMatch(/<script|<img src=x/);
    expect(body).toContain(
      '&lt;script&gt;alert(&quot;name&quot;)&lt;/script&gt;'
    );
    expect(body).toContain(
      '&lt;img src=x onerror=alert(&quot;description&quot;)&gt;'
    );
  });

  it('serves the picture as a PNG that is not sniffed, and 404 without one', async () => {
    const { agentId } = await agentIn(app(), home);
    const picture = await load();
    expect(picture.statusCode).toBe(200);
    expect(picture.rawPayload.equals(PICTURE)).toBe(true);
    expect(picture.headers).toMatchObject({
      'content-type': 'image/png',
      'x-content-type-options': 'nosniff',
      'cache-control': 'public, max-age=60, must-revalidate',
    });

    await app().repositories.agentAvatars.delete(home.id, agentId);
    expect((await load()).statusCode).toBe(404);
    expect((await open(JSON_TYPE)).json()).toMatchObject({ avatar: null });
  });

  it('is 429 over the limit of an address, the picture by a count of its own', async () => {
    await agentIn(app(), home);
    // Read from the module graph the booted app loaded.
    const { PUBLIC_DOCUMENT_RATE_LIMIT } =
      await import('./helpers/realm-rate-limit');
    for (let n = 0; n < PUBLIC_DOCUMENT_RATE_LIMIT.max; n += 1)
      expect((await open(JSON_TYPE, 'nobody')).statusCode).toBe(404);
    const over = await open(JSON_TYPE);
    expect(over.statusCode, over.body).toBe(429);
    expect(Number(over.headers['retry-after'])).toBeGreaterThan(0);
    expect((await load()).statusCode).toBe(200);
  });
});

describe('the profile routes with the Authority Tree off (#1666, real containers)', () => {
  let server: BootedAuthServer | undefined;

  beforeAll(async () => {
    if (infra === undefined) return;
    server = await boot(false);
  }, 240_000);

  afterAll(async () => {
    await server?.close();
  });

  it('answer like a path that does not exist, for a public agent too', async () => {
    const { app } = defined(server);
    await resetE2eState(app);
    const home = await defaultRealm(app);
    await agentIn(app, home);
    const answer = async (url: string) => {
      const response = await app.inject({ url, headers: { host: home.host } });
      const { trace_id: _traceId, ...body } = response.json<{
        trace_id: string;
      }>();
      return {
        statusCode: response.statusCode,
        body: JSON.stringify(body).replaceAll(url, '<url>'),
      };
    };
    for (const path of ['/release-bot', '/release-bot/avatar.png']) {
      const off = await answer(`/agents${path}`);
      expect(off.statusCode).toBe(404);
      expect(off).toEqual(await answer(`/nowhere${path}`));
    }
  });
});
