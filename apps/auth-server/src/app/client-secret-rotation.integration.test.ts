import { randomUUID } from 'node:crypto';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  developerPortalToken,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * CLIENT SECRET ROTATION WITH TWO ACTIVE SECRETS (#606), against a real
 * Postgres and Redis, one case per acceptance criterion:
 *
 * - two active secrets both authenticate, and a third is refused;
 * - a retired secret answers `invalid_client`, and the other still works;
 * - the last use moves only for the secret that was presented;
 * - a client of another developer, or of another realm, is 404;
 * - no answer, log line or event carries a secret's value or its hash;
 * - the deprecated `regenerate-secret` adds a second secret, and retires the
 *   older ones only when asked;
 * - end to end through the developer portal's own server code: add a second
 *   secret, move the app to it, retire the first.
 *
 * Every log line the server writes, from `debug` up, is kept for the case
 * that reads them. The server listens on a real port, its issuer naming it, so
 * the portal's `fetch` reaches the default realm's host.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const DEVELOPER = '/developer/v1-rc.1';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const REPO_ROOT = join(__dirname, '..', '..', '..', '..');
const HEX_SECRET = /^[0-9a-f]{64}$/;

/** A free TCP port on this host, for the issuer the server listens under. */
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  if (address === null || typeof address === 'string')
    throw new Error('no port');
  return address.port;
}

interface SecretRow {
  id: string;
  realm_id: string;
  slot: number;
  secret_hash: string;
  label: string;
  last_used_at: string | null;
}

describe('client secret rotation with two active secrets (#606, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let origin = '';
  let dockerUp = false;
  let accounts = 0;
  /** Every line the server logged, `debug` and up. */
  const logged: string[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    const port = await freePort();
    origin = `http://localhost:${port}`;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        JWT_ISSUER: origin,
        REGISTER_CLIENT_RATE_LIMIT: '10000',
      },
      { logStream: { write: (line) => logged.push(line) }, logLevel: 'debug' }
    );
    await booted.app.listen({ host: 'localhost', port });
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    logged.length = 0;
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function realmId(): Promise<string> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    return realm.id;
  }

  interface Developer {
    readonly userId: string;
    readonly email: string;
    readonly token: string;
  }

  /** A verified account, with the developer portal's token for it. */
  async function developer(): Promise<Developer> {
    const email = `secrets-${++accounts}-${Date.now()}@example.com`;
    const userId = await registerPasswordAccount(app(), email);
    return { userId, email, token: await developerPortalToken(app(), userId) };
  }

  interface Machine {
    /** The row id the developer API names the client by. */
    readonly id: string;
    /** The OAuth `client_id`. */
    readonly clientId: string;
    /** The secret it was registered with. */
    readonly secret: string;
  }

  /** A confidential client_credentials client of `owner`, in `realm` (the default one when unset). */
  async function machine(owner: Developer, realm?: string): Promise<Machine> {
    const clientId = `machine-${randomUUID()}`;
    const secret = randomUUID().replaceAll('-', '').repeat(2);
    const row = await app().repositories.oauthClients.create({
      realmId: realm ?? (await realmId()),
      clientId,
      clientSecretHash: await app().passwordHasher.hashPassword(secret),
      tokenEndpointAuthMethod: 'client_secret_basic',
      name: 'Batch reports',
      redirectUris: [],
      scopes: ['read'],
      grantTypes: ['client_credentials'],
      developerId: owner.userId,
      enabled: true,
      requirePkce: false,
    } as Parameters<
      FastifyInstance['repositories']['oauthClients']['create']
    >[0]);
    return { id: row.id, clientId, secret };
  }

  /** A second realm, whose clients the default realm's developers never reach. */
  async function otherRealm(): Promise<string> {
    const host = `other-${randomUUID().slice(0, 8)}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      {
        name: `other-${randomUUID()}`,
        issuer: `https://${host}`,
        enabled: true,
      },
      host
    );
    return realm.id;
  }

  function call(
    method: 'GET' | 'POST' | 'DELETE',
    url: string,
    token: string,
    payload?: unknown
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method,
      url,
      headers: { authorization: `Bearer ${token}` },
      ...(payload === undefined ? {} : { payload: payload as object }),
    });
  }

  const secretsPath = (client: Machine) =>
    `${DEVELOPER}/clients/${client.id}/secrets`;

  /** Add a secret through the developer API; its one-time value and its id. */
  async function addSecret(
    owner: Developer,
    client: Machine,
    label?: string
  ): Promise<{ id: string; value: string; response: LightMyRequestResponse }> {
    const response = await call(
      'POST',
      secretsPath(client),
      owner.token,
      label === undefined ? {} : { label }
    );
    expect(response.statusCode, response.body).toBe(201);
    const body = response.json<{ id: string; client_secret: string }>();
    expect(body.client_secret).toMatch(HEX_SECRET);
    return { id: body.id, value: body.client_secret, response };
  }

  /** A client_credentials token request with HTTP Basic client authentication. */
  function tokenWith(
    client: Machine,
    secret: string
  ): Promise<LightMyRequestResponse> {
    const basic = Buffer.from(
      `${encodeURIComponent(client.clientId)}:${encodeURIComponent(secret)}`
    ).toString('base64');
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { ...FORM, authorization: `Basic ${basic}` },
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        scope: 'read',
      }).toString(),
    });
  }

  async function expectAccepted(
    client: Machine,
    secret: string
  ): Promise<void> {
    const response = await tokenWith(client, secret);
    expect(response.statusCode, response.body).toBe(200);
    expect(response.json<{ access_token: string }>().access_token).toEqual(
      expect.any(String)
    );
  }

  async function expectInvalidClient(
    client: Machine,
    secret: string
  ): Promise<void> {
    const response = await tokenWith(client, secret);
    expect(response.statusCode, response.body).toBe(401);
    expect(response.json()).toMatchObject({ error: 'invalid_client' });
  }

  /** The client's stored secrets, oldest slot first. */
  async function storedSecrets(client: Machine): Promise<SecretRow[]> {
    const { rows } = await app().dbPool.query<SecretRow>(
      `SELECT id, realm_id, slot, secret_hash, label, last_used_at::text
         FROM oauth_client_secrets WHERE client_id = $1 ORDER BY slot`,
      [client.id]
    );
    return rows;
  }

  /** The secret the client was registered with, as the migration's trigger stored it. */
  async function firstSecretId(client: Machine): Promise<string> {
    const [first] = await storedSecrets(client);
    if (first === undefined) throw new Error('the client holds no secret');
    return first.id;
  }

  it('lets two active secrets authenticate the client, and refuses a third', async () => {
    const owner = await developer();
    const client = await machine(owner);
    const second = await addSecret(owner, client, 'December');

    await expectAccepted(client, client.secret);
    await expectAccepted(client, second.value);

    const third = await call('POST', secretsPath(client), owner.token, {});
    expect(third.statusCode, third.body).toBe(409);
    expect(third.json()).toMatchObject({ code: 'conflict' });
    expect(await storedSecrets(client)).toHaveLength(2);

    // The deprecated route, asked to keep the others, is held to the same two.
    const regenerated = await call(
      'POST',
      `${DEVELOPER}/clients/${client.id}/regenerate-secret`,
      owner.token,
      { retireOlder: false }
    );
    expect(regenerated.statusCode, regenerated.body).toBe(409);
    expect(await storedSecrets(client)).toHaveLength(2);
  });

  it('answers invalid_client for a retired secret, keeps the other working, and keeps the last one', async () => {
    const owner = await developer();
    const client = await machine(owner);
    const second = await addSecret(owner, client);
    const first = await firstSecretId(client);

    const retired = await call(
      'DELETE',
      `${secretsPath(client)}/${first}`,
      owner.token
    );
    expect(retired.statusCode, retired.body).toBe(204);

    await expectInvalidClient(client, client.secret);
    await expectAccepted(client, second.value);

    // The secret left is the client's only one: it cannot be retired.
    const last = await call(
      'DELETE',
      `${secretsPath(client)}/${second.id}`,
      owner.token
    );
    expect(last.statusCode, last.body).toBe(409);
    expect(last.json()).toMatchObject({ code: 'conflict' });
    await expectAccepted(client, second.value);

    // A secret retired already is not found.
    const again = await call(
      'DELETE',
      `${secretsPath(client)}/${first}`,
      owner.token
    );
    expect(again.statusCode, again.body).toBe(404);
  });

  it('moves the last use only of the secret that was presented', async () => {
    const owner = await developer();
    const client = await machine(owner);
    const second = await addSecret(owner, client);

    await expectAccepted(client, second.value);

    const byId = new Map(
      (await storedSecrets(client)).map((row) => [row.id, row])
    );
    expect(byId.get(second.id)?.last_used_at).not.toBeNull();
    expect(byId.get(await firstSecretId(client))?.last_used_at).toBeNull();

    const listed = await call('GET', secretsPath(client), owner.token);
    expect(listed.statusCode, listed.body).toBe(200);
    const items = listed.json<{
      items: Array<{ id: string; lastUsedAt: string | null }>;
      nextCursor: string | null;
    }>();
    expect(items.nextCursor).toBeNull();
    expect(
      items.items.map((item) => [item.id, item.lastUsedAt !== null])
    ).toEqual([
      [second.id, true],
      [await firstSecretId(client), false],
    ]);

    // A wrong secret moves neither.
    const before = await storedSecrets(client);
    await expectInvalidClient(client, 'f'.repeat(64));
    expect(await storedSecrets(client)).toEqual(before);
  });

  it("answers 404 for another developer's client and for a client of another realm", async () => {
    const alice = await developer();
    const bob = await developer();
    const aliceClient = await machine(alice);
    const secretId = await firstSecretId(aliceClient);

    const answers = [
      await call('GET', secretsPath(aliceClient), bob.token),
      await call('POST', secretsPath(aliceClient), bob.token, {}),
      await call(
        'DELETE',
        `${secretsPath(aliceClient)}/${secretId}`,
        bob.token
      ),
    ];

    // Alice's own client of another realm is not hers on this realm's host.
    const elsewhere = await machine(alice, await otherRealm());
    answers.push(
      await call('GET', secretsPath(elsewhere), alice.token),
      await call('POST', secretsPath(elsewhere), alice.token, {}),
      await call(
        'DELETE',
        `${secretsPath(elsewhere)}/${await firstSecretId(elsewhere)}`,
        alice.token
      )
    );

    // A secret of one of Alice's clients, named under another of hers.
    const aliceOther = await machine(alice);
    answers.push(
      await call(
        'DELETE',
        `${secretsPath(aliceOther)}/${secretId}`,
        alice.token
      )
    );

    for (const answer of answers) {
      expect(answer.statusCode, answer.body).toBe(404);
      expect(answer.json()).toMatchObject({ code: 'not_found' });
    }
    expect(await storedSecrets(aliceClient)).toHaveLength(1);
    expect(await storedSecrets(elsewhere)).toHaveLength(1);
    expect(await storedSecrets(aliceOther)).toHaveLength(1);
  });

  it('puts no secret value or hash in any answer, log line or event', async () => {
    const owner = await developer();
    const client = await machine(owner);
    const second = await addSecret(owner, client, 'Rotation');
    const first = await firstSecretId(client);
    const hashes = (await storedSecrets(client)).map((row) => row.secret_hash);

    const answers = [
      await call('GET', secretsPath(client), owner.token),
      await call('GET', `${DEVELOPER}/clients/${client.id}`, owner.token),
      await tokenWith(client, client.secret),
      await tokenWith(client, second.value),
      await tokenWith(client, 'f'.repeat(64)),
      await call('DELETE', `${secretsPath(client)}/${first}`, owner.token),
      await call('DELETE', `${secretsPath(client)}/${second.id}`, owner.token),
    ];
    // The add answers its own value once, and nothing else secret.
    expect(second.response.body).not.toContain(client.secret);

    const { rows: events } = await app().dbPool.query<{
      type: string;
      data: unknown;
    }>(
      `SELECT type, data FROM events WHERE realm_id = $1 AND subject_id = $2 ORDER BY seq`,
      [await realmId(), client.clientId]
    );
    expect(events).toEqual(
      expect.arrayContaining([
        {
          type: 'urn:qauth:event:client.secret_added:v1-rc.0',
          data: { secretId: second.id },
        },
        {
          type: 'urn:qauth:event:client.secret_retired:v1-rc.0',
          data: { secretId: first },
        },
      ])
    );
    const { rows: everything } = await app().dbPool.query<{ text: string }>(
      `SELECT data::text AS text FROM events`
    );

    const texts = [
      ...answers.map((answer) => answer.body),
      ...logged,
      ...everything.map((row) => row.text),
    ];
    for (const value of [client.secret, second.value, ...hashes]) {
      for (const text of texts) expect(text).not.toContain(value);
    }
    for (const text of [
      ...answers.map((answer) => answer.body),
      ...everything.map((row) => row.text),
    ]) {
      expect(text).not.toMatch(/argon2/i);
      expect(text).not.toMatch(/secret_?hash/i);
    }
    expect(logged.length).toBeGreaterThan(0);
  });

  it('retires the old secret through the deprecated regenerate-secret unless the caller keeps it', async () => {
    const owner = await developer();
    const client = await machine(owner);
    const regenerate = `${DEVELOPER}/clients/${client.id}/regenerate-secret`;

    const kept = await call('POST', regenerate, owner.token, {
      retireOlder: false,
    });
    expect(kept.statusCode, kept.body).toBe(200);
    expect(kept.headers['deprecation']).toBe('@1797206400');
    const keptValue = kept.json<{ client_secret: string }>().client_secret;
    await expectAccepted(client, client.secret);
    await expectAccepted(client, keptValue);

    const replaced = await call('POST', regenerate, owner.token);
    expect(replaced.statusCode, replaced.body).toBe(200);
    const replacedValue = replaced.json<{ client_secret: string }>()
      .client_secret;
    await expectInvalidClient(client, client.secret);
    await expectInvalidClient(client, keptValue);
    await expectAccepted(client, replacedValue);
    expect(await storedSecrets(client)).toHaveLength(1);
  });

  describe('the developer portal, end to end', () => {
    interface PortalResult<T> {
      ok: boolean;
      data?: T;
      error?: { code: string; status: number };
    }
    type PortalClient = Record<
      'addClientSecret' | 'listClientSecrets' | 'retireClientSecret',
      (...args: unknown[]) => Promise<PortalResult<never>>
    >;

    let saved: Record<string, string | undefined> = {};

    afterEach(() => {
      for (const [key, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
      saved = {};
    });

    /**
     * Load `apps/developer-portal/src/server/auth-server-client.ts` pointed at
     * this server. The path is computed, so no project imports another: the
     * portal is an application, and only these suites run its code here.
     */
    async function portalClient(): Promise<PortalClient> {
      saved = {
        AUTH_SERVER_URL: process.env['AUTH_SERVER_URL'],
      };
      process.env['AUTH_SERVER_URL'] = origin;
      const path = join(
        REPO_ROOT,
        'apps',
        'developer-portal',
        'src',
        'server',
        'auth-server-client.ts'
      );
      const module = (await import(
        /* @vite-ignore */ pathToFileURL(path).href
      )) as {
        authServerClient: PortalClient;
      };
      return module.authServerClient;
    }

    it('adds a second secret, moves the app to it, and retires the first', async () => {
      const portal = await portalClient();
      const owner = await developer();
      const client = await machine(owner);
      const { token } = owner;
      // The app runs on its first secret.
      await expectAccepted(client, client.secret);

      const added = (await portal['addClientSecret'](token, client.id, {
        label: 'Next',
      })) as PortalResult<{ id: string; label: string; clientSecret: string }>;
      expect(added.ok, JSON.stringify(added.error)).toBe(true);
      expect(added.data).toMatchObject({
        label: 'Next',
        clientSecret: expect.stringMatching(HEX_SECRET),
      });
      const next = added.data as { id: string; clientSecret: string };

      // The app moves to the new secret; the old one is still accepted meanwhile.
      await expectAccepted(client, next.clientSecret);
      await expectAccepted(client, client.secret);

      const listed = (await portal['listClientSecrets'](
        token,
        client.id
      )) as PortalResult<{
        secrets: Array<{
          id: string;
          label: string;
          lastUsedAt: number | null;
        }>;
      }>;
      expect(listed.data?.secrets.map((secret) => secret.id)).toEqual([
        next.id,
        await firstSecretId(client),
      ]);
      expect(
        listed.data?.secrets.every((secret) => secret.lastUsedAt !== null)
      ).toBe(true);
      expect(JSON.stringify(listed.data)).not.toContain(next.clientSecret);

      const retired = (await portal['retireClientSecret'](
        token,
        client.id,
        await firstSecretId(client)
      )) as PortalResult<null>;
      expect(retired.ok, JSON.stringify(retired.error)).toBe(true);

      await expectInvalidClient(client, client.secret);
      await expectAccepted(client, next.clientSecret);
      const after = (await portal['listClientSecrets'](
        token,
        client.id
      )) as PortalResult<{
        secrets: Array<{ id: string }>;
      }>;
      expect(after.data?.secrets.map((secret) => secret.id)).toEqual([next.id]);

      // The only secret left stays: the portal is told why.
      const refused = await portal['retireClientSecret'](
        token,
        client.id,
        next.id
      );
      expect(refused.error).toMatchObject({ code: 'CONFLICT', status: 409 });
    });
  });
});
