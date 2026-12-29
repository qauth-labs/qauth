import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  answerInteractionStep,
  answerPasswordSignIn,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  decodeJwtClaims,
  developerPortalToken,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type InteractionAnswerResult,
  interactionIdOf,
  type PemKeyPair,
  pkcePair,
  provisionRealmKeys,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';
import {
  API_FAMILY_AUDIENCES,
  API_FAMILY_SCOPES,
} from './api-conventions/families';
import type { RealmRow } from './helpers/request-realm';

/**
 * HANDLERS TAKE THE REALM OF THE REQUEST HOST, AGAINST A REAL POSTGRES AND
 * REDIS (ADR-019 Decision 1, issue #487).
 *
 * Each test boots the real auth-server (whose boot step creates the default
 * realm `master` on `auth.example.com`, from `JWT_ISSUER`), empties its state,
 * and adds a second realm, `beta`, on its own host. Requests name their host;
 * nothing in a handler falls back to the default realm by name any more.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const HOST_A = 'auth.example.com';
const HOST_B = 'beta.example.com';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

interface TwoRealms {
  readonly app: FastifyInstance;
  readonly realmA: RealmRow;
  readonly realmB: RealmRow;
}

describe('handlers take the realm of the request host (#487)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;
  const booted: BootedAuthServer[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  afterEach(async () => {
    await Promise.all(booted.splice(0).map(async (server) => server.close()));
  });

  /** Boot the server on an empty state, with the default realm on HOST_A and `beta` on HOST_B. */
  async function boot(
    environment: Record<string, string> = {}
  ): Promise<TwoRealms> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    const server = await bootAuthServer({
      ...baseEnvironment(infra, jwt),
      ...environment,
    });
    booted.push(server);
    const { app } = server;
    await resetE2eState(app);
    await withoutProfileFields(app);

    const realmA = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realmA) throw new Error('the default realm boot step left no realm');
    const { realm: realmB } =
      await app.repositories.realms.createWithPrimaryHost(
        { name: 'beta', issuer: `https://${HOST_B}`, enabled: true },
        HOST_B
      );
    // Its own keys: the realm's tokens are signed with them (#491).
    await provisionRealmKeys(app, 'beta');
    await withoutProfileFields(app, 'beta');
    return { app, realmA, realmB };
  }

  /** Seed a confidential `client_credentials` client whose tokens carry `audience`. */
  async function seedMachineClient(
    app: FastifyInstance,
    realm: RealmRow,
    client: { clientId: string; secret: string; audience: string }
  ): Promise<void> {
    await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: client.clientId,
      clientSecretHash: await app.passwordHasher.hashPassword(client.secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: `E2E ${client.clientId}`,
      redirectUris: [],
      scopes: ['reports:read'],
      grantTypes: ['client_credentials'],
      audience: [client.audience],
      enabled: true,
      requirePkce: false,
    });
  }

  async function clientCredentials(
    app: FastifyInstance,
    host: string,
    clientId: string,
    secret: string
  ) {
    return app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { ...FORM, host },
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: clientId,
        client_secret: secret,
        scope: 'reports:read',
      }).toString(),
    });
  }

  /** Send as a browser on the pages of `host`. */
  function browserAt(
    app: FastifyInstance,
    host: string
  ): NonNullable<Parameters<typeof answerPasswordSignIn>[4]> {
    return async (jar, options) => {
      const response = await app.inject({
        ...options,
        headers: { ...options.headers, host, origin: `https://${host}` },
      });
      jar.absorb(response.headers['set-cookie']);
      return response;
    };
  }

  /** The answer of the password step of a sign-in on the hosted pages of `host`. */
  async function hostedSignIn(
    app: FastifyInstance,
    host: string,
    email: string,
    password: string
  ): Promise<InteractionAnswerResult> {
    const send = browserAt(app, host);
    const jar = new CookieJar();
    const opened = await send(jar, { method: 'GET', url: '/device' });
    const browser = {
      jar,
      interactionId: interactionIdOf(opened, 'the device page'),
    };
    const response = await answerPasswordSignIn(
      app,
      browser,
      email,
      password,
      send
    );
    expect(response.statusCode, response.body).toBe(200);
    return response.json();
  }

  async function listClients(
    app: FastifyInstance,
    host: string,
    token: string
  ) {
    return app.inject({
      method: 'GET',
      url: '/api/clients',
      headers: { host, authorization: `Bearer ${token}` },
    });
  }

  async function passwordCredential(
    app: FastifyInstance,
    realm: RealmRow,
    email: string
  ) {
    return app.repositories.userCredentials.findByRealmProviderSub(
      realm.id,
      'password',
      email
    );
  }

  describe('/oauth/token', () => {
    it('finds only the clients of the host’s realm, and the same client_id text resolves to each realm’s own client', async () => {
      const { app, realmA, realmB } = await boot();
      await seedMachineClient(app, realmA, {
        clientId: 'shared-client',
        secret: 'secret-of-the-realm-a-client-0123456789',
        audience: 'https://api.realm-a.example.com',
      });
      await seedMachineClient(app, realmB, {
        clientId: 'shared-client',
        secret: 'secret-of-the-realm-b-client-0123456789',
        audience: 'https://api.realm-b.example.com',
      });
      await seedMachineClient(app, realmA, {
        clientId: 'only-in-a',
        secret: 'secret-of-the-only-in-a-client-01234567',
        audience: 'https://api.realm-a.example.com',
      });

      const onB = await clientCredentials(
        app,
        HOST_B,
        'shared-client',
        'secret-of-the-realm-b-client-0123456789'
      );
      const onA = await clientCredentials(
        app,
        HOST_A,
        'shared-client',
        'secret-of-the-realm-a-client-0123456789'
      );

      expect(onB.statusCode, onB.body).toBe(200);
      expect(
        decodeJwtClaims(onB.json<{ access_token: string }>().access_token)
      ).toMatchObject({
        sub: 'shared-client',
        aud: 'https://api.realm-b.example.com',
      });
      expect(onA.statusCode, onA.body).toBe(200);
      expect(
        decodeJwtClaims(onA.json<{ access_token: string }>().access_token)
      ).toMatchObject({
        sub: 'shared-client',
        aud: 'https://api.realm-a.example.com',
      });

      // Realm A's secret is no secret of realm B's client of the same name.
      const crossed = await clientCredentials(
        app,
        HOST_B,
        'shared-client',
        'secret-of-the-realm-a-client-0123456789'
      );
      expect(crossed.statusCode).toBe(401);
      expect(crossed.json()).toMatchObject({ error: 'invalid_client' });

      // A client of realm A does not exist on realm B's host.
      const elsewhere = await clientCredentials(
        app,
        HOST_B,
        'only-in-a',
        'secret-of-the-only-in-a-client-01234567'
      );
      expect(elsewhere.statusCode).toBe(401);
      expect(elsewhere.json()).toMatchObject({ error: 'invalid_client' });
    });
  });

  describe('the hosted registration', () => {
    it('creates the user in the realm of the host', async () => {
      const { app, realmA, realmB } = await boot();
      const email = 'new@example.com';
      const redirectUri = 'https://client.example.com/callback';
      const current = await app.policyStore.get(realmB.id);
      await app.policyStore.update(
        realmB.id,
        {
          accounts: { allowSignUp: true },
          botChallenge: { requiredAtSignUp: false },
        },
        { expectedVersion: current?.version ?? 0 }
      );
      app.realmHostCache.clear();
      const client = await app.repositories.oauthClients.create({
        realmId: realmB.id,
        clientId: 'registering-app',
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name: 'E2E registering app',
        redirectUris: [redirectUri],
        scopes: ['openid'],
        grantTypes: ['authorization_code'],
        enabled: true,
        requirePkce: true,
        provisionedByOperator: true,
      });
      await app.dbPool.query(
        `UPDATE oauth_clients SET hosted_flows = '["register"]'::jsonb WHERE id = $1`,
        [client.id]
      );
      const codes: string[] = [];
      const { emailService } = app;
      const original = emailService.sendEngineMail.bind(emailService);
      emailService.sendEngineMail = async (realmId, to, mail, context) => {
        if (to === email && mail.template === 'code') codes.push(mail.code);
        return original(realmId, to, mail, context);
      };

      const send = browserAt(app, HOST_B);
      const jar = new CookieJar();
      const opened = await send(jar, {
        method: 'GET',
        url: `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: 'registering-app',
          redirect_uri: redirectUri,
          scope: 'openid',
          code_challenge: pkcePair().challenge,
          code_challenge_method: 'S256',
          state: 'registration',
          prompt: 'create',
        }).toString()}`,
      });
      const browser = {
        jar,
        interactionId: interactionIdOf(opened, 'the registration'),
      };
      const answer = (
        type: 'identifier' | 'email_code' | 'new_password',
        value: object
      ) =>
        answerInteractionStep(
          app,
          browser,
          { type: stepUrn(type), ...value },
          send
        );
      const identified = await answer('identifier', { login_hint: email });
      expect(identified.statusCode, identified.body).toBe(200);
      await vi.waitFor(() => expect(codes).toHaveLength(1), { timeout: 5_000 });
      const coded = await answer('email_code', { otp: codes[0] });
      expect(coded.statusCode, coded.body).toBe(200);
      const registered = await answer('new_password', {
        new_password: E2E_PASSWORD,
      });
      expect(registered.statusCode, registered.body).toBe(200);
      expect(registered.json()).toMatchObject({ result: 'redirect' });

      const credential = await passwordCredential(app, realmB, email);
      expect(credential).toBeDefined();
      expect(
        await app.repositories.users.findById(
          realmB.id,
          credential?.userId ?? ''
        )
      ).toMatchObject({
        realmId: realmB.id,
      });
      expect(await passwordCredential(app, realmA, email)).toBeUndefined();
    });
  });

  describe('the management API', () => {
    it('refuses a management token from realm A at realm B, and the other way round', async () => {
      const { app } = await boot();
      const devA = await registerPasswordAccount(app, 'dev-a@example.com');
      const devB = await registerPasswordAccount(
        app,
        'dev-b@example.com',
        E2E_PASSWORD,
        {
          host: HOST_B,
        }
      );
      const tokenA = await developerPortalToken(app, devA);
      const tokenB = await developerPortalToken(app, devB, { host: HOST_B });

      expect((await listClients(app, HOST_A, tokenA)).statusCode).toBe(200);
      expect((await listClients(app, HOST_B, tokenB)).statusCode).toBe(200);

      const aAtB = await listClients(app, HOST_B, tokenA);
      const bAtA = await listClients(app, HOST_A, tokenB);
      expect(aAtB.statusCode).toBe(401);
      expect(bAtA.statusCode).toBe(401);
    });

    it('does not let a realm A token sign a user out at realm B', async () => {
      const { app, realmA } = await boot();
      const userId = await registerPasswordAccount(app, 'user-a@example.com');
      const token = await signTestAccessToken(
        app,
        { id: realmA.id },
        {
          sub: userId,
          clientId: 'account-console',
          aud: API_FAMILY_AUDIENCES.account,
          scope: API_FAMILY_SCOPES.account.write,
        }
      );
      const endAll = async (host: string) =>
        app.inject({
          method: 'POST',
          url: '/account/v1-rc.1/sessions/end-all',
          headers: { host, authorization: `Bearer ${token}` },
        });

      expect((await endAll(HOST_B)).statusCode).toBe(401);
      // The token is still good where it was issued.
      expect((await endAll(HOST_A)).statusCode).toBe(204);
    });
  });

  describe('per-realm keys', () => {
    it('keeps the failure ladder of an address apart in two realms, for the same address and source', async () => {
      const { app, realmA, realmB } = await boot();
      // The same address has an account in each realm.
      await registerPasswordAccount(app, 'shared@example.com');
      await registerPasswordAccount(app, 'shared@example.com', E2E_PASSWORD, {
        host: HOST_B,
      });

      expect(
        await hostedSignIn(
          app,
          HOST_A,
          'shared@example.com',
          'Wrong-Password-42!'
        )
      ).toMatchObject({
        result: 'step',
        interaction: { error: 'invalid_credentials' },
      });

      // Realm A counted the failure under its own id, and realm B nothing.
      const counters = await app.redis.keys('sign-in-ladder:*:password');
      expect(counters).toEqual([expect.stringContaining(`{${realmA.id}:`)]);
      expect(await app.redis.hget(counters[0] as string, 'n')).toBe('1');
      expect(
        await app.redis.keys(`sign-in-ladder:{${realmB.id}:*:password`)
      ).toEqual([]);

      // Realm B's account of the same address signs in, and clears nothing of realm A's.
      expect(
        await hostedSignIn(app, HOST_B, 'shared@example.com', E2E_PASSWORD)
      ).toMatchObject({
        result: 'redirect',
      });
      expect(await app.redis.hget(counters[0] as string, 'n')).toBe('1');
    });

    it('gives the same source address a rate-limit bucket in each realm', async () => {
      const { app, realmA, realmB } = await boot({
        INTROSPECT_RATE_LIMIT: '2',
      });
      const introspect = async (host: string) =>
        app.inject({
          method: 'POST',
          url: '/oauth/introspect',
          headers: { ...FORM, host },
          remoteAddress: '203.0.113.7',
          payload: new URLSearchParams({ token: 'not-a-token' }).toString(),
        });

      expect((await introspect(HOST_A)).statusCode).not.toBe(429);
      expect((await introspect(HOST_A)).statusCode).not.toBe(429);
      expect((await introspect(HOST_A)).statusCode).toBe(429);
      // Realm B's bucket for the same address is untouched.
      expect((await introspect(HOST_B)).statusCode).not.toBe(429);

      // Counted as refused client authentications (#750): none of these
      // requests authenticated a client.
      const keys = await app.redis.keys('*introspect:refusals:*');
      expect(keys.sort()).toEqual(
        [
          expect.stringContaining(
            `introspect:refusals:${realmA.id}:203.0.113.7`
          ),
          expect.stringContaining(
            `introspect:refusals:${realmB.id}:203.0.113.7`
          ),
        ].sort()
      );
    });
  });
});
