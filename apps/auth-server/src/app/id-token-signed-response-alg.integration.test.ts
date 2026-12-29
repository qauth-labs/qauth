import {
  createPublicKey,
  generateKeyPairSync,
  verify as nodeVerify,
  type webcrypto,
} from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { createRealmKey } from '@qauth-labs/fastify-plugin-signer';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import {
  createLocalJWKSet,
  decodeProtectedHeader,
  type JSONWebKeySet,
  type JWK,
  jwtVerify,
} from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { CookieJar } from '../testing/e2e-harness';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * A CLIENT CHOOSES THE ALGORITHM OF ITS ID TOKENS, AND A RESOURCE THAT OF ITS
 * ACCESS TOKENS (#1241, ADR-022 as amended 2026-12-06), against a real
 * Postgres and Redis.
 *
 * A client registers `id_token_signed_response_alg` (OpenID Connect Dynamic
 * Client Registration 1.0 §2); the realm refuses a value it does not sign ID
 * tokens with, signs the client's ID tokens in its value, and leaves a client
 * that registered none as it was. A resource registered for ML-DSA-87 gets
 * plain ML-DSA-87 access tokens, which `@qauth-labs/resource-guard` accepts
 * and introspection reports active. The realm's ML-DSA keys are made as an
 * operator makes them, `keys:create --purpose=ml_dsa_token_signing`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/**
 * Enables every ML-DSA set for plain tokens; hybrid signing stays off (the
 * harness sets it off). The mode is named, not the `ed25519+ml-dsa-65` of
 * before 0.2.11, which is read as another mode and warns (#1195).
 */
const MODE = { SIGNING_ALGORITHM_MODE: 'ecdsa-p384+ml-dsa-87' };
const ENABLED = [
  'EdDSA',
  'ML-DSA-65',
  'ML-DSA-87',
  'ML-DSA-44',
  'ES384',
] as const;
const ISSUER = 'https://auth.example.com';
const REDIRECT_URI = 'https://rp.example.com/callback';
const SCOPES = ['openid', 'email'];
const EMAIL = 'pq-relying-party@example.test';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const RESOURCE = 'https://pq-notes.example.com';
const MACHINE_ID = 'pq-notes-machine';
const MACHINE_SECRET = 'pq-notes-machine-secret-of-sufficient-length';
const RS_ID = 'pq-notes-resource-server';
const RS_SECRET = 'pq-notes-resource-server-secret-of-sufficient-length';
/** Longer ago than DYNAMIC_CLIENT_BADGE_DAYS (30): its consent screen is no longer forced. */
const LONG_AGO_MS = 60 * 24 * 60 * 60 * 1000;

interface TokenResponse {
  access_token: string;
  id_token?: string;
}

/** The guard's core entry (`exports["."]` of its package.json), as a resource server imports it. */
interface ResourceGuardModule {
  readonly ResourceGuard: new (config: Record<string, unknown>) => {
    authenticate(
      authorization: string,
      scopes?: string[]
    ): Promise<{ readonly clientId?: string; readonly pqcVerified: boolean }>;
  };
}

async function loadResourceGuard(): Promise<ResourceGuardModule> {
  const entry = pathToFileURL(
    resolve(__dirname, '../../../../libs/sdk/resource-guard/src/index.ts')
  ).href;
  return (await import(/* @vite-ignore */ entry)) as ResourceGuardModule;
}

describe("ID tokens in the client's algorithm, access tokens in the resource's (#1241)", () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let guardModule: ResourceGuardModule;
  let dockerUp = false;
  let realmId = '';
  let userId = '';

  function environment(): Record<string, string> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    return {
      ...baseEnvironment(infra, jwt),
      ...MODE,
      // Several registrations and authorizations from one address.
      REGISTER_CLIENT_RATE_LIMIT: '10000',
      AUTHORIZE_RATE_LIMIT: '10000',
    };
  }

  /** Make a realm key as `keys:create` does, through the booted server's database. */
  async function createKey(purpose: string, algorithm: string): Promise<void> {
    if (!booted) throw new Error('server not booted');
    await createRealmKey(
      {
        db: booted.app.db,
        kekEnv: process.env,
        warn: () => undefined,
        enabledSignatureAlgorithms: ENABLED,
        hybridSigning: false,
      },
      { realmName: E2E_REALM_NAME, purpose, algorithm }
    );
  }

  /** Boot again on the same databases: a node that starts after the keys were made reads them. */
  async function reboot(): Promise<void> {
    await booted?.close();
    booted = await bootAuthServer(environment());
  }

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    guardModule = await loadResourceGuard();
    booted = await bootAuthServer(environment());
    await resetE2eState(booted.app);
    // The realm's plain ML-DSA keys; no ML-DSA-44 and no P-384 key yet.
    await createKey('ml_dsa_token_signing', 'ML-DSA-65');
    await createKey('ml_dsa_token_signing', 'ML-DSA-87');
    await reboot();
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
    userId = await registerPasswordAccount(app(), EMAIL);
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    delete process.env['REGISTER_CLIENT_RATE_LIMIT'];
    delete process.env['AUTHORIZE_RATE_LIMIT'];
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function jwks(): Promise<JSONWebKeySet> {
    const response = await app().inject({
      method: 'GET',
      url: '/.well-known/jwks.json',
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<JSONWebKeySet>();
  }

  /** The published key of `alg`: the realm holds one active key of each. */
  async function publishedKey(alg: string): Promise<JWK> {
    const keys = (await jwks()).keys.filter((key) => key.alg === alg);
    expect(keys, alg).toHaveLength(1);
    return keys[0] as JWK;
  }

  async function activeAlgorithms(purpose: string): Promise<string[]> {
    const { rows } = await app().dbPool.query<{ algorithm: string }>(
      `SELECT algorithm FROM realm_keys
        WHERE realm_id = $1 AND purpose = $2 AND status = 'active' ORDER BY algorithm`,
      [realmId, purpose]
    );
    return rows.map((row) => row.algorithm);
  }

  async function register(body: Record<string, unknown>) {
    return app().inject({
      method: 'POST',
      url: '/oauth/register',
      payload: {
        redirect_uris: [REDIRECT_URI],
        client_name: 'Post-quantum relying party',
        token_endpoint_auth_method: 'client_secret_post',
        grant_types: ['authorization_code'],
        response_types: ['code'],
        scope: SCOPES.join(' '),
        ...body,
      },
    });
  }

  /** An operator's confidential client, with `columns` and the user's stored consent. */
  async function operatorClient(
    clientId: string,
    columns: { readonly idTokenSignedResponseAlg?: 'ES384' } = {}
  ): Promise<{ clientId: string; clientSecret: string }> {
    const clientSecret = `${clientId}-secret-of-sufficient-length`;
    const client = await app().repositories.oauthClients.create({
      realmId,
      clientId,
      clientSecretHash: await app().passwordHasher.hashPassword(clientSecret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Operator relying party',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
      ...columns,
    });
    await app().repositories.oauthConsents.upsertGrant(
      realmId,
      userId,
      client.id,
      SCOPES
    );
    return { clientId, clientSecret };
  }

  /** Sign in, authorize and redeem the code: the token response of `client`. */
  async function codeFlow(client: {
    clientId: string;
    clientSecret: string;
  }): Promise<TokenResponse> {
    const jar: CookieJar = await signInWithPassword(app(), EMAIL);
    const pkce = pkcePair();
    const authorized = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: client.clientId,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'pq-state',
        nonce: 'pq-nonce',
      }).toString()}`,
      headers:
        jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    expect(authorized.statusCode, authorized.body).toBe(302);
    const location = new URL(String(authorized.headers['location']));
    const code = location.searchParams.get('code');
    if (code === null)
      throw new Error(`authorize returned no code: ${location.href}`);
    const exchanged = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        client_id: client.clientId,
        client_secret: client.clientSecret,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(exchanged.statusCode, exchanged.body).toBe(200);
    return exchanged.json<TokenResponse>();
  }

  it('lists exactly the algorithms the realm signs ID tokens with in discovery', async () => {
    const response = await app().inject({
      method: 'GET',
      url: '/.well-known/openid-configuration',
    });
    const supported = response.json<{
      id_token_signing_alg_values_supported: string[];
    }>().id_token_signing_alg_values_supported;
    const expected = [
      ...(await activeAlgorithms('token_signing')),
      ...(await activeAlgorithms('ml_dsa_token_signing')),
    ];
    expect([...supported].sort()).toEqual([...expected].sort());
    expect(supported).toEqual(
      expect.arrayContaining(['ML-DSA-65', 'ML-DSA-87'])
    );
    expect(supported).not.toContain('ML-DSA-44');
  });

  it.each(['ML-DSA-44', 'ES384'])(
    'refuses a registration with %s, which the realm does not sign ID tokens with, as invalid_client_metadata',
    async (alg) => {
      const refused = await register({ id_token_signed_response_alg: alg });
      expect(refused.statusCode, refused.body).toBe(400);
      expect(refused.json<{ error: string }>().error).toBe(
        'invalid_client_metadata'
      );
    }
  );

  it('gives a client registered with ML-DSA-65 an ML-DSA-65 ID token that OpenSSL verifies against the realm JWKS', async () => {
    const registered = await register({
      id_token_signed_response_alg: 'ML-DSA-65',
    });
    expect(registered.statusCode, registered.body).toBe(201);
    const body = registered.json<{
      client_id: string;
      client_secret: string;
      id_token_signed_response_alg?: string;
    }>();
    expect(body.id_token_signed_response_alg).toBe('ML-DSA-65');
    const row = await app().repositories.oauthClients.findByClientId(
      realmId,
      body.client_id
    );
    if (!row) throw new Error('the registered client is not stored');
    expect(row.idTokenSignedResponseAlg).toBe('ML-DSA-65');
    // Past the newly-registered window, with the user's stored consent: no screen.
    await app().dbPool.query(
      'UPDATE oauth_clients SET dynamic_registered_at = $2 WHERE id = $1',
      [row.id, Date.now() - LONG_AGO_MS]
    );
    await app().repositories.oauthConsents.upsertGrant(
      realmId,
      userId,
      row.id,
      SCOPES
    );

    const tokens = await codeFlow({
      clientId: body.client_id,
      clientSecret: body.client_secret,
    });
    const idToken = tokens.id_token;
    if (idToken === undefined)
      throw new Error('the exchange issued no ID token');
    const key = await publishedKey('ML-DSA-65');
    expect(key.kty).toBe('AKP');
    expect(decodeProtectedHeader(idToken)).toEqual({
      alg: 'ML-DSA-65',
      kid: key.kid,
      typ: 'JWT',
    });
    expect(decodeJwtClaims(idToken)).toMatchObject({
      iss: ISSUER,
      aud: body.client_id,
      sub: userId,
      nonce: 'pq-nonce',
    });

    // An independent implementation: OpenSSL through node:crypto, the AKP key as published.
    const [header, payload, signature] = idToken.split('.') as [
      string,
      string,
      string,
    ];
    const publicKey = createPublicKey({
      key: key as webcrypto.JsonWebKey,
      format: 'jwk',
    });
    expect(
      nodeVerify(
        null,
        Buffer.from(`${header}.${payload}`, 'ascii'),
        publicKey,
        Buffer.from(signature, 'base64url')
      )
    ).toBe(true);

    // The client's choice is its ID tokens': the access token keeps the realm's own.
    expect(decodeProtectedHeader(tokens.access_token).alg).toBe('EdDSA');
  });

  it('gives a client that registered no algorithm the ID token it got before, with the same header', async () => {
    const client = await operatorClient('classic-relying-party');
    const tokens = await codeFlow(client);
    const idToken = tokens.id_token;
    if (idToken === undefined)
      throw new Error('the exchange issued no ID token');
    // The realm imported JWT_PRIVATE_KEY and holds no RS256 or P-384 key: EdDSA.
    expect(await activeAlgorithms('token_signing')).toEqual(['EdDSA']);
    expect(decodeProtectedHeader(idToken)).toEqual({
      alg: 'EdDSA',
      kid: (await publishedKey('EdDSA')).kid,
      typ: 'JWT',
    });
    await expect(
      jwtVerify(idToken, createLocalJWKSet(await jwks()), {
        issuer: ISSUER,
        audience: client.clientId,
        algorithms: ['EdDSA'],
      })
    ).resolves.toBeDefined();
  });

  describe('a resource registered for ML-DSA-87 access tokens', () => {
    beforeAll(async () => {
      if (!dockerUp) return;
      await app().repositories.protectedResources.create(realmId, RESOURCE, {
        scopes: [
          {
            scope: 'notes:read',
            text: { en: 'Read your notes' },
            sensitive: false,
          },
        ],
        anyClient: false,
        clientIds: [MACHINE_ID],
        accessTokenSigningAlg: 'ML-DSA-87',
      });
      for (const [clientId, secret, scopes, method] of [
        [MACHINE_ID, MACHINE_SECRET, ['notes:read'], 'client_secret_post'],
        [RS_ID, RS_SECRET, [], 'client_secret_basic'],
      ] as const) {
        await app().repositories.oauthClients.create({
          realmId,
          clientId,
          clientSecretHash: await app().passwordHasher.hashPassword(secret),
          tokenEndpointAuthMethod: method,
          name: clientId,
          redirectUris: [],
          scopes: [...scopes],
          grantTypes: ['client_credentials'],
          audience: [RESOURCE],
          enabled: true,
        });
      }
    });

    async function resourceToken(): Promise<string> {
      const response = await app().inject({
        method: 'POST',
        url: '/oauth/token',
        headers: FORM,
        payload: new URLSearchParams({
          grant_type: 'client_credentials',
          client_id: MACHINE_ID,
          client_secret: MACHINE_SECRET,
          scope: 'notes:read',
          resource: RESOURCE,
        }).toString(),
      });
      expect(response.statusCode, response.body).toBe(200);
      return response.json<{ access_token: string }>().access_token;
    }

    /** The guard's `fetch`: the issuer's JWKS and introspection, answered through `inject`. */
    async function fetchThrough(
      input: string | URL,
      init?: {
        method?: string;
        headers?: Record<string, string>;
        body?: string;
      }
    ) {
      const url = new URL(String(input));
      if (url.origin !== ISSUER)
        throw new Error(`the guard fetched ${url.href}`);
      const response = await app().inject({
        method: init?.method === 'POST' ? 'POST' : 'GET',
        url: `${url.pathname}${url.search}`,
        ...(init?.headers === undefined ? {} : { headers: init.headers }),
        ...(init?.body === undefined ? {} : { payload: init.body }),
      });
      return {
        ok: response.statusCode >= 200 && response.statusCode < 300,
        status: response.statusCode,
        json: async () => response.json<unknown>(),
        text: async () => response.body,
      };
    }

    it('signs its access tokens with the realm ML-DSA-87 key alone', async () => {
      const token = await resourceToken();
      expect(decodeProtectedHeader(token)).toEqual({
        alg: 'ML-DSA-87',
        kid: (await publishedKey('ML-DSA-87')).kid,
        typ: 'at+jwt',
      });
      expect(decodeJwtClaims(token)).toMatchObject({
        iss: ISSUER,
        aud: RESOURCE,
      });
    });

    it.each(['jwt', 'introspection'] as const)(
      'is accepted by resource-guard as post-quantum-verified (%s validation)',
      async (validationMode) => {
        const guard = new guardModule.ResourceGuard({
          resource: RESOURCE,
          authorizationServer: ISSUER,
          validationMode,
          allowedAlgorithms: ['ML-DSA-87'],
          introspectionClient: { clientId: RS_ID, clientSecret: RS_SECRET },
          logger: { warn: () => undefined, error: () => undefined },
          fetch: fetchThrough,
        });
        const validated = await guard.authenticate(
          `Bearer ${await resourceToken()}`,
          ['notes:read']
        );
        expect(validated).toMatchObject({
          clientId: MACHINE_ID,
          pqcVerified: true,
        });
      }
    );

    it('is reported active by introspection', async () => {
      const token = await resourceToken();
      const response = await app().inject({
        method: 'POST',
        url: '/oauth/introspect',
        headers: {
          ...FORM,
          authorization: `Basic ${Buffer.from(`${RS_ID}:${RS_SECRET}`).toString('base64')}`,
        },
        payload: new URLSearchParams({ token }).toString(),
      });
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toMatchObject({
        active: true,
        scope: 'notes:read',
      });
      // No detached signature applies to a plain ML-DSA token.
      expect(response.json()).not.toHaveProperty('pqc_signature');
    });
  });

  describe('in a realm that signs with a P-384 token key', () => {
    beforeAll(async () => {
      if (!dockerUp) return;
      // A realm signs with one classical algorithm (#1245): the key factory
      // refuses an ES384 key beside the active Ed25519 one. A P-384 key in
      // JWT_PRIVATE_KEY replaces that key at boot, as a deployment moves its
      // realm to ES384 until the planned switch (#1195).
      const pair = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      jwt = {
        privateKey: pair.privateKey
          .export({ format: 'pem', type: 'pkcs8' })
          .toString(),
        publicKey: pair.publicKey
          .export({ format: 'pem', type: 'spki' })
          .toString(),
      };
      await reboot();
    }, 120_000);

    it('gives a client registered with ES384 an ES384 ID token that a stock JOSE library verifies', async () => {
      expect(await activeAlgorithms('token_signing')).toEqual(['ES384']);
      const registered = await register({
        id_token_signed_response_alg: 'ES384',
      });
      expect(registered.statusCode, registered.body).toBe(201);
      const body = registered.json<{ client_id: string }>();
      const row = await app().repositories.oauthClients.findByClientId(
        realmId,
        body.client_id
      );
      expect(row?.idTokenSignedResponseAlg).toBe('ES384');

      const client = await operatorClient('p384-relying-party', {
        idTokenSignedResponseAlg: 'ES384',
      });
      const tokens = await codeFlow(client);
      const idToken = tokens.id_token;
      if (idToken === undefined)
        throw new Error('the exchange issued no ID token');
      expect(decodeProtectedHeader(idToken)).toEqual({
        alg: 'ES384',
        kid: (await publishedKey('ES384')).kid,
        typ: 'JWT',
      });
      const { payload } = await jwtVerify(
        idToken,
        createLocalJWKSet(await jwks()),
        {
          issuer: ISSUER,
          audience: client.clientId,
          algorithms: ['ES384'],
        }
      );
      expect(payload.sub).toBe(userId);
    });
  });
});
