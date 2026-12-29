import { createHash, randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import Fastify, {
  type FastifyInstance,
  type FastifyPluginAsync,
  type FastifyRequest,
  type preHandlerHookHandler,
} from 'fastify';
import {
  calculateJwkThumbprint,
  CompactSign,
  exportJWK,
  generateKeyPair,
  type JWK,
} from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  REQUIRED_TEST_ENVIRONMENT,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * `@qauth-labs/resource-guard` ACCEPTS A REAL DPOP-BOUND TOKEN (#667, RFC
 * 9449), against a running auth server with `DPOP_ENABLED=true`, on real
 * Postgres and Redis.
 *
 * A machine client the operator marked `dpop_bound_access_tokens` gets a
 * token bound to its proof key at the token endpoint (#480). A Fastify route
 * behind the guard's plugin, with `dpop: 'required'`, accepts it under the
 * `DPoP` scheme with a fresh proof of that key, in `jwt` and in
 * `introspection` mode. With `dpop: 'accept'` the same token sent as `Bearer`
 * is refused (RFC 9449 §7.2), and so is a proof of another key.
 *
 * The guard is loaded as a resource server outside this workspace loads it:
 * by its package entry point, at run time. The auth server's own code never
 * imports an SDK (the module boundaries of `.oxlintrc.json`). It reaches the
 * auth server through `inject`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

/** The harness realm's issuer. */
const ISSUER = REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER'] as string;
/** The resource server the guard protects: the machine client's tokens name it in `aud`. */
const RESOURCE = 'https://notes.example.com';
const MACHINE_ID = 'guard-dpop-machine';
const MACHINE_SECRET = 'guard-dpop-machine-secret-of-sufficient-length';
/** The resource server's introspection client, authoritative for its audience. */
const RS_ID = 'guard-dpop-resource-server';
const RS_SECRET = 'guard-dpop-resource-server-secret-of-sufficient-length';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

/** The part of the guard's Fastify entry point this suite drives. */
interface ResourceGuardFastifyModule {
  readonly resourceGuardPlugin: FastifyPluginAsync<Record<string, unknown>>;
}

/** The guard's Fastify entry (`exports["./fastify"]` of its package.json). */
async function loadResourceGuardPlugin(): Promise<ResourceGuardFastifyModule> {
  const entry = pathToFileURL(
    resolve(__dirname, '../../../../libs/sdk/resource-guard/src/fastify.ts')
  ).href;
  return (await import(/* @vite-ignore */ entry)) as ResourceGuardFastifyModule;
}

/** A DPoP key of the client's: the private key it signs proofs with and its thumbprint. */
interface DpopKey {
  readonly privateKey: CryptoKey;
  readonly jwk: JWK;
  readonly thumbprint: string;
}

async function dpopKey(): Promise<DpopKey> {
  const { privateKey, publicKey } = await generateKeyPair('ES256', {
    extractable: true,
  });
  const jwk = await exportJWK(publicKey);
  return {
    privateKey,
    jwk,
    thumbprint: await calculateJwkThumbprint(jwk, 'sha256'),
  };
}

/** A fresh DPoP proof for one request to `url` (RFC 9449 §4.2), with `ath` when a token rides along. */
async function proof(
  key: DpopKey,
  method: string,
  url: string,
  accessToken?: string
): Promise<string> {
  const claims = {
    jti: randomUUID(),
    htm: method,
    htu: url,
    iat: Math.floor(Date.now() / 1000),
    ...(accessToken === undefined
      ? {}
      : { ath: createHash('sha256').update(accessToken).digest('base64url') }),
  };
  return new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: key.jwk })
    .sign(key.privateKey);
}

describe('resource-guard accepts a real DPoP-bound token (#667)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let plugin: ResourceGuardFastifyModule;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    plugin = await loadResourceGuardPlugin();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, jwt),
      DPOP_ENABLED: 'true',
    });
    await resetE2eState(booted.app);
    await seedClients(booted.app);
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** A DPoP-bound machine client whose tokens name the resource, and the resource server's introspection client. */
  async function seedClients(server: FastifyInstance): Promise<void> {
    const realm = await server.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error(`no realm ${E2E_REALM_NAME}`);
    await server.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: MACHINE_ID,
      clientSecretHash:
        await server.passwordHasher.hashPassword(MACHINE_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Guard DPoP test machine',
      redirectUris: [],
      scopes: ['notes:read'],
      grantTypes: ['client_credentials'],
      audience: [RESOURCE],
      dpopBoundAccessTokens: true,
      enabled: true,
    });
    await server.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: RS_ID,
      clientSecretHash: await server.passwordHasher.hashPassword(RS_SECRET),
      tokenEndpointAuthMethod: 'client_secret_basic',
      name: 'Guard DPoP test resource server',
      redirectUris: [],
      scopes: [],
      grantTypes: ['client_credentials'],
      audience: [RESOURCE],
      enabled: true,
    });
  }

  /** A token of the machine client from the token endpoint, bound to `key`. */
  async function boundToken(key: DpopKey): Promise<string> {
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: {
        ...FORM,
        dpop: await proof(key, 'POST', `${ISSUER}/oauth/token`),
      },
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: MACHINE_ID,
        client_secret: MACHINE_SECRET,
        scope: 'notes:read',
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    const body = response.json<{ access_token: string; token_type: string }>();
    expect(body.token_type).toBe('DPoP');
    return body.access_token;
  }

  /** The guard's `fetch`: a request under the issuer, answered by the auth server through `inject`. */
  function fetchThrough(server: FastifyInstance) {
    return async (
      input: string | URL,
      init?: {
        method?: string;
        headers?: Record<string, string>;
        body?: string;
      }
    ) => {
      const url = new URL(String(input));
      if (url.origin !== ISSUER)
        throw new Error(`the guard fetched ${url.href}`);
      const response = await server.inject({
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
    };
  }

  /** A resource server: one route behind the guard, which answers with the token's `cnf.jkt`. */
  async function resourceServer(
    options: Record<string, unknown>
  ): Promise<FastifyInstance> {
    const rs = Fastify();
    await rs.register(plugin.resourceGuardPlugin, {
      resource: RESOURCE,
      authorizationServer: ISSUER,
      requiredScopes: ['notes:read'],
      introspectionClient: { clientId: RS_ID, clientSecret: RS_SECRET },
      fetch: fetchThrough(app()),
      ...options,
    });
    // The plugin's decorators, typed here: its type augmentation of Fastify
    // comes with a static import, which this suite does not make.
    const { requireBearer } = rs as unknown as {
      requireBearer: preHandlerHookHandler;
    };
    rs.get('/notes', { preHandler: requireBearer }, async (request) => ({
      jkt: (
        request as FastifyRequest & { tokenClaims?: { cnf?: { jkt: string } } }
      ).tokenClaims?.cnf?.jkt,
    }));
    await rs.ready();
    return rs;
  }

  it.each(['jwt', 'introspection'] as const)(
    "accepts a DPoP-bound token from the token endpoint under the DPoP scheme, with dpop: 'required' (%s validation)",
    async (validationMode) => {
      const key = await dpopKey();
      const token = await boundToken(key);
      const rs = await resourceServer({ dpop: 'required', validationMode });
      try {
        const response = await rs.inject({
          method: 'GET',
          url: '/notes',
          headers: {
            authorization: `DPoP ${token}`,
            dpop: await proof(key, 'GET', `${RESOURCE}/notes`, token),
          },
        });
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).toEqual({ jkt: key.thumbprint });
      } finally {
        await rs.close();
      }
    },
    60_000
  );

  it("refuses the token sent as Bearer, and with a proof of another key, with dpop: 'accept'", async () => {
    const key = await dpopKey();
    const token = await boundToken(key);
    const rs = await resourceServer({ dpop: 'accept' });
    try {
      const asBearer = await rs.inject({
        method: 'GET',
        url: '/notes',
        headers: {
          authorization: `Bearer ${token}`,
          dpop: await proof(key, 'GET', `${RESOURCE}/notes`, token),
        },
      });
      expect(asBearer.statusCode).toBe(401);
      expect(asBearer.json()).toMatchObject({ error: 'invalid_token' });

      const otherKey = await rs.inject({
        method: 'GET',
        url: '/notes',
        headers: {
          authorization: `DPoP ${token}`,
          dpop: await proof(await dpopKey(), 'GET', `${RESOURCE}/notes`, token),
        },
      });
      expect(otherKey.statusCode).toBe(401);
      expect(otherKey.json()).toEqual({
        error: 'invalid_dpop_proof',
        error_description: 'Invalid DPoP proof',
      });
      expect(otherKey.headers['www-authenticate']).toContain(
        'DPoP error="invalid_dpop_proof"'
      );
    } finally {
      await rs.close();
    }
  }, 60_000);
});
