import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  requireDockerOrSkip,
  truncateDomainTablesStatement,
} from '@qauth-labs/shared-testing';
import Fastify, {
  type FastifyInstance,
  type FastifyPluginAsync,
  type FastifyRequest,
  type preHandlerHookHandler,
} from 'fastify';
import { decodeProtectedHeader } from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * `@qauth-labs/resource-guard` VERIFIES A REAL HYBRID TOKEN (#741, ADR-005),
 * against a running auth server with HYBRID_SIGNING_ENABLED on, on real
 * Postgres and Redis.
 *
 * A Fastify route behind the guard's plugin accepts a token the token
 * endpoint issued, in `pqc: 'required'` mode: the guard verifies its classical
 * signature against the realm JWKS, fetches its detached ML-DSA-87 and
 * SLH-DSA-SHA2-128f signatures over introspection, takes the post-quantum
 * keys from the same JWKS by the signed `pqc_kid` and `pqc_hbs_kid`, and
 * verifies them. With `pqc` left unset, the guard sees the AKP key in the
 * realm JWKS and refuses a token signed with its classical key alone.
 *
 * Without introspection credentials (ADR-022 §4, #1234), the guard takes the
 * signature from the reference endpoint the realm's metadata names, once per
 * token, or from the `PQC-Signature` header a client fills from the token
 * response's `access_token_pqc_signature`, with no call at all.
 *
 * The guard is loaded as a resource server outside this workspace loads it:
 * by its package entry point, at run time. The auth server's own code never
 * imports an SDK (the module boundaries of `.oxlintrc.json`), and the guard
 * needs nothing of the server. It reaches the auth server through `inject`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

// The default (#1195): a P-384 key with ML-DSA-87 and SLH-DSA-SHA2-128f, so a
// token carries two detached signatures, and the guard checks both.
const HYBRID = { HYBRID_SIGNING_ENABLED: 'true' };
/** The harness realm's issuer (`JWT_ISSUER` of `baseEnvironment`). */
const ISSUER = 'https://auth.example.com';
/** The resource server the guard protects: the machine client's tokens name it in `aud`. */
const RESOURCE = 'https://notes.example.com';
const MACHINE_ID = 'guard-hybrid-machine';
const MACHINE_SECRET = 'guard-hybrid-machine-secret-of-sufficient-length';
/** The resource server's introspection client, authoritative for its audience. */
const RS_ID = 'guard-hybrid-resource-server';
const RS_SECRET = 'guard-hybrid-resource-server-secret-of-sufficient-length';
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

describe('resource-guard verifies a real hybrid token (#741)', () => {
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

    // A first deployment on an empty database: with hybrid signing on, the
    // key boot step generates the realm's hybrid pair.
    const throwaway = await bootAuthServer(baseEnvironment(infra, jwt));
    await throwaway.app.dbPool.query(truncateDomainTablesStatement());
    await throwaway.app.redis.flushdb();
    await throwaway.close();
    const environment: Record<string, string> = {
      ...baseEnvironment(infra, jwt),
      ...HYBRID,
    };
    delete environment['JWT_PRIVATE_KEY'];
    delete environment['JWT_PUBLIC_KEY'];
    booted = await bootAuthServer(environment);
    expect(booted.app.jwtUtils.isHybridSigningEnabled()).toBe(true);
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

  async function realm(server: FastifyInstance): Promise<{ id: string }> {
    const found = await server.repositories.realms.findByName(E2E_REALM_NAME);
    if (!found) throw new Error(`no realm ${E2E_REALM_NAME}`);
    return { id: found.id };
  }

  /** A machine client whose tokens name the resource, and the resource server's introspection client. */
  async function seedClients(server: FastifyInstance): Promise<void> {
    const realmId = (await realm(server)).id;
    await server.repositories.oauthClients.create({
      realmId,
      clientId: MACHINE_ID,
      clientSecretHash:
        await server.passwordHasher.hashPassword(MACHINE_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Guard hybrid test machine',
      redirectUris: [],
      scopes: ['notes:read'],
      grantTypes: ['client_credentials'],
      audience: [RESOURCE],
      enabled: true,
    });
    await server.repositories.oauthClients.create({
      realmId,
      clientId: RS_ID,
      clientSecretHash: await server.passwordHasher.hashPassword(RS_SECRET),
      tokenEndpointAuthMethod: 'client_secret_basic',
      name: 'Guard hybrid test resource server',
      redirectUris: [],
      scopes: [],
      grantTypes: ['client_credentials'],
      audience: [RESOURCE],
      enabled: true,
    });
  }

  /** A token of the machine client, from the token endpoint: hybrid, with hybrid signing on. */
  async function machineToken(): Promise<string> {
    return (await machineTokenResponse()).access_token;
  }

  /** The machine client's token response: the token, and its detached signature beside it (#1233). */
  async function machineTokenResponse(): Promise<{
    access_token: string;
    access_token_pqc_signature?: string;
  }> {
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: MACHINE_ID,
        client_secret: MACHINE_SECRET,
        scope: 'notes:read',
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<{
      access_token: string;
      access_token_pqc_signature?: string;
    }>();
  }

  /**
   * The guard's `fetch`: a request under the issuer, answered by the auth
   * server through `inject`, the JWKS GET and the introspection POST alike.
   * Counts the requests of each path.
   */
  function fetchThrough(server: FastifyInstance) {
    const requests = new Map<string, number>();
    const fetch = async (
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
      requests.set(url.pathname, (requests.get(url.pathname) ?? 0) + 1);
      const response = await server.inject({
        method: init?.method === 'POST' ? 'POST' : 'GET',
        // The query too: the reference endpoint takes the digest there.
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
    return { fetch, requests };
  }

  /** A resource server: one route behind the guard, which answers with the token's `pqcVerified`. */
  async function resourceServer(
    options: Record<string, unknown>
  ): Promise<FastifyInstance> {
    const rs = Fastify();
    await rs.register(plugin.resourceGuardPlugin, {
      resource: RESOURCE,
      authorizationServer: ISSUER,
      requiredScopes: ['notes:read'],
      introspectionClient: { clientId: RS_ID, clientSecret: RS_SECRET },
      ...options,
    });
    // The plugin's decorators, typed here: its type augmentation of Fastify
    // comes with a static import, which this suite does not make.
    const { requireBearer } = rs as unknown as {
      requireBearer: preHandlerHookHandler;
    };
    rs.get('/notes', { preHandler: requireBearer }, async (request) => ({
      pqcVerified: (
        request as FastifyRequest & { tokenClaims?: { pqcVerified: boolean } }
      ).tokenClaims?.pqcVerified,
    }));
    await rs.ready();
    return rs;
  }

  it.each(['jwt', 'introspection'] as const)(
    "accepts a real hybrid token in pqc: 'required' mode (%s validation)",
    async (validationMode) => {
      const token = await machineToken();
      expect(decodeProtectedHeader(token)).toMatchObject({
        pqc_alg: 'ML-DSA-87',
        pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
      });
      const { fetch, requests } = fetchThrough(app());
      const rs = await resourceServer({
        pqc: 'required',
        validationMode,
        fetch,
      });
      try {
        const response = await rs.inject({
          method: 'GET',
          url: '/notes',
          headers: { authorization: `Bearer ${token}` },
        });
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).toEqual({ pqcVerified: true });
        // The detached signature came from introspection, once.
        expect(requests.get('/oauth/introspect')).toBe(1);
        expect(requests.get('/.well-known/jwks.json')).toBe(1);
      } finally {
        await rs.close();
      }
    },
    60_000
  );

  it('accepts a real hybrid token by reference, with no introspection credentials (#1234)', async () => {
    const token = await machineToken();
    const { fetch, requests } = fetchThrough(app());
    const rs = await resourceServer({
      pqc: 'required',
      introspectionClient: undefined,
      fetch,
    });
    try {
      for (let request = 0; request < 2; request += 1) {
        const response = await rs.inject({
          method: 'GET',
          url: '/notes',
          headers: { authorization: `Bearer ${token}` },
        });
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).toEqual({ pqcVerified: true });
      }
      // The endpoint the realm's metadata names, asked once for the token.
      expect(requests.get('/.well-known/oauth-authorization-server')).toBe(1);
      expect(requests.get('/pqc/signature')).toBe(1);
      expect(requests.get('/oauth/introspect')).toBeUndefined();
    } finally {
      await rs.close();
    }
  }, 60_000);

  it('accepts a real hybrid token whose ML-DSA signature the client passes in the PQC-Signature header (#1234)', async () => {
    const { access_token: token, access_token_pqc_signature: signature } =
      await machineTokenResponse();
    expect(signature).toEqual(expect.any(String));
    const { fetch, requests } = fetchThrough(app());
    const rs = await resourceServer({
      pqc: 'required',
      introspectionClient: undefined,
      fetch,
    });
    try {
      const field = `:${Buffer.from(signature ?? '', 'base64url').toString('base64')}:`;
      const response = await rs.inject({
        method: 'GET',
        url: '/notes',
        headers: { authorization: `Bearer ${token}`, 'pqc-signature': field },
      });
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toEqual({ pqcVerified: true });
      // The field carries the ML-DSA signature only. The token's set has an
      // SLH-DSA key too (#1195), and the guard asks the reference endpoint,
      // once, for the hash-based one.
      expect(requests.get('/pqc/signature')).toBe(1);
      expect(requests.get('/oauth/introspect')).toBeUndefined();
    } finally {
      await rs.close();
    }
  }, 60_000);

  it('refuses a token signed with its classical key alone with pqc unset, as the realm JWKS publishes an AKP key', async () => {
    const jwks = await app().inject({
      method: 'GET',
      url: '/.well-known/jwks.json',
    });
    expect(
      jwks.json<{ keys: { kty: string }[] }>().keys.map((key) => key.kty)
    ).toContain('AKP');
    const classical = await signTestAccessToken(app(), await realm(app()), {
      sub: MACHINE_ID,
      clientId: MACHINE_ID,
      aud: RESOURCE,
      scope: 'notes:read',
    });
    expect(decodeProtectedHeader(classical)).not.toHaveProperty('pqc_alg');
    const { fetch, requests } = fetchThrough(app());
    const rs = await resourceServer({ fetch });
    try {
      const refused = await rs.inject({
        method: 'GET',
        url: '/notes',
        headers: { authorization: `Bearer ${classical}` },
      });
      expect(refused.statusCode).toBe(401);
      expect(refused.json()).toMatchObject({
        error: 'invalid_token',
        error_description:
          'token carries no post-quantum signature, which this resource requires',
      });
      expect(requests.get('/oauth/introspect')).toBeUndefined();

      const accepted = await rs.inject({
        method: 'GET',
        url: '/notes',
        headers: { authorization: `Bearer ${await machineToken()}` },
      });
      expect(accepted.statusCode, accepted.body).toBe(200);
      expect(accepted.json()).toEqual({ pqcVerified: true });
    } finally {
      await rs.close();
    }
  }, 60_000);
});
