import { randomUUID } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-ssf/src/testing/egress-network';
import {
  requireDockerOrSkip,
  truncateDomainTablesStatement,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { decodeProtectedHeader } from 'jose';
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
import type { KeyRetirementOutcome } from './helpers/key-retirement';

/**
 * `@qauth-labs/resource-guard` AND AN EMERGENCY KEY RETIREMENT (#668, ADR-019
 * Decision 9), against a running auth server on real Postgres and Redis.
 *
 * A resource server on the guard verifies a token of the realm's token key.
 * The key is then retired as compromised, and the guard refuses the token:
 *
 * - without a security event, at its next JWKS fetch, because the realm
 *   JWKS no longer lists the key;
 * - with the SSF transmitter on, at once: the transmitter pushes the
 *   `key-emergency-retired` SET to the guard's endpoint, the guard verifies
 *   it against the transmitter's JWKS and denies the `kid`, while its token
 *   JWKS is still cached.
 *
 * The guard is loaded as a resource server outside this workspace loads it:
 * by its package entry point, at run time. The auth server's own code never
 * imports an SDK (the module boundaries of `.oxlintrc.json`), and the guard
 * needs nothing of the server. It reaches the auth server's JWKS through
 * `inject`, and the transmitter reaches the guard's endpoint through the
 * egress client's fixture network, which replaces only the client's two
 * network edges (DNS and dialler), as the SSF transmitter suite does.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const network = vi.hoisted(() => ({
  current: undefined as EgressTransport | undefined,
}));

vi.mock(
  '../../../../libs/server/egress/src/lib/transport',
  async (importOriginal) => {
    const actual = await importOriginal<Record<string, unknown>>();
    const current = (): EgressTransport => {
      if (network.current === undefined) throw new Error('no fixture network');
      return network.current;
    };
    return {
      ...actual,
      NODE_TRANSPORT: {
        resolveHost: (...args: Parameters<EgressTransport['resolveHost']>) =>
          current().resolveHost(...args),
        exchange: (...args: Parameters<EgressTransport['exchange']>) =>
          current().exchange(...args),
      },
    };
  }
);

/** The harness realm's issuer (`JWT_ISSUER` of `baseEnvironment`). */
const ISSUER = 'https://auth.example.com';
/** The resource server the guard protects: its machine client's tokens name it in `aud`. */
const RESOURCE = 'https://notes.example.com';
const MACHINE_ID = 'guard-retirement-machine';
const MACHINE_SECRET = 'guard-retirement-machine-secret-of-sufficient-length';
const OPERATOR = 'guard-retirement-operator';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const PUSH = 'urn:ietf:rfc:8935';
const KEY_RETIRED = 'urn:qauth:secevent:key-emergency-retired:v1-rc.0';
/** A public address the fixture DNS hands out for the guard's endpoint. */
const GUARD_ADDRESS = '93.184.215.14';
const GUARD_HOST = 'guard.egress.test';
/** The `authorization_header` of the guard's stream, which the guard checks. */
const RECEIVER_SECRET = `Bearer guard-receiver-${'s'.repeat(32)}`;
/** How long the realm takes to push a SET to a stream. */
const DELIVERY_BOUND_MS = 20_000;

/** The part of the guard's public API this suite drives. */
interface ResourceGuardInstance {
  authenticate(authorization: string): Promise<{ readonly audience: string[] }>;
  handleSecurityEventPush(request: {
    readonly body: unknown;
    readonly contentType?: string;
    readonly authorization?: string;
  }): Promise<{ readonly statusCode: number; readonly body?: unknown }>;
  isKidDenied(kid: string): boolean;
}

interface ResourceGuardModule {
  readonly ResourceGuard: new (
    config: Record<string, unknown>
  ) => ResourceGuardInstance;
}

/** The guard's package, by its entry point (`exports["."]` of its package.json). */
async function loadResourceGuard(): Promise<ResourceGuardModule> {
  const entry = pathToFileURL(
    resolve(__dirname, '../../../../libs/sdk/resource-guard/src/index.ts')
  ).href;
  return (await import(/* @vite-ignore */ entry)) as ResourceGuardModule;
}

/** The reason of the guard's refusal, or `undefined` when it accepted the token. */
async function refusalReason(
  guard: ResourceGuardInstance,
  token: string
): Promise<unknown> {
  try {
    await guard.authenticate(`Bearer ${token}`);
    return undefined;
  } catch (error) {
    return (error as { reason?: unknown }).reason ?? error;
  }
}

describe('resource-guard and an emergency key retirement (#668)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let net: FixtureNetwork | undefined;
  let endpoint: FixtureServer;
  let guards: ResourceGuardModule;
  let dockerUp = false;
  const booted: BootedAuthServer[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    net = await createFixtureNetwork();
    endpoint = await net.serve(GUARD_ADDRESS, (_req, _body, res) => {
      res.writeHead(503);
      res.end();
    });
    guards = await loadResourceGuard();
  }, 240_000);

  afterAll(async () => {
    await net?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !net) {
      ctx.skip();
      return;
    }
    net.dns.clear();
    net.dns.set(GUARD_HOST, [GUARD_ADDRESS]);
    endpoint.requests.length = 0;
    network.current = net.transport;
    await emptyStores();
  }, 120_000);

  afterEach(async () => {
    await Promise.all(booted.splice(0).map(async (server) => server.close()));
  });

  /**
   * A deployment that sets no key variable, plus `extra`: the store holds the
   * keys. A key variable that holds a compromised key refuses the boot, so
   * no test here sets one. A failed push is retried within seconds, as in
   * the SSF suites, rather than after the default 30.
   */
  function variables(
    extra: Record<string, string> = {}
  ): Record<string, string> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    const environment: Record<string, string> = {
      ...baseEnvironment(infra, jwt),
      EVENT_DELIVERY_RETRY_INITIAL_DELAY: '1',
      EVENT_DELIVERY_RETRY_MAX_DELAY: '2',
      ...extra,
    };
    delete environment['JWT_PRIVATE_KEY'];
    delete environment['JWT_PUBLIC_KEY'];
    return environment;
  }

  async function boot(
    environment: Record<string, string> = variables()
  ): Promise<FastifyInstance> {
    const server = await bootAuthServer(environment);
    booted.push(server);
    return server.app;
  }

  /** Empty the database and Redis through a throwaway server: the next boot is a first one. */
  async function emptyStores(): Promise<void> {
    const server = await bootAuthServer(variables());
    await server.app.dbPool.query(truncateDomainTablesStatement());
    await server.app.redis.flushdb();
    await server.close();
  }

  async function realmId(app: FastifyInstance): Promise<string> {
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error(`no realm ${E2E_REALM_NAME}`);
    return realm.id;
  }

  /** A machine client whose tokens name the guard's resource in `aud`, and one of its tokens. */
  async function resourceToken(app: FastifyInstance): Promise<string> {
    await app.repositories.oauthClients.create({
      realmId: await realmId(app),
      clientId: MACHINE_ID,
      clientSecretHash: await app.passwordHasher.hashPassword(MACHINE_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Guard retirement test machine',
      redirectUris: [],
      scopes: ['notes:read'],
      grantTypes: ['client_credentials'],
      audience: [RESOURCE],
      enabled: true,
    });
    return clientCredentialsToken(
      app,
      MACHINE_ID,
      MACHINE_SECRET,
      'notes:read'
    );
  }

  async function clientCredentialsToken(
    app: FastifyInstance,
    clientId: string,
    clientSecret: string,
    scope: string
  ): Promise<string> {
    const response = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: clientId,
        client_secret: clientSecret,
        scope,
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<{ access_token: string }>().access_token;
  }

  /**
   * The guard's `fetch`: a GET under the issuer, answered by the auth server
   * through `inject`. Counts the fetches of each path.
   */
  function fetchThrough(app: FastifyInstance) {
    const fetches = new Map<string, number>();
    const fetch = async (input: string | URL) => {
      const url = new URL(String(input));
      if (url.origin !== ISSUER)
        throw new Error(`the guard fetched ${url.href}`);
      fetches.set(url.pathname, (fetches.get(url.pathname) ?? 0) + 1);
      const response = await app.inject({ method: 'GET', url: url.pathname });
      return {
        ok: response.statusCode >= 200 && response.statusCode < 300,
        status: response.statusCode,
        json: async () => response.json<unknown>(),
        text: async () => response.body,
      };
    };
    return { fetch, fetches };
  }

  /**
   * Retire `kid` on `app`, as a node runs it: its own key rotation, and its
   * copy of the denylist told the retired kids once the transaction commits.
   * The same wiring as the emergency retirement suite.
   */
  async function retireOnNode(
    app: FastifyInstance,
    kid: string
  ): Promise<KeyRetirementOutcome> {
    const { retireKeyNow } = await import('./helpers/key-retirement');
    const { invalidateKeyDenylist } = await import('./helpers/key-denylist');
    const { hostKeyRetirementApproval } = await import('./helpers/keys-retire');
    const rotation = app.keyRotation;
    if (rotation === null) throw new Error('the node holds no signer');
    return retireKeyNow(
      {
        retire: (input) => rotation.retireNow(input),
        refreshTokens: app.repositories.refreshTokens,
        events: app.repositories.events,
        adminAuditLog: app.repositories.adminAuditLog,
        sessions: app.sessionService,
        invalidateDenylist: (retired) =>
          invalidateKeyDenylist(
            app.keyDenylist,
            {
              redis: () => app.redis,
              listDenied: () => app.repositories.realmPublicKeys.listDenied(),
            },
            app.log,
            retired
          ),
      },
      {
        realmId: await realmId(app),
        kid,
        approval: hostKeyRetirementApproval(OPERATOR),
      }
    );
  }

  it('refuses a token of the retired key at its next JWKS fetch, without the event', async () => {
    const app = await boot();
    const token = await resourceToken(app);
    const kid = String(decodeProtectedHeader(token)['kid']);
    const { fetch, fetches } = fetchThrough(app);
    // A cache lifetime the operator lowered, which the rule allows, so the
    // next fetch comes within the test.
    const cacheTtlMs = 1_000;
    const guard = new guards.ResourceGuard({
      resource: RESOURCE,
      authorizationServer: ISSUER,
      requiredScopes: ['notes:read'],
      jwksCacheTtlMs: cacheTtlMs,
      fetch,
    });
    await expect(guard.authenticate(`Bearer ${token}`)).resolves.toMatchObject({
      audience: [RESOURCE],
    });

    const { record } = await retireOnNode(app, kid);
    const [replacement] = record.replacements;
    await new Promise((settle) => setTimeout(settle, cacheTtlMs + 100));

    // The fetch the expired cache makes no longer lists the key.
    expect(await refusalReason(guard, token)).toBe('no matching signing key');
    expect(fetches.get('/.well-known/jwks.json')).toBe(2);
    // The replacement key signs, and the guard verifies its tokens.
    const fresh = await clientCredentialsToken(
      app,
      MACHINE_ID,
      MACHINE_SECRET,
      'notes:read'
    );
    expect(decodeProtectedHeader(fresh)['kid']).toBe(replacement?.kid);
    expect(await refusalReason(guard, fresh)).toBeUndefined();
  }, 180_000);

  it('refuses a token of the retired key at once when the transmitter pushes the retirement event', async () => {
    const app = await boot(variables({ SSF_TRANSMITTER_ENABLED: 'true' }));
    const realm = await realmId(app);
    await app.dbPool.query(
      'UPDATE realms SET ssf_transmitter_enabled = true WHERE id = $1',
      [realm]
    );
    // The resolver caches realm rows; a test must not wait out its cache.
    app.realmHostCache.clear();

    // The stream's receiver: a client of the realm with `ssf:stream`.
    const receiverId = `guard-receiver-${randomUUID()}`;
    const receiverSecret = `secret-${randomUUID()}`;
    await app.repositories.oauthClients.create({
      realmId: realm,
      clientId: receiverId,
      clientSecretHash: await app.passwordHasher.hashPassword(receiverSecret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Guard SSF receiver',
      redirectUris: [],
      scopes: ['ssf:stream'],
      grantTypes: ['client_credentials'],
      audience: [ISSUER],
      enabled: true,
      requirePkce: false,
    });
    const receiverToken = await clientCredentialsToken(
      app,
      receiverId,
      receiverSecret,
      'ssf:stream'
    );
    const created = await app.inject({
      method: 'POST',
      url: '/ssf/stream',
      headers: { authorization: `Bearer ${receiverToken}` },
      payload: {
        events_requested: [KEY_RETIRED],
        delivery: {
          method: PUSH,
          endpoint_url: `https://${GUARD_HOST}/ssf/events`,
          authorization_header: RECEIVER_SECRET,
        },
        description: 'resource-guard',
      },
    });
    expect(created.statusCode, created.body).toBe(201);
    const stream = created.json<{
      stream_id: string;
      events_delivered: string[];
    }>();
    expect(stream.events_delivered).toEqual([KEY_RETIRED]);
    // The delivery role takes the realm's first stream at its next cycle,
    // within a second, and sends it what is committed from then on: wait for
    // it, as a stream in use exists long before a key is retired.
    await vi.waitFor(
      async () => {
        const { rows } = await app.dbPool.query(
          `SELECT 1 FROM event_delivery_positions WHERE realm_id = $1 AND destination_kind = 'ssf'`,
          [realm]
        );
        expect(
          rows,
          'the delivery role has not taken the stream yet'
        ).toHaveLength(1);
      },
      { timeout: DELIVERY_BOUND_MS, interval: 100 }
    );

    // The resource server: the rule's 5-minute cache, and the endpoint the
    // stream pushes to, mounted as a host mounts the guard's handler.
    const { fetch, fetches } = fetchThrough(app);
    const guard = new guards.ResourceGuard({
      resource: RESOURCE,
      authorizationServer: ISSUER,
      requiredScopes: ['notes:read'],
      securityEvents: {
        audience: receiverId,
        authorizationHeader: RECEIVER_SECRET,
      },
      fetch,
    });
    const answers: number[] = [];
    endpoint.handler = (req, body, res) => {
      void guard
        .handleSecurityEventPush({
          body: body.toString('utf8'),
          contentType: req.headers['content-type'],
          authorization: req.headers['authorization'],
        })
        .then((answer) => {
          answers.push(answer.statusCode);
          res.writeHead(
            answer.statusCode,
            answer.body === undefined
              ? {}
              : { 'content-type': 'application/json' }
          );
          res.end(
            answer.body === undefined ? undefined : JSON.stringify(answer.body)
          );
        })
        .catch(() => {
          res.writeHead(500);
          res.end();
        });
    };

    const token = await resourceToken(app);
    const kid = String(decodeProtectedHeader(token)['kid']);
    expect(await refusalReason(guard, token)).toBeUndefined();
    expect(fetches.get('/.well-known/jwks.json')).toBe(1);

    await retireOnNode(app, kid);

    /** What the transmitter and the guard did, for a failure's message. */
    const delivery = async (): Promise<string> => {
      const { rows } = await app.dbPool.query(
        `SELECT status, attempt_count, last_status_code, last_error_class FROM event_deliveries
         WHERE destination_kind = 'ssf' AND destination_id = $1`,
        [stream.stream_id]
      );
      return JSON.stringify({
        answers,
        pushes: endpoint.requests.length,
        deliveries: rows,
      });
    };
    await vi.waitFor(
      async () => expect(guard.isKidDenied(kid), await delivery()).toBe(true),
      {
        timeout: DELIVERY_BOUND_MS,
        interval: 100,
      }
    );
    expect(answers, await delivery()).toEqual([202]);
    expect(endpoint.requests).toHaveLength(1);
    expect(endpoint.requests[0]?.headers['content-type']).toBe(
      'application/secevent+jwt'
    );

    // Refused at once: the token JWKS is still the one cached before the
    // retirement, which lists the key, and the guard fetched it no more.
    expect(await refusalReason(guard, token)).toBe('signing key is denied');
    expect(fetches.get('/.well-known/jwks.json')).toBe(1);
    expect(fetches.get('/ssf/jwks.json')).toBe(1);
  }, 180_000);
});
