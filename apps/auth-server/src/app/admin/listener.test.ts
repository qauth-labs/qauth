/**
 * THE CLIENT'S ADDRESS ON THE ADMIN LISTENER (#1931, ADR-019 Decisions 7 and 8).
 *
 * The listener here is the real one, `createAdminServer` with
 * `installAdminApi`: its ceilings, its pipeline and its DPoP service, with the
 * counts in memory. `TRUST_PROXY` and `ADMIN_API_TRUST_PROXY` go through the
 * server's own environment schema. Only what verifies a token and what reads
 * the database are stand-ins. The address an admin event records is held by
 * `admin-change-events.integration.test.ts`.
 */
import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { envSchema } from '../../config/env-schema';
import {
  dpopProof,
  type DpopTestKey,
  dpopTestKey,
} from '../../testing/admin-dpop';
import { API_FAMILY_AUDIENCES } from '../api-conventions/families';
import {
  type AdminOperation,
  createAdminOperationRegistry,
  defineOperation,
  operationSchemaExtensions,
} from '../helpers/admin-operations';
import { ADMIN_SCOPE_LIST } from '../helpers/admin-scopes';
import {
  ADMIN_TOKEN_REFUSAL_RATE_LIMIT,
  DEFAULT_ADMIN_RATE_LIMIT,
} from '../plugins/admin-operations';

const settings = vi.hoisted(() => ({ env: {} as Record<string, unknown> }));
vi.mock('../../config/env', () => ({ env: settings.env }));

const BASE_URL = 'https://admin.example.com';
const ISSUER = 'https://operator.example.com';
const OPERATOR = {
  id: '018f2d6e-0000-7000-8000-000000000011',
  issuer: ISSUER,
  enabled: true,
  isOperator: true,
};
const USER = '018f2d6e-0000-7000-8000-000000000013';
const TOKEN = 'admin.access.token';
const PATH = `/admin/v1-rc.0/realms/${OPERATOR.id}`;
const OPENAPI_PATH = '/admin/v1-rc.0/openapi.json';

/** The proxy in front of the listener, two of its clients, and a caller that goes past it. */
const PROXY = '192.0.2.10';
const CLIENT = '203.0.113.7';
const OTHER_CLIENT = '203.0.113.8';
const DIRECT_CALLER = '198.51.100.7';

const { max: FIRST_COUNT } = DEFAULT_ADMIN_RATE_LIMIT;
const { max: SECOND_COUNT } = ADMIN_TOKEN_REFUSAL_RATE_LIMIT;

/** Over 1,000 calls take more than the default 5 s on a loaded runner. */
const MANY_CALLS_MS = 30_000;

const READ = defineOperation({
  id: 'fixtureRealms.get',
  class: 'read',
  effects: [],
  permissions: ['realms.read'],
  description: 'Read a realm (fixture).',
});

let source: FastifyInstance | undefined;

afterEach(async () => {
  // Closes the admin listener too.
  await source?.close();
  source = undefined;
});

/** The admin listener as `environment` sets it, with one admin whose token is bound to `key`. */
async function adminListener(
  environment: Record<string, string>
): Promise<{ admin: FastifyInstance; key: DpopTestKey }> {
  Object.assign(
    settings.env,
    envSchema.parse({
      NODE_ENV: 'test',
      DATABASE_URL: 'postgres://qauth:qauth@127.0.0.1:1/qauth-unreachable',
      JWT_ISSUER: 'https://auth.example.com',
      EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
      EMAIL_BASE_URL: 'https://auth.example.com',
      RATE_LIMIT_ENABLED: 'false',
      DPOP_ENABLED: 'true',
      ADMIN_API_ENABLED: 'true',
      ADMIN_API_BASE_URL: BASE_URL,
      ...environment,
    })
  );
  const { createAdminServer, installAdminApi } = await import('./listener');
  const key = await dpopTestKey();
  const app = Fastify({ logger: false });
  source = app;
  const usedProofs = new Set<string>();
  for (const [name, value] of Object.entries({
    db: {
      transaction: async (work: (transaction: unknown) => Promise<unknown>) =>
        work({}),
    },
    redis: {
      set: async (proof: string) => {
        if (usedProofs.has(proof)) return null;
        usedProofs.add(proof);
        return 'OK';
      },
    },
    dpop: { algorithms: ['ES256'] },
    egress: {},
    jwtUtils: {
      extractCredentialFromHeader: (header: string | undefined) => {
        const [scheme, token] = (header ?? '').split(' ');
        return scheme === 'DPoP' ? { scheme, token } : null;
      },
      decodeTokenUnsafe: (token: string) => {
        if (token !== TOKEN) throw new Error('not a token');
        return { iss: ISSUER };
      },
    },
    verifyRequestAccessToken: async (
      request: FastifyRequest,
      policy: {
        requireDpop: (
          request: FastifyRequest,
          token: string,
          claims: Record<string, unknown>
        ) => Promise<void>;
      }
    ) => {
      const claims = {
        iss: ISSUER,
        sub: USER,
        exp: Math.floor(Date.now() / 1000) + 300,
        jti: 'jti-1',
        aud: API_FAMILY_AUDIENCES.admin,
        scope: ADMIN_SCOPE_LIST.join(' '),
        clientId: 'admin-console',
        cnf: { jkt: key.thumbprint },
      };
      await policy.requireDpop(request, TOKEN, claims);
      return claims;
    },
    repositories: {
      realms: {
        findByIssuer: async () => OPERATOR,
        findById: async () => OPERATOR,
      },
      users: {
        findById: async () => ({
          id: USER,
          enabled: true,
          realmId: OPERATOR.id,
        }),
      },
      oauthClients: {
        findByClientId: async (_realmId: string, clientId: string) => ({
          clientId,
          notValidBefore: null,
          suspended: false,
        }),
      },
      adminGrants: {
        listLive: async () => [
          {
            grant: {
              id: 'grant-1',
              builtInRole: 'viewer',
              roleId: null,
              targetRealmId: OPERATOR.id,
            },
            role: null,
          },
        ],
      },
      adminAuditLog: { appendAdminAudit: async () => undefined },
      serviceAccounts: { findByUser: async () => undefined },
    },
  })) {
    app.decorate(name, value as never);
  }
  const admin = createAdminServer();
  await installAdminApi(admin, app, {
    registry: createAdminOperationRegistry([READ as AdminOperation], {
      reserved: [],
    }),
    routes: (scope) => {
      scope.get(
        '/admin/v1-rc.0/realms/:realmId',
        {
          config: { operation: READ.id },
          schema: {
            ...operationSchemaExtensions(READ),
            params: z.object({ realmId: z.uuid() }),
          },
        },
        async (request) => ({ address: request.ip })
      );
    },
  });
  await app.ready();
  await admin.ready();
  return { admin, key };
}

/** Who sends a call: the address that connects, and the headers it sends. */
interface Caller {
  readonly from: string;
  readonly headers?: Readonly<Record<string, string>>;
}

/** A client of the proxy, which appends its address to what the client `sent` in the header. */
const behindProxy = (client: string, sent?: string): Caller => ({
  from: PROXY,
  headers: {
    'x-forwarded-for': sent === undefined ? client : `${sent}, ${client}`,
  },
});

/** A new address per call. */
const madeUpAddress = (call: number) =>
  `198.18.${Math.floor(call / 250)}.${(call % 250) + 1}`;

const send = (
  admin: FastifyInstance,
  { from, headers = {} }: Caller,
  extra: Readonly<Record<string, string>> = {},
  url = PATH
) =>
  admin.inject({
    method: 'GET',
    url,
    remoteAddress: from,
    headers: { ...headers, ...extra },
  });

/** A call with a valid token and a proof for `url`. */
async function sendValid(
  { admin, key }: Awaited<ReturnType<typeof adminListener>>,
  caller: Caller,
  url = `${BASE_URL}${PATH}`
) {
  const dpop = await dpopProof(key, {
    method: 'GET',
    url,
    accessToken: TOKEN,
  });
  return send(admin, caller, { authorization: `DPoP ${TOKEN}`, dpop });
}

/** The status of each of `count` calls with a made-up DPoP token. */
async function sendMadeUp(
  admin: FastifyInstance,
  count: number,
  caller: (call: number) => Caller
): Promise<number[]> {
  const statuses: number[] = [];
  for (let call = 0; call < count; call += 1) {
    statuses.push(
      (await send(admin, caller(call), { authorization: 'DPoP made-up' }))
        .statusCode
    );
  }
  return statuses;
}

/** What `count` calls of one address are answered: 401 up to the first count, then 429. */
const ofOneAddress = (count: number) =>
  Array.from({ length: count }, (_, call) => (call < FIRST_COUNT ? 401 : 429));

describe('ADMIN_API_TRUST_PROXY unset', () => {
  it.each([
    ['TRUST_PROXY unset too', {}],
    ['TRUST_PROXY names the proxy', { TRUST_PROXY: PROXY }],
  ] as [string, Record<string, string>][])(
    'counts the address that connects, whatever X-Forwarded-For says: %s',
    async (_what, environment) => {
      const listener = await adminListener(environment);
      const { admin } = listener;
      const caller = (call: number) => behindProxy(madeUpAddress(call));
      expect(await sendMadeUp(admin, FIRST_COUNT + 1, caller)).toEqual(
        ofOneAddress(FIRST_COUNT + 1)
      );
      expect((await sendValid(listener, behindProxy(CLIENT))).json()).toEqual({
        address: PROXY,
      });
    }
  );

  it(
    'holds every client of the proxy to one second count',
    async () => {
      const listener = await adminListener({ TRUST_PROXY: PROXY });
      await sendMadeUp(listener.admin, SECOND_COUNT, () => behindProxy(CLIENT));
      expect(
        (await sendValid(listener, behindProxy(OTHER_CLIENT))).statusCode
      ).toBe(429);
    },
    MANY_CALLS_MS
  );
});

describe('ADMIN_API_TRUST_PROXY names the proxy', () => {
  const ENVIRONMENT = { ADMIN_API_TRUST_PROXY: PROXY };

  it(
    'answers 429 to a client past the second count, and still takes a valid token of another',
    async () => {
      const listener = await adminListener(ENVIRONMENT);
      expect(
        await sendMadeUp(listener.admin, SECOND_COUNT, () =>
          behindProxy(CLIENT)
        )
      ).toEqual(ofOneAddress(SECOND_COUNT));

      const held = await sendValid(listener, behindProxy(CLIENT));
      expect(held.statusCode).toBe(429);
      expect(Number(held.headers['retry-after'])).toBeGreaterThan(0);

      const other = await sendValid(listener, behindProxy(OTHER_CLIENT));
      expect(other.statusCode).toBe(200);
      expect(other.json()).toEqual({ address: OTHER_CLIENT });
    },
    MANY_CALLS_MS
  );

  it('counts a caller that is not listed by its own address, whatever X-Forwarded-For it sends', async () => {
    const listener = await adminListener(ENVIRONMENT);
    const caller = (call: number) => ({
      ...behindProxy(madeUpAddress(call)),
      from: DIRECT_CALLER,
    });
    expect(await sendMadeUp(listener.admin, FIRST_COUNT + 1, caller)).toEqual(
      ofOneAddress(FIRST_COUNT + 1)
    );
    expect((await sendValid(listener, caller(0))).json()).toEqual({
      address: DIRECT_CALLER,
    });
  });

  it('gives a client no new count for the entries it adds to X-Forwarded-For itself', async () => {
    const listener = await adminListener(ENVIRONMENT);
    // The last call names the proxy's own address, which is trusted.
    const caller = (call: number) =>
      behindProxy(CLIENT, call < FIRST_COUNT ? madeUpAddress(call) : PROXY);
    expect(await sendMadeUp(listener.admin, FIRST_COUNT + 1, caller)).toEqual(
      ofOneAddress(FIRST_COUNT + 1)
    );
    expect((await sendValid(listener, caller(0))).json()).toEqual({
      address: CLIENT,
    });
  });

  it('keeps to one count for the proxy that forwards no bare address, such as one with its port', async () => {
    const listener = await adminListener(ENVIRONMENT);
    const caller = (call: number) => behindProxy(`${CLIENT}:${40_000 + call}`);
    expect(await sendMadeUp(listener.admin, FIRST_COUNT + 1, caller)).toEqual(
      ofOneAddress(FIRST_COUNT + 1)
    );
  });

  it('counts the calls to the OpenAPI document by client', async () => {
    const { admin } = await adminListener(ENVIRONMENT);
    const read = async (client: string) =>
      (await send(admin, behindProxy(client), {}, OPENAPI_PATH)).statusCode;
    for (let call = 0; call < FIRST_COUNT; call += 1) {
      expect(await read(CLIENT)).toBe(200);
    }
    expect(await read(CLIENT)).toBe(429);
    expect(await read(OTHER_CLIENT)).toBe(200);
  });

  it('holds a call to ADMIN_API_BASE_URL, whatever X-Forwarded-Host and X-Forwarded-Proto say', async () => {
    const listener = await adminListener(ENVIRONMENT);
    const caller: Caller = {
      from: PROXY,
      headers: {
        'x-forwarded-for': CLIENT,
        'x-forwarded-host': 'other.example.net',
        'x-forwarded-proto': 'http',
      },
    };
    expect((await sendValid(listener, caller)).statusCode).toBe(200);
    for (const base of [
      'http://other.example.net',
      'https://other.example.net',
      'http://admin.example.com',
    ]) {
      const refused = await sendValid(listener, caller, `${base}${PATH}`);
      expect(refused.statusCode, base).toBe(401);
      expect(refused.json(), base).toMatchObject({
        code: 'invalid_dpop_proof',
      });
      expect(refused.body, base).not.toContain('other.example.net');
      expect(JSON.stringify(refused.headers), base).not.toContain(
        'other.example.net'
      );
    }
  });
});
