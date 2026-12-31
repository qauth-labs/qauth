/**
 * EVERY LIST AND EVERY FREE-FORM OBJECT OF A REQUEST IS COUNTED BEFORE IT IS
 * PARSED (#1867), on the admin and developer APIs, and the admin listener's
 * second count of refused calls is wired.
 *
 * Boots the app and its admin listener with no database and no Redis, as
 * `route-surfaces.test.ts` boots the app, and reads the request schemas of the
 * routes as they register: an array or a record in one that is not a
 * `boundedArray` or a `boundedRecord` (`@qauth-labs/shared-validation`) can
 * let a caller choose how many issues a request makes. The realm policies are
 * checked too: a policy patch takes any value, and its merged document is
 * parsed with their schema.
 */
import { generateKeyPairSync } from 'node:crypto';

import { REALM_POLICY_REGISTRY } from '@qauth-labs/fastify-plugin-realm-policy';
import Fastify, { type FastifyInstance, type RouteOptions } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import {
  ADMIN_TOKEN_REFUSAL_RATE_LIMIT,
  DEFAULT_ADMIN_RATE_LIMIT,
} from './plugins/admin-operations';

/** The parts of a route's schema a caller fills. */
const REQUEST_PARTS = ['params', 'querystring', 'headers', 'body'] as const;

/**
 * The one record that is not counted: the realm file of an import. Any member
 * of any value passes here, so it raises no issue, and the realm file's own
 * parser, which knows every member, then refuses the others.
 */
const NOT_COUNTED: readonly string[] = [
  'POST /admin/v1-rc.0/realms/:realmId/imports body/file',
  'POST /admin/v1-rc.0/realms/:realmId/imports/apply body/file',
];

/** What the walk reads of a Zod definition: the schemas each kind holds. */
interface Definition {
  readonly type: string;
  readonly shape?: Record<string, z.core.$ZodType>;
  readonly element?: z.core.$ZodType;
  readonly keyType?: z.core.$ZodType;
  readonly valueType?: z.core.$ZodType;
  readonly innerType?: z.core.$ZodType;
  readonly catchall?: z.core.$ZodType;
  readonly options?: readonly z.core.$ZodType[];
  readonly in?: z.core.$ZodType;
  readonly out?: z.core.$ZodType;
}

/** The kinds of schema that hold no other. */
const LEAVES: ReadonlySet<string> = new Set([
  'string',
  'number',
  'int',
  'boolean',
  'null',
  'literal',
  'enum',
  'unknown',
  'never',
  'transform',
]);

/** The path of every array and record in `schema` that does not count its members first. */
function uncounted(schema: z.core.$ZodType, path: string): string[] {
  const def = schema._zod.def as unknown as Definition;
  const { traits } = schema._zod;
  const within = (
    [
      ...Object.entries(def.shape ?? {}),
      ['*', def.element],
      ['*', def.keyType],
      ['*', def.valueType],
      ['*', def.catchall],
      ['', def.innerType],
      ['', def.in],
      ['', def.out],
      ...(def.options ?? []).map((option) => ['', option] as const),
    ] as const
  ).flatMap(([name, held]) =>
    held === undefined
      ? []
      : uncounted(held, name === '' ? path : `${path}/${name}`)
  );
  if (def.type === 'array')
    return traits.has('CountedArray') ? within : [path, ...within];
  if (def.type === 'record')
    return traits.has('CountedRecord') ? within : [path, ...within];
  const known =
    LEAVES.has(def.type) ||
    within.length > 0 ||
    def.shape !== undefined ||
    def.innerType !== undefined ||
    def.in !== undefined ||
    def.options !== undefined;
  // A kind of schema the walk does not know could hide a list: name it.
  return known ? within : [`${path} (${def.type})`];
}

const { privateKey, publicKey } = generateKeyPairSync('ed25519');

/** A deployment with the admin listener on, whose database and Redis are never dialled. */
const ENVIRONMENT: Record<string, string> = {
  NODE_ENV: 'test',
  JWT_ISSUER: 'https://auth.example.com',
  JWT_PRIVATE_KEY: privateKey
    .export({ type: 'pkcs8', format: 'pem' })
    .toString(),
  JWT_PUBLIC_KEY: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  SESSION_COOKIE_SECRET:
    'request-bounds-session-secret-of-at-least-32-characters',
  EMAIL_PROVIDER: 'mock',
  EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
  EMAIL_BASE_URL: 'https://auth.example.com',
  DEFAULT_REALM_NAME: 'master',
  ENABLE_SWAGGER: 'false',
  LOG_LEVEL: 'fatal',
  DATABASE_URL: 'postgres://qauth:qauth@127.0.0.1:1/qauth-unreachable',
  REDIS_URL: 'redis://127.0.0.1:1',
  // The counts of the ceilings live in memory.
  RATE_LIMIT_ENABLED: 'false',
  DPOP_ENABLED: 'true',
  ADMIN_API_ENABLED: 'true',
  ADMIN_API_BASE_URL: 'https://admin.example.com',
};

describe('the requests of the admin and developer APIs (#1867)', () => {
  const savedEnv = new Map<string, string | undefined>();
  const routes: RouteOptions[] = [];
  let server: FastifyInstance;
  let admin: FastifyInstance;

  beforeAll(async () => {
    for (const [key, value] of Object.entries(ENVIRONMENT)) {
      savedEnv.set(key, process.env[key]);
      process.env[key] = value;
    }
    const { app } = await import('./app');
    const { createAdminServer } = await import('./admin/listener');
    // The whole app starts here, which on a loaded runner takes longer than
    // Fastify's 10 s for one plugin.
    server = Fastify({ logger: false, pluginTimeout: 0 });
    server.setValidatorCompiler(validatorCompiler);
    server.setSerializerCompiler(serializerCompiler);
    admin = createAdminServer();
    for (const listener of [server, admin]) {
      listener.addHook('onRoute', (route) => {
        routes.push(route);
      });
    }
    await server.register(app, {
      defaultRealmBoot: false,
      adminListener: { server: admin },
    });
    await server.ready();
    await admin.ready();
  }, 120_000);

  afterAll(async () => {
    await server?.close();
    for (const [key, value] of savedEnv) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });

  /** The request schemas of the routes under `prefix`, each with where it is. */
  const requestSchemas = (prefix: string) =>
    routes
      .filter((route) => route.url.startsWith(prefix))
      .flatMap((route) => {
        const schema = (route.schema ?? {}) as Record<string, unknown>;
        return REQUEST_PARTS.flatMap((part) => {
          const held = schema[part];
          return held instanceof z.ZodType
            ? [{ at: `${String(route.method)} ${route.url} ${part}`, held }]
            : [];
        });
      });

  it.each(['/admin/', '/developer/'])(
    'count each list and each free-form object under %s before its members are parsed',
    (prefix) => {
      const schemas = requestSchemas(prefix);
      // The boot registered the family's routes.
      expect(schemas.length).toBeGreaterThan(20);
      expect(
        schemas
          .flatMap(({ at, held }) => uncounted(held, at))
          .filter((path) => !NOT_COUNTED.includes(path))
      ).toEqual([]);
    }
  );

  it('count each list and each free-form object of the realm policies', () => {
    for (const view of ['document', 'input'] as const) {
      expect(uncounted(REALM_POLICY_REGISTRY.schema(view), view)).toEqual([]);
    }
  });

  it('take 32 members of a filed request’s params and query, and refuse 33 with one issue', () => {
    const filing = requestSchemas('/admin/').find(
      ({ at }) => at === 'POST /admin/v1-rc.0/realms/:realmId/approvals body'
    )?.held;
    if (filing === undefined) throw new Error('no approvals route');
    const members = (count: number, value: unknown) =>
      Object.fromEntries(
        Array.from({ length: count }, (_, index) => [`m${index}`, value])
      );
    const operation = 'realms.keys.rotate';
    for (const part of ['params', 'query']) {
      expect(
        filing.safeParse({ operation, [part]: members(32, 'x') }).success,
        part
      ).toBe(true);
      expect(
        filing.safeParse({ operation, [part]: members(33, 1) }).error?.issues,
        part
      ).toMatchObject([{ message: 'At most 32 members', path: [part] }]);
    }
    // The values of one repeated query member are counted first too.
    expect(
      filing.safeParse({ operation, query: { m: Array(33).fill(1) } }).error
        ?.issues
    ).toHaveLength(1);
  });

  it('stop at the admin listener’s second count, before the token is read', async () => {
    const { max: first } = DEFAULT_ADMIN_RATE_LIMIT;
    const { max: second } = ADMIN_TOKEN_REFUSAL_RATE_LIMIT;
    const read = vi.spyOn(admin.jwtUtils, 'decodeTokenUnsafe');
    const call = (authorization: string, remoteAddress = '198.51.100.7') =>
      admin.inject({
        method: 'GET',
        url: '/admin/v1-rc.0/realms/018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f',
        remoteAddress,
        headers: { authorization },
      });
    const statuses: number[] = [];
    for (let sent = 0; sent < second; sent += 1) {
      statuses.push((await call('DPoP made-up')).statusCode);
    }
    expect(new Set(statuses.slice(0, first))).toEqual(new Set([401]));
    expect(new Set(statuses.slice(first))).toEqual(new Set([429]));
    expect(read).toHaveBeenCalledTimes(second);

    const held = await call('DPoP made-up');
    expect(held.statusCode).toBe(429);
    expect(Number(held.headers['retry-after'])).toBeGreaterThan(0);
    expect(read).toHaveBeenCalledTimes(second);
    // Another address has its own counts.
    expect((await call('DPoP made-up', '198.51.100.8')).statusCode).toBe(401);
    expect(read).toHaveBeenCalledTimes(second + 1);
    // Over 1,000 calls take more than the default 5 s on a loaded runner.
  }, 30_000);
});
