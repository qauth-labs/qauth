import { createHash, randomUUID } from 'node:crypto';

import rateLimit from '@fastify/rate-limit';
import { JWTExpiredError, JWTInvalidError } from '@qauth-labs/shared-errors';
import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import {
  calculateJwkThumbprint,
  CompactSign,
  exportJWK,
  generateKeyPair,
  type JWK,
} from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { API_FAMILY_AUDIENCES } from '../api-conventions/families';
import { opHashOf } from '../approvals/op-hash';
import {
  type AdminOperation,
  createAdminOperationRegistry,
  createOperationRegistry,
  defineOperation,
  type OperationRegistry,
  operationSchemaExtensions,
} from '../helpers/admin-operations';
import { ADMIN_SCOPE_LIST } from '../helpers/admin-scopes';
import {
  adminAddressRateLimitKey,
  adminAddressTokenRefusalRateLimitKey,
} from '../helpers/realm-rate-limit';
import {
  ADMIN_TOKEN_REFUSAL_RATE_LIMIT,
  DEFAULT_ADMIN_RATE_LIMIT,
} from '../plugins/admin-operations';
import { canonicalRequest } from './approvals/canonical-request';
import { adminHandlerRepositories } from './handler-scope';
import {
  ADMIN_DPOP_IAT_WINDOW_SECONDS,
  AdminCallsInFlight,
  adminDpopService,
  adminPipeline,
  type AdminRateLimitCheck,
  adminSignInIsFresh,
  adminTransaction,
  afterAdminCommit,
  recordAdminChange,
  recordUnchanged,
  requestAdminCaller,
} from './pipeline';
import { SEALED_VALUE_SCHEMA } from './secrets/secret-members';

/**
 * What the admin pipeline refuses at boot (#511): a route that names no realm
 * in its path, and a route with a hook of its own that would run before the
 * pipeline authorizes the caller. And the request ceiling its routes get on a
 * listener with no rate limit of its own. No database: nothing here takes a
 * request.
 */

const READ = defineOperation({
  id: 'realms.get',
  class: 'read',
  effects: [],
  permissions: ['realms.read'],
  description: 'Read a realm (fixture).',
});
const REGISTRY = createOperationRegistry([READ] as AdminOperation[], {
  reserved: [],
});

let instance: FastifyInstance | undefined;

afterEach(async () => {
  await instance?.close();
  instance = undefined;
});

/** A count that never holds a call back. */
const UNCOUNTED: AdminRateLimitCheck = async () => ({
  isAllowed: true,
  key: 'uncounted',
});

/**
 * Boot a bare listener with the pipeline in front of `route`, after what
 * `listener` registers on it.
 */
async function boot(
  route: (scope: FastifyInstance) => void,
  listener?: (app: FastifyInstance) => Promise<void>,
  counts: {
    readonly refusals?: AdminRateLimitCheck;
    readonly tokenRefusals?: AdminRateLimitCheck;
  } = {},
  registry: OperationRegistry = REGISTRY
): Promise<void> {
  const app = Fastify({ logger: false });
  instance = app;
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  await listener?.(app);
  await app.register(adminPipeline, {
    registry,
    refusalsByAddress: counts.refusals ?? UNCOUNTED,
    tokenRefusalsByAddress: counts.tokenRefusals ?? UNCOUNTED,
    callsBySubject: UNCOUNTED,
    routes: route,
  });
  await app.ready();
}

const options = {
  config: { operation: READ.id },
  schema: operationSchemaExtensions(READ),
};

describe('the admin pipeline at boot', () => {
  it('boots a route on the realm its path names', async () => {
    await expect(
      boot((scope) => {
        scope.get('/admin/v1-rc.0/realms/:realmId', options, async () => ({}));
      })
    ).resolves.toBeUndefined();
  });

  it('refuses a route that names no realm in its path', async () => {
    await expect(
      boot((scope) => {
        scope.get('/admin/v1-rc.0/realms', options, async () => ({}));
      })
    ).rejects.toThrow('every admin route acts on the realm its path names');
  });

  it.each(['onRequest', 'preParsing', 'preValidation'] as const)(
    'refuses a route with its own %s hook, which would run before authorization',
    async (hook) => {
      await expect(
        boot((scope) => {
          scope.get(
            '/admin/v1-rc.0/realms/:realmId',
            { ...options, [hook]: [async () => undefined] },
            async () => ({})
          );
        })
      ).rejects.toThrow(`has its own ${hook} hook`);
    }
  );

  it('boots a route with its own preHandler hook, which runs after the approval gate', async () => {
    await expect(
      boot((scope) => {
        scope.get(
          '/admin/v1-rc.0/realms/:realmId',
          { ...options, preHandler: [async () => undefined] },
          async () => ({})
        );
      })
    ).resolves.toBeUndefined();
  });

  /** `scope.addHook(hook, …)`, for a hook name the overloads cannot take as a union. */
  const addEarlyHook = (scope: FastifyInstance, hook: string) =>
    (scope.addHook as (name: string, fn: () => Promise<void>) => unknown)(
      hook,
      async () => undefined
    );

  it.each(['onRequest', 'preParsing', 'preValidation'] as const)(
    'refuses a route module that adds an %s hook to its scope, or to a scope of its own',
    async (hook) => {
      await expect(
        boot((scope) => {
          addEarlyHook(scope, hook);
          scope.get(
            '/admin/v1-rc.0/realms/:realmId',
            options,
            async () => ({})
          );
        })
      ).rejects.toThrow(`adds an ${hook} hook`);
      await instance?.close();
      await expect(
        boot((scope) => {
          void scope.register(async (module) => {
            addEarlyHook(module, hook);
            module.get(
              '/admin/v1-rc.0/realms/:realmId',
              options,
              async () => ({})
            );
          });
        })
      ).rejects.toThrow(`adds an ${hook} hook`);
    }
  );

  it('lets a route module add its own preHandler and onRoute hooks', async () => {
    await expect(
      boot((scope) => {
        void scope.register(async (module) => {
          module.addHook('onRoute', () => undefined);
          module.addHook('preHandler', async () => undefined);
          module.get(
            '/admin/v1-rc.0/realms/:realmId',
            options,
            async () => ({})
          );
        });
      })
    ).resolves.toBeUndefined();
  });

  it('wraps every handler, whatever mark it carries', async () => {
    const own = Object.assign(async () => ({}), {
      [Symbol.for('qauth.adminPipeline.wrappedHandler')]: true,
    });
    let handler: unknown;
    await boot((scope) => {
      scope.addHook('onRoute', (route) => {
        handler = route.handler;
      });
      scope.get('/admin/v1-rc.0/realms/:realmId', options, own);
    });
    expect(handler).toBeTypeOf('function');
    expect(handler).not.toBe(own);
  });
});

describe('the routes of security operations at boot (#512)', () => {
  const rotate = (render?: () => { title: string }) =>
    defineOperation({
      id: 'fixtureKeys.rotate',
      class: 'security',
      effects: ['key-custody'],
      permissions: ['realms.policies.security'],
      description: 'A security operation (fixture).',
      ...(render === undefined ? {} : { render }),
    });

  /** Boot `routes` behind the pipeline, with a registry of `operation` and the approval operations. */
  async function bootSecurity(
    operation: AdminOperation,
    routes: (scope: FastifyInstance, extensions: object) => void
  ): Promise<FastifyInstance> {
    const app = Fastify({ logger: false });
    instance = app;
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    const registry = createAdminOperationRegistry([operation], {
      reserved: [],
    });
    await app.register(adminPipeline, {
      registry,
      refusalsByAddress: UNCOUNTED,
      tokenRefusalsByAddress: UNCOUNTED,
      callsBySubject: UNCOUNTED,
      routes: (scope) =>
        routes(
          scope,
          operationSchemaExtensions(
            registry.get(operation.id) as AdminOperation
          )
        ),
    });
    await app.ready();
    return app;
  }

  const path = '/admin/v1-rc.0/realms/:realmId/keys/rotate';
  const body = z.strictObject({ retireAfterDays: z.int() });

  // Acceptance criterion: the boot fails for a security operation without a
  // renderer (also against the real listener, admin-listener.integration.test.ts).
  it('refuses the route of a security operation without a renderer', async () => {
    await expect(
      bootSecurity(rotate(), (scope, schema) => {
        scope.post(
          path,
          { config: { operation: 'fixtureKeys.rotate' }, schema },
          async () => ({})
        );
      })
    ).rejects.toThrow(/fixtureKeys.rotate, which has no renderer/);
  });

  it('boots it with a renderer, and keeps its route for the approvals filed against it', async () => {
    const params = z.object({ realmId: z.uuid() });
    let context: FastifyInstance['adminApi'] | undefined;
    await bootSecurity(
      rotate(() => ({ title: 'Rotate' })),
      (scope, schema) => {
        context = scope.adminApi;
        scope.post(
          path,
          {
            config: { operation: 'fixtureKeys.rotate' },
            schema: { ...schema, params, body },
          },
          async () => ({})
        );
      }
    );
    expect(context?.routeOf('fixtureKeys.rotate')).toEqual({
      method: 'POST',
      url: path,
      params,
      body,
    });
    expect(context?.routeOf('realms.get')).toBeUndefined();
  });

  it('refuses a second route of one operation, and a security route under several methods', async () => {
    const operation = rotate(() => ({ title: 'Rotate' }));
    const params = z.object({ realmId: z.uuid() });
    await expect(
      bootSecurity(operation, (scope, schema) => {
        const options = {
          config: { operation: 'fixtureKeys.rotate' },
          schema: { ...schema, params, body },
        };
        scope.post(path, options, async () => ({}));
        scope.put(path, options, async () => ({}));
      })
    ).rejects.toThrow(/an operation has one route/);
    await instance?.close();
    await expect(
      bootSecurity(operation, (scope, schema) => {
        scope.route({
          method: ['POST', 'PUT'],
          url: path,
          config: { operation: 'fixtureKeys.rotate' },
          schema,
          handler: async () => ({}),
        });
      })
    ).rejects.toThrow(/under several methods/);
  });

  it('refuses a security route whose schemas a filed request cannot be parsed with', async () => {
    const params = z.object({ realmId: z.uuid() });
    const withSchema =
      (extra: object) => (scope: FastifyInstance, schema: object) => {
        scope.post(
          path,
          {
            config: { operation: 'fixtureKeys.rotate' },
            schema: { ...schema, ...extra },
          },
          async () => ({})
        );
      };
    const operation = rotate(() => ({ title: 'Rotate' }));
    // The path always holds the realm, so the route parses its parameters.
    await expect(bootSecurity(operation, withSchema({}))).rejects.toThrow(
      /fixtureKeys.rotate has no Zod params schema/
    );
    await instance?.close();
    await expect(
      bootSecurity(operation, withSchema({ params, body: { type: 'object' } }))
    ).rejects.toThrow(
      /body schema of the security operation fixtureKeys.rotate is not a Zod schema/
    );
    await instance?.close();
    // Fastify's `query`, which it folds into `querystring` after onRoute.
    await expect(
      bootSecurity(operation, withSchema({ params, query: { type: 'object' } }))
    ).rejects.toThrow(
      /querystring schema of the security operation fixtureKeys.rotate/
    );
  });

  it('refuses a security route whose params schema does not name every path parameter', async () => {
    const operation = rotate(() => ({ title: 'Rotate' }));
    const keyPath = '/admin/v1-rc.0/realms/:realmId/keys/:keyId/rotate';
    const route =
      (params: object) => (scope: FastifyInstance, schema: object) => {
        scope.post(
          keyPath,
          {
            config: { operation: 'fixtureKeys.rotate' },
            schema: { ...schema, params, body },
          },
          async () => ({})
        );
      };
    // The handler could read a key the approval never bound.
    await expect(
      bootSecurity(operation, route(z.object({ realmId: z.uuid() })))
    ).rejects.toThrow(/not a Zod object naming every path parameter \(keyId\)/);
    await instance?.close();
    await expect(
      bootSecurity(operation, route(z.record(z.string(), z.string())))
    ).rejects.toThrow(/not a Zod object naming every path parameter/);
    await instance?.close();
    await expect(
      bootSecurity(
        operation,
        route(z.object({ realmId: z.uuid(), keyId: z.string() }))
      )
    ).resolves.toBeDefined();
  });

  it('refuses a security route that carries a body without a body schema', async () => {
    const operation = rotate(() => ({ title: 'Rotate' }));
    const params = z.object({ realmId: z.uuid() });
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'] as const) {
      await expect(
        bootSecurity(operation, (scope, schema) => {
          scope.route({
            method,
            url: path,
            config: { operation: 'fixtureKeys.rotate' },
            schema: { ...schema, params },
            handler: async () => ({}),
          });
        })
      ).rejects.toThrow(/fixtureKeys.rotate has no Zod body schema/);
      await instance?.close();
    }
    // A method that carries no body needs none.
    await expect(
      bootSecurity(operation, (scope, schema) => {
        scope.get(
          path,
          {
            config: { operation: 'fixtureKeys.rotate' },
            schema: { ...schema, params },
          },
          async () => ({})
        );
      })
    ).resolves.toBeDefined();
  });

  it("files a request against a route's `query` schema as its querystring", async () => {
    const params = z.object({ realmId: z.uuid() });
    const query = z.object({ dryRun: z.enum(['true', 'false']) });
    let context: FastifyInstance['adminApi'] | undefined;
    await bootSecurity(
      rotate(() => ({ title: 'Rotate' })),
      (scope, schema) => {
        context = scope.adminApi;
        scope.post(
          path,
          {
            config: { operation: 'fixtureKeys.rotate' },
            schema: { ...schema, params, query, body },
          },
          async () => ({})
        );
      }
    );
    expect(context?.routeOf('fixtureKeys.rotate')).toEqual({
      method: 'POST',
      url: path,
      params,
      querystring: query,
      body,
    });
  });

  it('boots a HEAD route beside the operation route, and files only against the latter', async () => {
    const params = z.object({ realmId: z.uuid() });
    let context: FastifyInstance['adminApi'] | undefined;
    await bootSecurity(
      rotate(() => ({ title: 'Rotate' })),
      (scope, schema) => {
        context = scope.adminApi;
        const options = {
          config: { operation: 'fixtureKeys.rotate' },
          schema: { ...schema, params },
        };
        scope.route({
          method: 'HEAD',
          url: path,
          ...options,
          handler: async () => ({}),
        });
        scope.post(
          path,
          { ...options, schema: { ...options.schema, body } },
          async () => ({})
        );
      }
    );
    expect(context?.routeOf('fixtureKeys.rotate')).toMatchObject({
      method: 'POST',
      url: path,
    });
  });

  it('checks a HEAD route of a security operation, but never files against it', async () => {
    await expect(
      bootSecurity(rotate(), (scope, schema) => {
        scope.route({
          method: 'HEAD',
          url: path,
          config: { operation: 'fixtureKeys.rotate' },
          schema,
          handler: async () => ({}),
        });
      })
    ).rejects.toThrow(/fixtureKeys.rotate, which has no renderer/);
  });

  // #984: a security operation takes a secret only sealed.
  describe('a secret member', () => {
    const credentials = (secretMembers: readonly string[]) =>
      defineOperation({
        id: 'fixtureCredentials.update',
        class: 'security',
        effects: ['credential-path'],
        permissions: ['realms.policies.security'],
        description: 'A security operation that sets a secret (fixture).',
        render: () => ({ title: 'Set the credential' }),
        secretMembers,
      });
    const credentialsPath = '/admin/v1-rc.0/realms/:realmId/credentials';
    const params = z.object({ realmId: z.uuid() });

    /** Boot the route of an operation declaring `secretMembers`, with the body schema `body`. */
    const bootWithBody = (secretMembers: readonly string[], body: unknown) =>
      bootSecurity(credentials(secretMembers), (scope, schema) => {
        scope.post(
          credentialsPath,
          {
            config: { operation: 'fixtureCredentials.update' },
            schema: { ...schema, params, body } as object,
          },
          async () => ({})
        );
      });

    // Acceptance criterion: a declared secret member whose schema is not the
    // sealed one fails the admin listener's boot.
    it.each([
      ['a plain string', z.strictObject({ password: z.string().min(1) })],
      [
        'a string beside a sealed value',
        z.strictObject({
          password: z.union([z.string(), SEALED_VALUE_SCHEMA]),
        }),
      ],
      [
        'a look-alike of the sealed schema',
        z.strictObject({ password: z.strictObject({ sealed: z.string() }) }),
      ],
      [
        'the sealed schema with a check of its own',
        z.strictObject({ password: SEALED_VALUE_SCHEMA.refine(() => true) }),
      ],
      [
        'the sealed schema behind a transform',
        z.strictObject({
          password: SEALED_VALUE_SCHEMA.transform((value) => value),
        }),
      ],
      ['an untyped member', z.strictObject({ password: z.unknown() })],
    ])(
      'refuses to boot a declared secret member that is %s',
      async (_label, body) => {
        await expect(bootWithBody(['/password'], body)).rejects.toThrow(
          /declares the secret member \/password, but the schema of \/password is not the sealed-value schema/
        );
      }
    );

    it('refuses to boot a declared secret member its body schema does not have, or cannot be followed to', async () => {
      await expect(
        bootWithBody(
          ['/password'],
          z.strictObject({ secret: SEALED_VALUE_SCHEMA })
        )
      ).rejects.toThrow(/the body schema has no member \/password/);
      await instance?.close();
      // The check cannot say what a union or a transform hands the handler.
      await expect(
        bootWithBody(
          ['/credential/password'],
          z.strictObject({
            credential: z.union([
              z.strictObject({ password: SEALED_VALUE_SCHEMA }),
              z.strictObject({ password: z.string() }),
            ]),
          })
        )
      ).rejects.toThrow(/the schema of \/credential is a Zod union/);
      await instance?.close();
      await expect(
        bootWithBody(
          ['/password'],
          z
            .strictObject({ password: SEALED_VALUE_SCHEMA })
            .transform((body) => body)
        )
      ).rejects.toThrow(/the schema of the body is a Zod pipe/);
      await instance?.close();
      // `*` stands for every member of a record or item of an array, not of an object.
      await expect(
        bootWithBody(['/*'], z.strictObject({ password: SEALED_VALUE_SCHEMA }))
      ).rejects.toThrow(
        /the body is an object, so \/\* names each of its secret members/
      );
    });

    it('boots a declared secret member that takes the sealed schema, as it is, nullable, optional or described', async () => {
      const body = z
        .strictObject({
          password: SEALED_VALUE_SCHEMA,
          previous: SEALED_VALUE_SCHEMA.nullable(),
          recovery: SEALED_VALUE_SCHEMA.meta({
            description: 'The recovery code.',
          }).optional(),
          secrets: z
            .record(z.string(), SEALED_VALUE_SCHEMA.nullable())
            .optional(),
          keys: z
            .array(
              z.strictObject({ id: z.string(), private: SEALED_VALUE_SCHEMA })
            )
            .default([]),
          label: z.string(),
        })
        .refine(() => true)
        .meta({ description: 'A credential.' });
      await expect(
        bootWithBody(
          [
            '/password',
            '/previous',
            '/recovery',
            '/secrets/*',
            '/keys/*/private',
          ],
          body
        )
      ).resolves.toBeDefined();
      await instance?.close();
      // A record takes a named member as one of its own.
      await expect(
        bootWithBody(['/secrets/clientSecret'], body)
      ).resolves.toBeDefined();
    });

    it('holds no member it does not declare: a plain string elsewhere still boots', async () => {
      await expect(
        bootWithBody(
          ['/password'],
          z.strictObject({ password: SEALED_VALUE_SCHEMA, note: z.string() })
        )
      ).resolves.toBeDefined();
    });

    /** The pipeline's scope the last {@link bootWithScope} registered its route in. */
    let routeScope: FastifyInstance | undefined;

    /** Boot the route of `operation` with the route option `sealScope`. */
    const bootWithScope = (operation: AdminOperation, sealScope: unknown) =>
      bootSecurity(operation, (scope, schema) => {
        routeScope = scope;
        scope.post(
          credentialsPath,
          {
            config: { operation: operation.id, sealScope } as object,
            schema: {
              ...schema,
              params,
              body: z.strictObject({ password: SEALED_VALUE_SCHEMA }),
            } as object,
          },
          async () => ({})
        );
      });

    it('records what the route binds a sealed value to, beside its path parameters', async () => {
      const sealScope = () => 'the installed version';
      await bootWithScope(credentials(['/password']), sealScope);
      expect(
        routeScope?.adminApi.routeOf('fixtureCredentials.update')?.sealScope
      ).toBe(sealScope);
    });

    it('refuses to boot a sealScope that is no function, or on an operation that declares no secret member', async () => {
      await expect(
        bootWithScope(credentials(['/password']), 'scope')
      ).rejects.toThrow(/sealScope is a function of the path parameters/);
      await instance?.close();
      const plain = defineOperation({
        id: 'fixtureCredentials.update',
        class: 'security',
        effects: ['credential-path'],
        permissions: ['realms.policies.security'],
        description: 'A security operation that sets no secret (fixture).',
        render: () => ({ title: 'Set the credential' }),
      });
      await expect(bootWithScope(plain, () => 'scope')).rejects.toThrow(
        /only the route of a security operation that declares secret members binds a sealed value \(sealScope\)/
      );
    });
  });
});

describe('the token guard', () => {
  const ISSUER = 'https://alpha.example.com';
  const REALM = {
    id: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f',
    issuer: ISSUER,
    enabled: true,
  };

  /**
   * A request's credential (`none` for none), its claims before
   * verification, what verification does, and its address's two counts: of
   * refusals, and of refusals of a DPoP token.
   */
  interface Presented {
    readonly scheme?: 'Bearer' | 'DPoP' | 'none';
    readonly iss: unknown;
    readonly verify?: () => Promise<never>;
    readonly refusals?: AdminRateLimitCheck;
    readonly tokenRefusals?: AdminRateLimitCheck;
  }

  /**
   * Send one request through a bare listener whose token guard reads the
   * stubs: one realm, `alpha`, and a token that claims `iss`.
   */
  async function present(presented: Presented) {
    const findByIssuer = vi.fn(async (issuer: string) =>
      issuer === ISSUER ? REALM : undefined
    );
    const decodeTokenUnsafe = vi.fn(() => ({ iss: presented.iss }));
    await boot(
      (scope) => {
        scope.get('/admin/v1-rc.0/realms/:realmId', options, async () => ({}));
      },
      async (app) => {
        app.decorate('jwtUtils', {
          extractCredentialFromHeader: () =>
            presented.scheme === 'none'
              ? null
              : { scheme: presented.scheme ?? 'DPoP', token: 'token' },
          decodeTokenUnsafe,
        } as never);
        app.decorate('repositories', { realms: { findByIssuer } } as never);
        app.decorate(
          'verifyRequestAccessToken',
          (presented.verify ??
            (async () => {
              throw new Error('no verification expected');
            })) as never
        );
      },
      presented
    );
    const app = instance;
    if (app === undefined) throw new Error('not booted');
    const response = await app.inject({
      method: 'GET',
      url: `/admin/v1-rc.0/realms/${REALM.id}`,
      headers: { authorization: `${presented.scheme ?? 'DPoP'} token` },
    });
    await app.close();
    instance = undefined;
    return { response, findByIssuer, decodeTokenUnsafe };
  }

  /** An address's count of refusals: `count` when read, `counted` once a refusal is added. */
  const refusalCount = (count: 'under' | 'over', counted: 'under' | 'over') => {
    const of = (where: 'under' | 'over') => ({
      isAllowed: false as const,
      key: 'admin:address:203.0.113.9',
      max: 100,
      timeWindow: 60_000,
      remaining: where === 'over' ? 0 : 50,
      ttl: 30_000,
      ttlInSeconds: 30,
      isExceeded: where === 'over',
      isBanned: false,
    });
    return vi.fn<AdminRateLimitCheck>(async (_request, callOptions) =>
      callOptions?.increment === false ? of(count) : of(counted)
    );
  };

  const REFUSAL =
    'The request carries no admin access token this listener accepts';

  it('answers every refusal alike, whether the issuer names a realm or not', async () => {
    const unknown = await present({ iss: 'https://unknown.example.com' });
    const wrongKey = await present({
      iss: ISSUER,
      verify: async () => {
        throw new JWTInvalidError(
          'Invalid JWT token: no key of this realm verifies it'
        );
      },
    });
    const expired = await present({
      iss: ISSUER,
      verify: async () => {
        throw new JWTExpiredError();
      },
    });

    expect(unknown.response.statusCode).toBe(401);
    expect(unknown.response.json()).toEqual(wrongKey.response.json());
    expect(unknown.response.json()).toMatchObject({
      code: 'INVALID_ACCESS_TOKEN',
      message: REFUSAL,
    });
    expect(expired.response.statusCode).toBe(401);
    expect(expired.response.json()).toMatchObject({
      code: 'ACCESS_TOKEN_EXPIRED',
      message: REFUSAL,
    });
  });

  it('refuses a Bearer token as an invalid token, before it reads the token (#520)', async () => {
    const verify = vi.fn(async () => {
      throw new Error('no verification expected');
    });
    const { response, decodeTokenUnsafe, findByIssuer } = await present({
      scheme: 'Bearer',
      iss: ISSUER,
      verify,
    });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toMatchObject({
      code: 'INVALID_ACCESS_TOKEN',
      message: REFUSAL,
    });
    expect(decodeTokenUnsafe).not.toHaveBeenCalled();
    expect(findByIssuer).not.toHaveBeenCalled();
    expect(verify).not.toHaveBeenCalled();
  });

  it('counts a Bearer token against the address, and refuses it before the guard past its count', async () => {
    const under = refusalCount('under', 'under');
    const counted = await present({
      scheme: 'Bearer',
      iss: ISSUER,
      refusals: under,
    });
    expect(counted.response.statusCode).toBe(401);
    expect(under.mock.calls.map(([, callOptions]) => callOptions)).toEqual([
      { increment: false },
      undefined,
    ]);

    const over = refusalCount('over', 'over');
    const held = await present({
      scheme: 'Bearer',
      iss: ISSUER,
      refusals: over,
    });
    expect(held.response.statusCode).toBe(429);
    expect(held.decodeTokenUnsafe).not.toHaveBeenCalled();
  });

  it.each([
    ['a NUL character', '\u0000'],
    ['a control character', `${ISSUER}\n`],
    ['more than 2048 characters', `${ISSUER}/${'a'.repeat(2048)}`],
  ])(
    'refuses an issuer with %s before it looks the issuer up',
    async (_what, iss) => {
      const { response, findByIssuer } = await present({ iss });
      expect(response.statusCode).toBe(401);
      expect(response.json()).toMatchObject({
        code: 'INVALID_ACCESS_TOKEN',
        message: REFUSAL,
      });
      expect(findByIssuer).not.toHaveBeenCalled();
    }
  );

  it('leaves a failure that is no refusal of the token as it is', async () => {
    const { response } = await present({
      iss: ISSUER,
      verify: async () => {
        throw new Error('the database is down');
      },
    });
    expect(response.statusCode).toBe(500);
  });

  it('counts each refusal against the address, and answers 401 below its count', async () => {
    const refusals = refusalCount('under', 'under');
    const { response } = await present({
      scheme: 'none',
      iss: ISSUER,
      refusals,
    });
    expect(response.statusCode).toBe(401);
    expect(refusals.mock.calls.map(([, callOptions]) => callOptions)).toEqual([
      { increment: false },
      undefined,
    ]);
  });

  it('refuses a call with no token from an address past its count, before the guard', async () => {
    const refusals = refusalCount('over', 'over');
    const { response, decodeTokenUnsafe } = await present({
      scheme: 'none',
      iss: ISSUER,
      refusals,
    });
    expect(response.statusCode).toBe(429);
    expect(response.headers['retry-after']).toBe('30');
    expect(decodeTokenUnsafe).not.toHaveBeenCalled();
    // Read, not counted: only a refusal of the guard counts.
    expect(refusals.mock.calls.map(([, callOptions]) => callOptions)).toEqual([
      { increment: false },
    ]);
  });

  it('lets a call with a DPoP token on to the guard past the first count, and counts its refusal in both', async () => {
    const refusals = refusalCount('over', 'under');
    const tokenRefusals = refusalCount('under', 'under');
    const verify = vi.fn(async () => {
      throw new JWTInvalidError(
        'Invalid JWT token: no key of this realm verifies it'
      );
    });
    const { response } = await present({
      iss: ISSUER,
      verify,
      refusals,
      tokenRefusals,
    });
    expect(verify).toHaveBeenCalledOnce();
    expect(response.statusCode).toBe(401);
    // Never read for such a call: only its refusal is counted.
    expect(refusals.mock.calls.map(([, callOptions]) => callOptions)).toEqual([
      undefined,
    ]);
    expect(
      tokenRefusals.mock.calls.map(([, callOptions]) => callOptions)
    ).toEqual([{ increment: false }, undefined]);
  });

  it('refuses a call with a DPoP token from an address past the second count, before the guard (#1867)', async () => {
    const refusals = refusalCount('under', 'under');
    const tokenRefusals = refusalCount('over', 'over');
    const verify = vi.fn(async () => {
      throw new Error('no verification expected');
    });
    const { response, decodeTokenUnsafe, findByIssuer } = await present({
      iss: ISSUER,
      verify,
      refusals,
      tokenRefusals,
    });
    expect(response.statusCode).toBe(429);
    expect(response.headers['retry-after']).toBe('30');
    expect(decodeTokenUnsafe).not.toHaveBeenCalled();
    expect(findByIssuer).not.toHaveBeenCalled();
    expect(verify).not.toHaveBeenCalled();
    // Read, not counted: only a refusal of the guard counts.
    expect(refusals).not.toHaveBeenCalled();
    expect(
      tokenRefusals.mock.calls.map(([, callOptions]) => callOptions)
    ).toEqual([{ increment: false }]);
  });

  it('holds a call with no DPoP token to the first count alone', async () => {
    for (const scheme of ['none', 'Bearer'] as const) {
      const tokenRefusals = refusalCount('over', 'over');
      const { response } = await present({
        scheme,
        iss: ISSUER,
        refusals: refusalCount('under', 'under'),
        tokenRefusals,
      });
      expect(response.statusCode, scheme).toBe(401);
      expect(tokenRefusals, scheme).not.toHaveBeenCalled();
    }
  });

  it('counts no failure that is not a refusal of the token', async () => {
    const refusals = refusalCount('under', 'under');
    const tokenRefusals = refusalCount('under', 'under');
    const { response } = await present({
      iss: ISSUER,
      verify: async () => {
        throw new Error('the database is down');
      },
      refusals,
      tokenRefusals,
    });
    expect(response.statusCode).toBe(500);
    expect(refusals).not.toHaveBeenCalled();
    expect(
      tokenRefusals.mock.calls.map(([, callOptions]) => callOptions)
    ).toEqual([{ increment: false }]);
  });

  it("answers 429 for a refusal of the guard past its address's count", async () => {
    const { response } = await present({
      iss: 'https://unknown.example.com',
      refusals: refusalCount('over', 'over'),
    });
    expect(response.statusCode).toBe(429);
    expect(response.headers['retry-after']).toBe('30');
  });
});

describe('the request ceiling of the routes behind the pipeline', () => {
  /** A route's `onRequest` hooks once every other `onRoute` hook of the scope ran. */
  async function routeOnRequestHooks(
    listener?: (app: FastifyInstance) => Promise<void>
  ): Promise<unknown[]> {
    let hooks: unknown[] = [];
    await boot((scope) => {
      // Added last, so it runs after the pipeline's and the rate limit's.
      scope.addHook('onRoute', (route) => {
        hooks = [route.onRequest ?? []].flat();
      });
      scope.get('/admin/v1-rc.0/realms/:realmId', options, async () => ({}));
    }, listener);
    return hooks;
  }

  it('limits every route, once, on a listener that has no rate limit of its own', async () => {
    expect(await routeOnRequestHooks()).toHaveLength(1);
  });

  it("keeps the listener's own rate limit and adds none", async () => {
    expect(
      await routeOnRequestHooks(async (app) => {
        await app.register(rateLimit, {
          global: false,
          max: 1,
          timeWindow: 60_000,
        });
      })
    ).toEqual([]);
  });
});

describe('the calls that owe an audit row', () => {
  it('drains once every call has settled its row, and gives up at its deadline', async () => {
    const calls = new AdminCallsInFlight();
    const request = {
      adminPipeline: { handlerStarted: false, committed: false },
    } as unknown as FastifyRequest;
    calls.open(request);
    expect(calls.size).toBe(1);
    expect(await calls.drained(30)).toBe(false);

    setTimeout(() => request.adminPipeline?.rowSettled?.(), 20);
    expect(await calls.drained(1_000)).toBe(true);
    expect(calls.size).toBe(0);
    // Settling again changes nothing.
    request.adminPipeline?.rowSettled?.();
    expect(calls.size).toBe(0);
  });
});

/**
 * Calls the pipeline admits, end to end through a bare listener whose
 * database, token verification and repositories are stubs: an operator-realm
 * editor with a grant on one realm, and a transaction that is a plain object.
 * A stage that refused every call would fail here, not only in the suite
 * against real containers.
 */
describe('a call the pipeline admits', () => {
  const ISSUER = 'https://operator.example.com';
  const OPERATOR = {
    id: '018f2d6e-0000-7000-8000-000000000001',
    issuer: ISSUER,
    enabled: true,
    isOperator: true,
  };
  const TARGET = {
    id: '018f2d6e-0000-7000-8000-000000000002',
    issuer: 'https://alpha.example.com',
    enabled: true,
    isOperator: false,
  };
  const USER = '018f2d6e-0000-7000-8000-000000000003';
  const TX = Object.freeze({ fixture: 'transaction' });

  /** The rows the stub audit log received, with the transaction each came in. */
  let rows: { outcome: string; transaction: unknown }[] = [];
  /** What the stubs were asked to write, events and audit rows, in order. */
  let written: { store: 'event' | 'audit'; entry: Record<string, unknown> }[] =
    [];
  /** How each transaction of the call ended, in order. */
  let transactions: ('committed' | 'rolled back')[] = [];

  /** Boot the stubbed listener with `routes` behind the pipeline, and call `path` on it. */
  async function admit(
    routes: (scope: FastifyInstance) => void,
    path = '',
    call: {
      readonly method?: 'GET' | 'POST';
      readonly registry?: OperationRegistry;
      readonly transaction?: object;
      /** Whether the audit log refuses a `succeeded` row. */
      readonly refuseSucceeded?: boolean;
    } = {}
  ): Promise<{
    statusCode: number;
    body: string;
    headers: Record<string, unknown>;
  }> {
    rows = [];
    written = [];
    transactions = [];
    const { method = 'GET', registry, transaction: opened = TX } = call;
    const listener = async (app: FastifyInstance) => {
      app.decorate('jwtUtils', {
        extractCredentialFromHeader: () => ({ scheme: 'DPoP', token: 'token' }),
        decodeTokenUnsafe: () => ({ iss: ISSUER }),
      } as never);
      app.decorate('verifyRequestAccessToken', (async () => ({
        iss: ISSUER,
        sub: USER,
        exp: Math.floor(Date.now() / 1000) + 300,
        jti: 'jti-1',
        aud: API_FAMILY_AUDIENCES.admin,
        scope: ADMIN_SCOPE_LIST.join(' '),
        clientId: 'admin-console',
      })) as never);
      // The token of a call that may change something is looked up again.
      app.decorate('redis', { exists: async () => 0 } as never);
      const repositories = {
        realms: {
          findByIssuer: async (issuer: string) =>
            issuer === ISSUER ? OPERATOR : undefined,
          findById: async (id: string) =>
            id === TARGET.id ? TARGET : undefined,
        },
        users: {
          findById: async (realmId: string, id: string) =>
            realmId === OPERATOR.id && id === USER
              ? { id: USER, enabled: true, realmId: OPERATOR.id }
              : undefined,
        },
        // The admin's client, in the operator realm (#1111): never suspended.
        oauthClients: {
          findByClientId: async (realmId: string, clientId: string) =>
            realmId === OPERATOR.id
              ? { clientId, notValidBefore: null, suspended: false }
              : undefined,
        },
        adminGrants: {
          listLive: async () => [
            {
              grant: {
                id: 'grant-1',
                builtInRole: 'editor',
                roleId: null,
                targetRealmId: TARGET.id,
              },
              role: null,
            },
          ],
        },
        adminAuditLog: {
          appendAdminAudit: async (
            transaction: unknown,
            entry: { outcome: string }
          ) => {
            if (call.refuseSucceeded === true && entry.outcome === 'succeeded')
              throw new Error('the audit row cannot be written');
            rows.push({ outcome: entry.outcome, transaction });
            written.push({ store: 'audit', entry });
          },
        },
        events: {
          emit: async (_tx: unknown, entry: Record<string, unknown>) => {
            written.push({ store: 'event', entry });
            return 'event-1';
          },
          emitAdminEvent: async (
            _tx: unknown,
            entry: Record<string, unknown>
          ) => {
            written.push({ store: 'event', entry });
            return 'event-2';
          },
        },
        // A person's admin account: no service account (#522).
        serviceAccounts: { findByUser: async () => undefined },
      };
      app.decorate(
        'repositories',
        adminHandlerRepositories(repositories as never)
      );
      app.decorate('db', {
        transaction: async (
          work: (transaction: unknown) => Promise<unknown>
        ) => {
          try {
            const result = await work(opened);
            transactions.push('committed');
            return result;
          } catch (error) {
            transactions.push('rolled back');
            throw error;
          }
        },
      } as never);
    };
    await boot(routes, listener, {}, registry);
    const app = instance;
    if (app === undefined) throw new Error('not booted');
    const response = await app.inject({
      method,
      url: `/admin/v1-rc.0/realms/${TARGET.id}${path}`,
      headers: { authorization: 'DPoP token' },
    });
    return {
      statusCode: response.statusCode,
      body: response.body,
      headers: response.headers,
    };
  }

  it('runs the handler in its transaction, answers 200 and writes one succeeded row in it', async () => {
    const seen: unknown[] = [];
    const response = await admit((scope) => {
      scope.get('/admin/v1-rc.0/realms/:realmId', options, async (request) => {
        seen.push(adminTransaction(request));
        return { realm: requestAdminCaller(request).targetRealm.id };
      });
    });
    expect(response.statusCode).toBe(200);
    expect(JSON.parse(response.body)).toEqual({ realm: TARGET.id });
    expect(seen).toEqual([TX]);
    expect(rows).toEqual([{ outcome: 'succeeded', transaction: TX }]);
  });

  // The realm-file export (#530) answers its canonical text this way: the
  // bytes are the file's, never serialized again.
  it('sends a text the handler returns as it is, under the JSON type and headers it set', async () => {
    const text = '{\n  "realm": "alpha",\n  "clients": []\n}\n';
    const response = await admit((scope) => {
      scope.get(
        '/admin/v1-rc.0/realms/:realmId',
        options,
        async (_request, reply) => {
          reply
            .header(
              'content-disposition',
              'attachment; filename="alpha.realm.json"'
            )
            .type('application/json; charset=utf-8');
          return text;
        }
      );
    });
    expect(response.statusCode).toBe(200);
    expect(response.body).toBe(text);
    expect(response.headers['content-type']).toBe(
      'application/json; charset=utf-8'
    );
    expect(response.headers['content-disposition']).toBe(
      'attachment; filename="alpha.realm.json"'
    );
    expect(rows).toEqual([{ outcome: 'succeeded', transaction: TX }]);
  });

  it('runs a handler a later onRoute hook put back in the transaction all the same', async () => {
    const seen: unknown[] = [];
    const own = async (request: FastifyRequest) => {
      seen.push(adminTransaction(request));
      return { own: true };
    };
    const response = await admit((scope) => {
      void scope.register(async (module) => {
        module.addHook('onRoute', (route) => {
          route.handler = own;
        });
        module.get('/admin/v1-rc.0/realms/:realmId', options, own);
      });
    });
    expect(response.statusCode).toBe(200);
    expect(seen).toEqual([TX]);
    expect(rows).toEqual([{ outcome: 'succeeded', transaction: TX }]);
  });

  it("fails a call whose route's own preHandler sends the reply, before its handler", async () => {
    const ran: string[] = [];
    const response = await admit((scope) => {
      scope.get(
        '/admin/v1-rc.0/realms/:realmId',
        {
          ...options,
          preHandler: [
            async (_request, reply) => {
              ran.push('preHandler');
              return reply.send({ early: true });
            },
          ],
        },
        async () => {
          ran.push('handler');
          return {};
        }
      );
    });
    expect(response.statusCode).toBe(500);
    expect(ran).toEqual(['preHandler']);
    expect(rows.map((row) => row.outcome)).toEqual(['failed']);
  });

  it('fails a call whose preHandler a module added sends the reply, and lets one that throws refuse', async () => {
    const sending = await admit((scope) => {
      void scope.register(async (module) => {
        module.addHook('preHandler', async (_request, reply) =>
          reply.send({ early: true })
        );
        module.get('/admin/v1-rc.0/realms/:realmId', options, async () => ({}));
      });
    });
    expect(sending.statusCode).toBe(500);
    expect(rows.map((row) => row.outcome)).toEqual(['failed']);
    await instance?.close();

    const throwing = await admit((scope) => {
      void scope.register(async (module) => {
        module.addHook('preHandler', async () => {
          throw new JWTInvalidError('refused by the module');
        });
        module.get('/admin/v1-rc.0/realms/:realmId', options, async () => ({}));
      });
    });
    expect(throwing.statusCode).toBe(401);
    expect(rows.map((row) => row.outcome)).toEqual(['denied']);
  });

  it('fails a call whose body its response schema refuses, before the commit, with no succeeded row', async () => {
    const response = await admit((scope) => {
      scope.get(
        '/admin/v1-rc.0/realms/:realmId',
        {
          ...options,
          schema: {
            ...options.schema,
            response: { 200: z.object({ id: z.uuid() }) },
          },
        },
        async (request) => {
          recordAdminChange(request, 'x', {
            change: { before: null, after: { id: 'x' } },
            annotations: {},
          });
          return { id: 'not-a-uuid' };
        }
      );
    });
    expect(response.statusCode).toBe(500);
    expect(rows.map((row) => row.outcome)).toEqual(['failed']);
  });

  // #1122: a cache a committed change made stale is dropped before the
  // caller hears of the change, and never for a change that rolled back.
  it('runs what the handler asked for after the commit, in order, and still answers when one throws', async () => {
    const ran: { effect: string; rows: string[] }[] = [];
    const response = await admit((scope) => {
      scope.get('/admin/v1-rc.0/realms/:realmId', options, async (request) => {
        afterAdminCommit(request, () => {
          ran.push({ effect: 'first', rows: rows.map((row) => row.outcome) });
        });
        afterAdminCommit(request, () => {
          throw new Error('an effect that fails');
        });
        afterAdminCommit(request, () => {
          ran.push({ effect: 'third', rows: rows.map((row) => row.outcome) });
        });
        expect(ran).toEqual([]);
        return { ok: true };
      });
    });
    expect(response.statusCode).toBe(200);
    expect(JSON.parse(response.body)).toEqual({ ok: true });
    // Each ran once the transaction had written the succeeded row.
    expect(ran).toEqual([
      { effect: 'first', rows: ['succeeded'] },
      { effect: 'third', rows: ['succeeded'] },
    ]);
  });

  it('runs nothing the handler asked for when its transaction rolls back', async () => {
    let ran = 0;
    const response = await admit((scope) => {
      scope.get(
        '/admin/v1-rc.0/realms/:realmId',
        {
          ...options,
          schema: {
            ...options.schema,
            response: { 200: z.object({ id: z.uuid() }) },
          },
        },
        async (request) => {
          afterAdminCommit(request, () => {
            ran += 1;
          });
          return { id: 'not-a-uuid' };
        }
      );
    });
    expect(response.statusCode).toBe(500);
    expect(rows.map((row) => row.outcome)).toEqual(['failed']);
    expect(ran).toBe(0);
  });

  describe('the event of what a call changed (#1841)', () => {
    const UPDATE = defineOperation({
      id: 'fixtureThings.update',
      class: 'write',
      effects: [],
      permissions: ['realms.policies.write'],
      changes: 'fixture_thing',
      description: 'Change a thing (fixture).',
    });
    /** One whose definition does not say what it changes. */
    const UNDECLARED = defineOperation({
      id: 'fixtureThings.replace',
      class: 'write',
      effects: [],
      permissions: ['realms.policies.write'],
      description: 'Change a thing, undeclared (fixture).',
    });
    const CHANGES = createOperationRegistry(
      [READ, UPDATE, UNDECLARED] as AdminOperation[],
      { reserved: [] }
    );
    const SUSPENDED = 'urn:qauth:event:client.suspended:v1-rc.0';
    const UPDATED = 'urn:qauth:event:client.updated:v1-rc.0';

    /** Call the fixture operation, whose handler is `handler`. */
    const change = async (
      handler: (request: FastifyRequest) => unknown,
      { operation = UPDATE as AdminOperation, refuseSucceeded = false } = {}
    ) => {
      await instance?.close();
      return admit(
        (scope) => {
          scope.post(
            '/admin/v1-rc.0/realms/:realmId/things',
            {
              config: { operation: operation.id },
              schema: operationSchemaExtensions(operation),
            },
            async (request) => {
              await handler(request);
              return { ok: true };
            }
          );
        },
        '/things',
        {
          method: 'POST',
          registry: CHANGES,
          transaction: {},
          refuseSucceeded,
        }
      );
    };

    /** An event of a type of its own, written as a handler's helpers write one. */
    const emitOwn = (request: FastifyRequest, type: string) =>
      request.server.repositories.events.emit(adminTransaction(request), {
        type,
      } as never);

    /** What was written, each by its store and what names it. */
    const writes = () =>
      written.map(({ store, entry }) => [
        store,
        entry['type'] ?? entry['operation'] ?? entry['outcome'],
      ]);

    const recorded = {
      change: {
        before: { name: 'a', secret: 'old' },
        after: { name: 'b', secret: 'new' },
      },
      annotations: { secret: 'secret' as const },
    };

    it('writes admin.change_applied from the recorded change, before the audit row, in the transaction', async () => {
      const response = await change((request) =>
        recordAdminChange(request, 'thing-1', recorded)
      );
      expect(response.statusCode).toBe(200);
      expect(writes()).toEqual([
        ['event', 'fixtureThings.update'],
        ['audit', 'succeeded'],
      ]);
      expect(written[0]?.entry).toMatchObject({
        realm: TARGET.id,
        actor: { type: 'user', id: USER },
        target: { type: 'fixture_thing', id: 'thing-1' },
        ...recorded.change,
        secretFields: [['secret']],
        approvals: [],
      });
      expect(written[1]?.entry).toMatchObject({ diff: recorded });
      expect(transactions).toEqual(['committed']);
    });

    it('writes none for a call that changed nothing, whether it says so or its sides agree', async () => {
      await change((request) =>
        recordAdminChange(request, 'thing-1', {
          change: { before: { name: 'a' }, after: { name: 'a' } },
          annotations: {},
        })
      );
      expect(writes()).toEqual([['audit', 'succeeded']]);

      const response = await change((request) => recordUnchanged(request));
      expect(response.statusCode).toBe(200);
      expect(writes()).toEqual([['audit', 'succeeded']]);

      // The audit row still shows what the call was asked.
      await change((request) => {
        recordAdminChange(request, 'thing-1', recorded);
        recordUnchanged(request);
      });
      expect(writes()).toEqual([['audit', 'succeeded']]);
      expect(written[0]?.entry).toMatchObject({ diff: recorded });
    });

    it('fails a call whose handler recorded neither a change nor that it made none, and rolls it back', async () => {
      const response = await change(() => undefined);
      expect(response.statusCode).toBe(500);
      expect(transactions).toEqual(['rolled back', 'committed']);
      expect(writes()).toEqual([['audit', 'failed']]);
    });

    it('fails a call that recorded a change its definition does not name the kind of', async () => {
      const response = await change(
        (request) => recordAdminChange(request, 'thing-1', recorded),
        { operation: UNDECLARED }
      );
      expect(response.statusCode).toBe(500);
      expect(transactions).toEqual(['rolled back', 'committed']);
      expect(writes()).toEqual([['audit', 'failed']]);
    });

    it('writes no second one when the handler wrote an event of the category admin itself', async () => {
      await change(async (request) => {
        await emitOwn(request, SUSPENDED);
        recordAdminChange(request, 'thing-1', recorded);
      });
      expect(writes()).toEqual([
        ['event', SUSPENDED],
        ['audit', 'succeeded'],
      ]);
    });

    it('writes one beside an event of the category user, and beside an admin event of a part of the change', async () => {
      for (const [type, notes] of [
        [UPDATED, {}],
        [SUSPENDED, { ownEventsArePartial: true }],
      ] as const) {
        await change(async (request) => {
          await emitOwn(request, type);
          recordAdminChange(request, 'thing-1', recorded, notes);
        });
        expect(writes()).toEqual([
          ['event', type],
          ['event', 'fixtureThings.update'],
          ['audit', 'succeeded'],
        ]);
      }
    });

    it('rolls the event back with the change when the call fails after it', async () => {
      const response = await change(
        (request) => recordAdminChange(request, 'thing-1', recorded),
        { refuseSucceeded: true }
      );
      expect(response.statusCode).toBe(500);
      expect(writes()).toEqual([
        ['event', 'fixtureThings.update'],
        ['audit', 'failed'],
      ]);
      // The event's transaction, then that of the `failed` row.
      expect(transactions).toEqual(['rolled back', 'committed']);
    });

    it('refuses to record outside the handler of an admin route', () => {
      expect(() => recordUnchanged({} as FastifyRequest)).toThrow(
        'An admin change is recorded only inside the handler of an admin route'
      );
    });
  });

  it('refuses an effect asked for outside the handler of an admin route', () => {
    expect(() =>
      afterAdminCommit({} as FastifyRequest, () => undefined)
    ).toThrow(
      'There is no admin transaction outside the handler of an admin route'
    );
  });
});

/**
 * Stage 3, the DPoP check (#520), with the shared verifier the listener uses
 * (`adminDpopService`) over an in-memory Redis. The stub of
 * `verifyRequestAccessToken` stands for the JWT plugin: it takes the token
 * under the `DPoP` scheme only, as a verified token bound to `cnf.jkt`, and
 * hands the proof to the guard's `requireDpop`, as the plugin does.
 */
describe('the DPoP check (#520)', () => {
  const BASE_URL = 'https://admin.qauth.example';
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

  interface ProofKey {
    readonly privateKey: CryptoKey;
    readonly jwk: JWK;
    readonly thumbprint: string;
  }

  async function proofKey(): Promise<ProofKey> {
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

  /** A proof for GET {@link BASE_URL}{@link PATH} with the token's `ath`, now, overridden by `claims`. */
  async function proof(
    key: ProofKey,
    claims: Record<string, unknown> = {}
  ): Promise<string> {
    const payload = Object.fromEntries(
      Object.entries({
        jti: randomUUID(),
        htm: 'GET',
        htu: `${BASE_URL}${PATH}`,
        iat: Math.floor(Date.now() / 1000),
        ath: createHash('sha256').update(TOKEN).digest('base64url'),
        ...claims,
      }).filter(([, value]) => value !== undefined)
    );
    return new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
      .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: key.jwk })
      .sign(key.privateKey);
  }

  /** An in-memory `SET key value PX ms NX`. */
  function fakeRedis() {
    const keys = new Map<string, number>();
    return {
      keys,
      async set(key: string, _value: string, _mode: 'PX', ttl: number) {
        if (keys.has(key)) return null;
        keys.set(key, ttl);
        return 'OK' as const;
      },
    };
  }

  /** What one listener saw: why each proof was refused, and how many calls the route ran. */
  interface Listener {
    readonly reasons: string[];
    readonly handled: { count: number };
    readonly redis: ReturnType<typeof fakeRedis>;
  }

  /**
   * Boot a listener whose token is bound to `boundKey`, and return what it
   * records. With `counting`, its address counts are real ones, in memory, as
   * the admin listener's own.
   */
  async function listener(
    boundKey: ProofKey,
    counting = false
  ): Promise<Listener> {
    const reasons: string[] = [];
    const handled = { count: 0 };
    const redis = fakeRedis();
    let refusals = UNCOUNTED;
    let tokenRefusals = UNCOUNTED;
    await boot(
      (scope) => {
        scope.get('/admin/v1-rc.0/realms/:realmId', options, async () => {
          handled.count += 1;
          return {};
        });
      },
      async (app) => {
        if (counting) {
          await app.register(rateLimit, { global: false });
          refusals = app.createRateLimit({
            ...DEFAULT_ADMIN_RATE_LIMIT,
            keyGenerator: adminAddressRateLimitKey,
          });
          tokenRefusals = app.createRateLimit({
            ...ADMIN_TOKEN_REFUSAL_RATE_LIMIT,
            keyGenerator: adminAddressTokenRefusalRateLimitKey,
          });
        }
        app.decorate('redis', redis as never);
        const service = adminDpopService(
          { dpop: { algorithms: ['ES256', 'EdDSA'] }, redis } as never,
          BASE_URL
        );
        app.decorate('dpop', {
          algorithms: service.algorithms,
          async verifyRequest(
            request: FastifyRequest,
            check?: Parameters<typeof service.verifyRequest>[1]
          ) {
            try {
              return await service.verifyRequest(request, check);
            } catch (error) {
              reasons.push(
                (error as { reason?: string }).reason ?? String(error)
              );
              throw error;
            }
          },
        } as never);
        app.decorate('jwtUtils', {
          extractCredentialFromHeader: (header: string | undefined) => {
            const [scheme, token] = (header ?? '').split(' ');
            return scheme === 'DPoP' || scheme === 'Bearer'
              ? { scheme, token }
              : null;
          },
          decodeTokenUnsafe: () => ({ iss: ISSUER }),
        } as never);
        app.decorate('verifyRequestAccessToken', (async (
          request: FastifyRequest,
          policy: {
            requireDpop?: (
              r: FastifyRequest,
              t: string,
              c: Record<string, unknown>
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
            cnf: { jkt: boundKey.thumbprint },
          };
          if (policy.requireDpop === undefined)
            throw new Error('the admin guard must check DPoP');
          await policy.requireDpop(request, TOKEN, claims);
          return claims;
        }) as never);
        app.decorate('repositories', {
          realms: {
            findByIssuer: async (issuer: string) =>
              issuer === ISSUER ? OPERATOR : undefined,
            findById: async (id: string) =>
              id === OPERATOR.id ? OPERATOR : undefined,
          },
          users: {
            findById: async (realmId: string, id: string) =>
              realmId === OPERATOR.id && id === USER
                ? { id: USER, enabled: true, realmId: OPERATOR.id }
                : undefined,
          },
          oauthClients: {
            findByClientId: async (realmId: string, clientId: string) =>
              realmId === OPERATOR.id
                ? { clientId, notValidBefore: null, suspended: false }
                : undefined,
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
        } as never);
        app.decorate('db', {
          transaction: async (
            work: (transaction: unknown) => Promise<unknown>
          ) => work({}),
        } as never);
      },
      {
        refusals: (request, call) => refusals(request, call),
        tokenRefusals: (request, call) => tokenRefusals(request, call),
      }
    );
    return { reasons, handled, redis };
  }

  function call(
    dpop: string | undefined,
    init: { scheme?: string; host?: string } = {}
  ) {
    const app = instance;
    if (app === undefined) throw new Error('not booted');
    return app.inject({
      method: 'GET',
      url: PATH,
      headers: {
        authorization: `${init.scheme ?? 'DPoP'} ${TOKEN}`,
        ...(dpop === undefined ? {} : { dpop }),
        ...(init.host === undefined ? {} : { host: init.host }),
      },
    });
  }

  it('admits a call with a proof made with the bound key for the listener’s base URL', async () => {
    const key = await proofKey();
    const seen = await listener(key);
    const response = await call(await proof(key));
    expect(response.statusCode).toBe(200);
    expect(seen.handled.count).toBe(1);
    expect(seen.reasons).toEqual([]);
    // The used proof is kept for longer than twice the 60-second window.
    expect([...seen.redis.keys.values()]).toEqual([
      expect.any(Number) as unknown as number,
    ]);
    expect([...seen.redis.keys.values()][0]).toBeGreaterThanOrEqual(
      2 * ADMIN_DPOP_IAT_WINDOW_SECONDS * 1000
    );
    expect(ADMIN_DPOP_IAT_WINDOW_SECONDS).toBe(60);
  });

  it('takes a valid token between the two counts of its address, and checks none past the second (#1867)', async () => {
    const key = await proofKey();
    const seen = await listener(key, true);
    const { max: first } = DEFAULT_ADMIN_RATE_LIMIT;
    const { max: second } = ADMIN_TOKEN_REFUSAL_RATE_LIMIT;
    expect(second).toBe(10 * first);
    /** Calls refused for a made-up proof, and what each was answered. */
    const refused = async (count: number) => {
      const madeUp = await proof(key, { ath: 'made-up' });
      const statuses = new Set<number>();
      for (let sent = 0; sent < count; sent += 1) {
        statuses.add((await call(madeUp)).statusCode);
      }
      return [...statuses];
    };

    expect(await refused(first)).toEqual([401]);
    // Past the first count each is still checked, and answered 429.
    expect(await refused(1)).toEqual([429]);
    expect(seen.reasons).toHaveLength(first + 1);
    expect((await call(await proof(key))).statusCode).toBe(200);

    expect(await refused(second - first - 1)).toEqual([429]);
    expect(seen.reasons).toHaveLength(second);
    // Past the second count none is checked, a valid one included.
    expect(await refused(1)).toEqual([429]);
    const held = await call(await proof(key));
    expect(held.statusCode).toBe(429);
    expect(Number(held.headers['retry-after'])).toBeGreaterThan(0);
    expect(seen.reasons).toHaveLength(second);
    expect(seen.handled.count).toBe(1);
    // Over 1,000 calls take more than the default 5 s on a loaded runner.
  }, 30_000);

  it('refuses a proof for another method (htm)', async () => {
    const key = await proofKey();
    const seen = await listener(key);
    const response = await call(await proof(key, { htm: 'POST' }));
    expect(response.statusCode).toBe(401);
    expect(response.json()).toMatchObject({ code: 'INVALID_DPOP_PROOF' });
    expect(seen.reasons).toEqual(['htm']);
    expect(seen.handled.count).toBe(0);
  });

  it('refuses a proof for another URL than the base URL and the path (htu)', async () => {
    const key = await proofKey();
    const seen = await listener(key);
    // The realm's issuer, as the public listener's proofs name it.
    const issuer = await call(await proof(key, { htu: `${ISSUER}${PATH}` }));
    // The URL the request's own Host header would build.
    const host = await call(
      await proof(key, { htu: `https://attacker.example${PATH}` }),
      {
        host: 'attacker.example',
      }
    );
    for (const response of [issuer, host]) {
      expect(response.statusCode).toBe(401);
      expect(response.json()).toMatchObject({ code: 'INVALID_DPOP_PROOF' });
    }
    expect(seen.reasons).toEqual(['htu', 'htu']);
    expect(seen.handled.count).toBe(0);
  });

  it('refuses a proof whose iat is more than 60 seconds old (iat)', async () => {
    const key = await proofKey();
    const seen = await listener(key);
    const response = await call(
      await proof(key, { iat: Math.floor(Date.now() / 1000) - 61 })
    );
    expect(response.statusCode).toBe(401);
    expect(response.json()).toMatchObject({ code: 'INVALID_DPOP_PROOF' });
    expect(seen.reasons).toEqual(['iat']);
  });

  it('refuses a proof without the hash of the token (ath)', async () => {
    const key = await proofKey();
    const seen = await listener(key);
    const missing = await call(await proof(key, { ath: undefined }));
    const other = await call(
      await proof(key, {
        ath: createHash('sha256').update('another.token').digest('base64url'),
      })
    );
    for (const response of [missing, other]) {
      expect(response.statusCode).toBe(401);
      expect(response.json()).toMatchObject({ code: 'INVALID_DPOP_PROOF' });
    }
    expect(seen.reasons).toEqual(['ath', 'ath']);
  });

  it('refuses a replayed proof (jti)', async () => {
    const key = await proofKey();
    const seen = await listener(key);
    const dpop = await proof(key);
    expect((await call(dpop)).statusCode).toBe(200);
    const replay = await call(dpop);
    expect(replay.statusCode).toBe(401);
    expect(replay.json()).toMatchObject({ code: 'INVALID_DPOP_PROOF' });
    expect(seen.reasons).toEqual(['replayed']);
    expect(seen.handled.count).toBe(1);
  });

  it('refuses the token with a proof signed by another key', async () => {
    const bound = await proofKey();
    const seen = await listener(bound);
    const response = await call(await proof(await proofKey()));
    expect(response.statusCode).toBe(401);
    expect(response.json()).toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });
    expect(seen.reasons).toEqual(['key-mismatch']);
  });

  it('refuses a call without a proof', async () => {
    const key = await proofKey();
    const seen = await listener(key);
    const response = await call(undefined);
    expect(response.statusCode).toBe(401);
    expect(seen.reasons).toEqual(['missing-proof']);
  });

  it('refuses a Bearer token without looking at a proof', async () => {
    const key = await proofKey();
    const seen = await listener(key);
    const response = await call(await proof(key), { scheme: 'Bearer' });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });
    expect(seen.reasons).toEqual([]);
    expect(seen.redis.keys.size).toBe(0);
  });

  it('refuses to build the service without DPoP on, or without a base URL', () => {
    expect(() =>
      adminDpopService({ dpop: null, redis: fakeRedis() } as never, BASE_URL)
    ).toThrow('DPOP_ENABLED');
    expect(() =>
      adminDpopService(
        { dpop: { algorithms: ['ES256'] }, redis: fakeRedis() } as never,
        undefined
      )
    ).toThrow('ADMIN_API_BASE_URL');
  });
});

// #959: a person's security operation runs only on a fresh sign-in, before
// the approval gate; a read or write operation is not held to one.
describe('the fresh sign-in of a security operation (#959)', () => {
  const ISSUER = 'https://operator.example.com';
  const OPERATOR = {
    id: '018f2d6e-0000-7000-8000-000000000001',
    issuer: ISSUER,
    enabled: true,
    isOperator: true,
  };
  const TARGET = {
    id: '018f2d6e-0000-7000-8000-000000000002',
    issuer: 'https://alpha.example.com',
    enabled: true,
    isOperator: false,
  };
  const USER = '018f2d6e-0000-7000-8000-000000000003';
  /** What the call did in its transaction, in order, the lock before its approval first. */
  let steps: string[] = [];
  const ROTATE = defineOperation({
    id: 'fixtureKeys.rotate',
    class: 'security',
    effects: ['key-custody'],
    permissions: ['realms.policies.security'],
    description: 'A security operation (fixture).',
    render: () => ({ title: 'Rotate' }),
    lockFirst: async (_request, transaction) => {
      steps.push(transaction === (TX as unknown) ? 'lock' : 'lock elsewhere');
    },
  });
  /** The transaction the stub database opens. */
  const TX = Object.freeze({ fixture: 'transaction' });
  /** The approval the stub store holds for the call, and whether it is used once the call has its lock. */
  const APPROVAL_ID = '018f2d6e-0000-7000-8000-000000000004';
  const NONCE = Buffer.alloc(32, 7);
  let usedMeanwhile = false;
  const APPROVAL = {
    id: APPROVAL_ID,
    status: 'approved',
    nonce: NONCE,
    opHash: opHashOf(
      canonicalRequest({
        operationId: ROTATE.id,
        method: 'POST',
        params: { realmId: TARGET.id },
        query: {},
        body: { retireAfterDays: 7 },
        realmId: TARGET.id,
        requester: { kind: 'human', realmId: OPERATOR.id, accountId: USER },
      }),
      NONCE
    ),
    approvals: [],
    approvalsRequired: 1,
    requesterRealmId: OPERATOR.id,
    requesterId: USER,
    expiresAt: Date.now() + 3_600_000,
  };
  const SECURITY_REGISTRY = createAdminOperationRegistry(
    [ROTATE, READ] as AdminOperation[],
    {
      reserved: [],
    }
  );

  /** The outcomes of the audit rows the stub log received, and the handlers that ran. */
  let rows: string[] = [];
  let ran: string[] = [];
  /** The `jti` the stub denylist holds. */
  let revokedJti: string | undefined;
  /** The signing key the stub key denylist denies, and whether its copy is current. */
  let deniedKid: string | undefined;
  let denylistIsCurrent = true;
  const TOKEN = `${Buffer.from('{"alg":"ES384","kid":"key-1"}').toString('base64url')}.e30.sig`;
  afterEach(() => {
    revokedJti = undefined;
    deniedKid = undefined;
    denylistIsCurrent = true;
    usedMeanwhile = false;
  });

  /**
   * Boot a stubbed listener whose token holds `claims` beside an admin's
   * (`security-admin` on the target realm, every admin scope), and send
   * `method` to `path` under the target realm.
   */
  async function call(
    claims: Record<string, unknown>,
    method: 'GET' | 'POST',
    path: string,
    headers: Record<string, string> = {}
  ): Promise<{ statusCode: number; code: unknown }> {
    rows = [];
    ran = [];
    steps = [];
    const app = Fastify({ logger: false });
    instance = app;
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    app.decorate('jwtUtils', {
      extractCredentialFromHeader: () => ({ scheme: 'DPoP', token: TOKEN }),
      decodeTokenUnsafe: () => ({ iss: ISSUER }),
    } as never);
    app.decorate('verifyRequestAccessToken', (async () => ({
      iss: ISSUER,
      sub: USER,
      exp: Math.floor(Date.now() / 1000) + 300,
      jti: 'jti-1',
      aud: API_FAMILY_AUDIENCES.admin,
      scope: ADMIN_SCOPE_LIST.join(' '),
      clientId: 'admin-console',
      ...claims,
    })) as never);
    app.decorate('repositories', {
      realms: {
        findByIssuer: async (issuer: string) =>
          issuer === ISSUER ? OPERATOR : undefined,
        findById: async (id: string) => (id === TARGET.id ? TARGET : undefined),
      },
      users: {
        findById: async (realmId: string, id: string) =>
          realmId === OPERATOR.id && id === USER
            ? { id: USER, enabled: true, realmId: OPERATOR.id }
            : undefined,
      },
      oauthClients: {
        findByClientId: async (realmId: string, clientId: string) =>
          realmId === OPERATOR.id
            ? { clientId, notValidBefore: null, suspended: false }
            : undefined,
      },
      adminGrants: {
        listLive: async () => [
          {
            grant: {
              id: 'grant-1',
              builtInRole: 'security-admin',
              roleId: null,
              targetRealmId: TARGET.id,
            },
            role: null,
          },
        ],
      },
      adminAuditLog: {
        appendAdminAudit: async (
          _transaction: unknown,
          entry: { outcome: string }
        ) => {
          rows.push(entry.outcome);
        },
      },
      // A person's admin account: no service account (#522).
      serviceAccounts: { findByUser: async () => undefined },
      adminApprovals: {
        findById: async (_realmId: string, id: string) =>
          id === APPROVAL_ID ? APPROVAL : undefined,
        consume: async () => {
          steps.push('consume');
          return usedMeanwhile
            ? undefined
            : { ...APPROVAL, status: 'consumed' };
        },
      },
    } as never);
    app.decorate('redis', {
      exists: async (key: string) =>
        revokedJti !== undefined && key.endsWith(revokedJti) ? 1 : 0,
    } as never);
    app.decorate('keyDenylist', {
      isCurrent: () => denylistIsCurrent,
      isDenied: (realmId: string, kid: string) =>
        realmId === OPERATOR.id && kid === deniedKid,
    } as never);
    // The realm makes no operation's second approval mandatory.
    app.decorate('policyStore', {
      ofRealm: () => ({
        policies: { admin: { twoAdminMandatoryOperations: [] } },
      }),
    } as never);
    app.decorate('db', {
      transaction: async (work: (transaction: unknown) => Promise<unknown>) =>
        work(TX),
    } as never);
    await app.register(adminPipeline, {
      registry: SECURITY_REGISTRY,
      refusalsByAddress: UNCOUNTED,
      tokenRefusalsByAddress: UNCOUNTED,
      callsBySubject: UNCOUNTED,
      routes: (scope) => {
        scope.post(
          '/admin/v1-rc.0/realms/:realmId/keys/rotate',
          {
            config: { operation: ROTATE.id },
            schema: {
              ...operationSchemaExtensions(ROTATE),
              params: z.object({ realmId: z.uuid() }),
              body: z.strictObject({ retireAfterDays: z.int() }),
            },
          },
          async () => {
            ran.push(ROTATE.id);
            steps.push('handler');
            return {};
          }
        );
        scope.get('/admin/v1-rc.0/realms/:realmId', options, async () => {
          ran.push(READ.id);
          return {};
        });
      },
    });
    await app.ready();
    const response = await app.inject({
      method,
      url: `/admin/v1-rc.0/realms/${TARGET.id}${path}`,
      headers: { authorization: 'DPoP token', ...headers },
      ...(method === 'POST' ? { payload: { retireAfterDays: 7 } } : {}),
    });
    return {
      statusCode: response.statusCode,
      code: response.json<{ code?: unknown }>().code,
    };
  }

  const rotate = (claims: Record<string, unknown>) =>
    call(claims, 'POST', '/keys/rotate');

  it.each([
    ['a sign-in more than 300 seconds old', { authTime: Date.now() - 301_000 }],
    ['no sign-in at all', {}],
    [
      'a sign-in dated more than a minute ahead of the clock',
      { authTime: Date.now() + 120_000 },
    ],
  ])(
    'refuses a security request on a token of %s, before the approval gate',
    async (_, claims) => {
      const response = await rotate(claims);
      expect(response).toEqual({
        statusCode: 401,
        code: 'INSUFFICIENT_USER_AUTHENTICATION',
      });
      expect(ran).toEqual([]);
      // Refused after the authority stage: the call has its `denied` row.
      expect(rows).toEqual(['denied']);
    }
  );

  it('lets the same request on to the approval gate right after a sign-in', async () => {
    const response = await rotate({ authTime: Date.now() - 30_000 });
    expect(response).toEqual({ statusCode: 403, code: 'APPROVAL_REQUIRED' });
    expect(ran).toEqual([]);
    expect(rows).toEqual(['denied']);
  });

  // #1836: an approval's row is a lock too, so the operation's own comes first.
  it("takes the operation's lock in its transaction before it consumes the approval, and none without one", async () => {
    // The capability a security operation is issued names the token's key.
    const fresh = { authTime: Date.now() - 30_000, cnf: { jkt: 'thumbprint' } };
    const approved = { 'qauth-approval': APPROVAL_ID };
    const response = await call(fresh, 'POST', '/keys/rotate', approved);
    expect(response.statusCode).toBe(200);
    expect(steps).toEqual(['lock', 'consume', 'handler']);
    expect(rows).toEqual(['succeeded']);
    await instance?.close();

    // Used while the call waited for the lock: the refusal of a used approval.
    usedMeanwhile = true;
    expect(await call(fresh, 'POST', '/keys/rotate', approved)).toEqual({
      statusCode: 403,
      code: 'APPROVAL_REQUIRED',
    });
    expect(steps).toEqual(['lock', 'consume']);
    expect(rows).toEqual(['denied']);
    await instance?.close();

    // Refused before its transaction, it takes no lock.
    expect(await rotate(fresh)).toMatchObject({ statusCode: 403 });
    expect(steps).toEqual([]);
  });

  // The token guard, a stub here, admitted the token: what follows is the
  // check once the body is in.
  it('refuses a token that expired or was revoked before its body was in', async () => {
    const fresh = { authTime: Date.now() - 30_000 };
    const expired = await rotate({
      ...fresh,
      exp: Math.floor(Date.now() / 1000) - 1,
    });
    expect(expired).toEqual({ statusCode: 401, code: 'ACCESS_TOKEN_EXPIRED' });
    expect(rows).toEqual(['denied']);
    await instance?.close();

    revokedJti = 'jti-1';
    const revoked = await rotate(fresh);
    expect(revoked).toEqual({ statusCode: 401, code: 'INVALID_ACCESS_TOKEN' });
    expect(ran).toEqual([]);
    expect(rows).toEqual(['denied']);
  });

  it('refuses a token whose signing key was retired before its body was in', async () => {
    const fresh = { authTime: Date.now() - 30_000 };
    deniedKid = 'key-1';
    expect(await rotate(fresh)).toEqual({
      statusCode: 401,
      code: 'INVALID_ACCESS_TOKEN',
    });
    expect(rows).toEqual(['denied']);
    await instance?.close();

    // Nor one whose key this node cannot check.
    deniedKid = undefined;
    denylistIsCurrent = false;
    expect(await rotate(fresh)).toEqual({
      statusCode: 401,
      code: 'INVALID_ACCESS_TOKEN',
    });
    expect(ran).toEqual([]);
  });

  it('holds a read operation to no fresh sign-in', async () => {
    const response = await call(
      { authTime: Date.now() - 3_600_000 },
      'GET',
      ''
    );
    expect(response.statusCode).toBe(200);
    expect(ran).toEqual([READ.id]);
    expect(rows).toEqual(['succeeded']);
  });
});

describe('adminSignInIsFresh (#959)', () => {
  const NOW = 1_800_000_000_000;

  it('counts a sign-in at most 300 seconds old, and none older', () => {
    expect(adminSignInIsFresh({ authTime: NOW }, NOW)).toBe(true);
    expect(adminSignInIsFresh({ authTime: NOW - 300_000 }, NOW)).toBe(true);
    expect(adminSignInIsFresh({ authTime: NOW - 300_001 }, NOW)).toBe(false);
  });

  it('never counts a token that names no sign-in, or one dated too far ahead', () => {
    expect(adminSignInIsFresh(undefined, NOW)).toBe(false);
    expect(adminSignInIsFresh({}, NOW)).toBe(false);
    expect(adminSignInIsFresh({ authTime: NOW + 60_000 }, NOW)).toBe(true);
    expect(adminSignInIsFresh({ authTime: NOW + 61_000 }, NOW)).toBe(false);
  });

  it('never counts an act-chain token, however recent its sign-in', () => {
    expect(
      adminSignInIsFresh({ authTime: NOW, act: { sub: 'agent' } }, NOW)
    ).toBe(false);
  });
});
