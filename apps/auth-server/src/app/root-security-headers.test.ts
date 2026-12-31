/**
 * EVERY ANSWER CARRIES THE SECURITY HEADERS (#1854).
 *
 * The root of the public server answers some requests itself, before or beside
 * the app: a path no route serves, what the router refuses, a request that
 * cannot be read, and the Swagger UI. The app's realm resolver answers a 421
 * from an `onRequest` hook. The headers are set in an `onRequest` hook too, so
 * a hook of the app's scope, or one that ran late, left all of these without
 * them. The admin listener's root answers the same way.
 *
 * `main.ts` starts the server as it is imported, so the public server here is
 * composed as `main.ts` composes it, from the same parts, with a small scope
 * in place of the app; `main.invariants.test.ts` pins the order in `main.ts`
 * itself. The admin listener is the real `createAdminServer`. The answers are
 * read off the wire, where a header sent twice shows.
 */
import { request as httpRequest } from 'node:http';
import { type AddressInfo, connect } from 'node:net';

import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { openapiOptions } from './openapi-options';

/** What `config/env.ts` cannot parse without. Nothing is dialled. */
const ENVIRONMENT: Record<string, string> = {
  NODE_ENV: 'test',
  JWT_ISSUER: 'https://auth.example.com',
  EMAIL_PROVIDER: 'mock',
  EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
  DATABASE_URL: 'postgres://qauth:qauth@127.0.0.1:1/qauth-unreachable',
  REDIS_URL: 'redis://127.0.0.1:1',
  LOG_LEVEL: 'fatal',
};

const HSTS = 'strict-transport-security';

/** The five headers the docs promise on every answer. */
const FIVE_HEADERS = [
  'content-security-policy',
  HSTS,
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
] as const;

/** The most requests an address may make to the Swagger UI in these tests. */
const DOCS_LIMIT = 20;

/** Longer than a path parameter may be. */
const LONG_SEGMENT = 'x'.repeat(200);

/** An answer as it came off the wire: each header with every value it was sent with. */
interface WireAnswer {
  readonly status: number;
  readonly headers: ReadonlyMap<string, readonly string[]>;
  readonly body: string;
}

function headerMap(
  pairs: Iterable<readonly [string, string]>
): Map<string, string[]> {
  const headers = new Map<string, string[]>();
  for (const [name, value] of pairs) {
    const key = name.toLowerCase();
    headers.set(key, [...(headers.get(key) ?? []), value]);
  }
  return headers;
}

function portOf(server: FastifyInstance): number {
  return (server.server.address() as AddressInfo).port;
}

/** Send a GET over the socket. */
function get(
  server: FastifyInstance,
  path: string,
  host = 'auth.example.com'
): Promise<WireAnswer> {
  return new Promise((resolve, reject) => {
    httpRequest(
      {
        host: '127.0.0.1',
        port: portOf(server),
        path,
        headers: { host },
        agent: false,
      },
      (response) => {
        let body = '';
        response.setEncoding('utf8');
        response.on('data', (chunk: string) => (body += chunk));
        response.on('end', () => {
          const raw = response.rawHeaders;
          resolve({
            status: response.statusCode ?? 0,
            headers: headerMap(
              raw.flatMap((name, index) =>
                index % 2 === 0 ? [[name, raw[index + 1] ?? ''] as const] : []
              )
            ),
            body,
          });
        });
      }
    )
      .on('error', reject)
      .end();
  });
}

/** Send bytes that are no request. */
function sendUnreadable(server: FastifyInstance): Promise<WireAnswer> {
  return new Promise((resolve, reject) => {
    let received = '';
    const socket = connect(portOf(server), '127.0.0.1', () =>
      socket.write('NOT A REQUEST\r\n\r\n')
    );
    socket.on('data', (chunk) => (received += chunk.toString()));
    socket.on('error', reject);
    socket.on('close', () => {
      const [head = '', body = ''] = received.split('\r\n\r\n');
      const [statusLine = '', ...lines] = head.split('\r\n');
      resolve({
        status: Number(statusLine.split(' ')[1]),
        headers: headerMap(
          lines.map((line) => {
            const colon = line.indexOf(':');
            return [line.slice(0, colon), line.slice(colon + 1).trim()];
          })
        ),
        body,
      });
    });
  });
}

function policyOf(answer: WireAnswer): string {
  return answer.headers.get('content-security-policy')?.join(' AND ') ?? '';
}

/** Each of the five headers once, `Strict-Transport-Security` only where HSTS is on. */
function expectFiveHeaders(answer: WireAnswer, hsts = true): void {
  for (const name of FIVE_HEADERS) {
    const values = answer.headers.get(name) ?? [];
    expect(values, name).toHaveLength(name === HSTS && !hsts ? 0 : 1);
  }
  expect(answer.headers.get('x-content-type-options')).toEqual(['nosniff']);
  expect(answer.headers.get('x-frame-options')).toEqual(['DENY']);
  expect(answer.headers.get('referrer-policy')).toEqual(['no-referrer']);
}

/** The policy of every answer but the Swagger UI's. */
function expectStrictPolicy(answer: WireAnswer): void {
  const policy = policyOf(answer);
  expect(policy).toContain("default-src 'self'");
  expect(policy).toContain("frame-ancestors 'none'");
  expect(policy).not.toContain("'unsafe-inline'");
}

function expectRelaxedPolicy(answer: WireAnswer): void {
  const policy = policyOf(answer);
  expect(policy).toContain("script-src 'self' 'unsafe-inline'");
  expect(policy).toContain("style-src 'self' 'unsafe-inline'");
  expect(policy).not.toContain("'nonce-");
}

const opened: FastifyInstance[] = [];
const savedEnv = new Map<string, string | undefined>();

/** The public server's root and the admin listener, under one setting of HSTS. */
async function listeners(hsts: boolean, options: { apiDocs?: boolean } = {}) {
  process.env['SECURITY_HSTS_ENABLED'] = String(hsts);
  // `config/env.ts` parses the environment as it loads.
  vi.resetModules();
  const { createAdminServer } = await import('./admin/listener');
  const { endSessionPage } = await import('./helpers/end-session-pages');
  const bounds = await import('./helpers/request-bounds');
  const { default: errorHandler } = await import('./plugins/error-handler');
  const { realmResolverPlugin } = await import('./plugins/realm-resolver');
  const { securityHeadersPlugin } = await import('./plugins/security-headers');
  const { swaggerUiOptions } = await import('./swagger-ui-options');

  // As `main.ts` composes it.
  const publicServer = Fastify({
    logger: false,
    routerOptions: { ignoreTrailingSlash: true },
    frameworkErrors: bounds.answerFrameworkError,
    clientErrorHandler: bounds.answerClientError,
  });
  publicServer.setNotFoundHandler(bounds.answerRouteNotFound);
  publicServer.setValidatorCompiler(validatorCompiler);
  publicServer.setSerializerCompiler(serializerCompiler);
  await publicServer.register(securityHeadersPlugin);
  publicServer.addHook('onRequest', bounds.answerUnknownRouteBeforeBody);
  await publicServer.register(errorHandler);
  await publicServer.register(swagger, openapiOptions);
  if (options.apiDocs !== false) {
    await publicServer.register(
      swaggerUi,
      swaggerUiOptions({ max: DOCS_LIMIT, windowSeconds: 60, enabled: true })
    );
  }
  // In place of the app: its scope, with the plugins that matter here in the
  // order of `app.ts`.
  await publicServer.register(async (scope) => {
    await scope.register(securityHeadersPlugin);
    await scope.register(realmResolverPlugin, {
      lookup: async () => undefined,
    });
    await scope.register(errorHandler);
    // Out of the OpenAPI document, whose transform reads every route's schema.
    const schema = { hide: true };
    const anyHost = { schema, config: { surface: 'none' } } as const;
    scope.get(
      '/realm-route',
      { schema, config: { surface: 'api' } },
      async () => ({})
    );
    scope.get('/items/:id', anyHost, async () => ({}));
    scope.get('/docsx', anyHost, async () => ({}));
    scope.get('/page', anyHost, async (_request, reply) =>
      reply
        .type('text/html; charset=utf-8')
        .send(
          endSessionPage(
            { kind: 'refused', traceId: 'trace-1' },
            reply.cspNonce.style
          )
        )
    );
  });

  const adminServer = createAdminServer();
  adminServer.get('/items/:id', async () => ({}));

  for (const server of [publicServer, adminServer]) {
    opened.push(server);
    await server.listen({ port: 0, host: '127.0.0.1' });
  }
  return { publicServer, adminServer };
}

beforeAll(() => {
  for (const [key, value] of Object.entries(ENVIRONMENT)) {
    savedEnv.set(key, process.env[key]);
    process.env[key] = value;
  }
  savedEnv.set('SECURITY_HSTS_ENABLED', process.env['SECURITY_HSTS_ENABLED']);
});

afterAll(async () => {
  await Promise.all(opened.map(async (server) => server.close()));
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

describe.each([
  ['with HSTS on', true],
  ['with SECURITY_HSTS_ENABLED=false', false],
])('the security headers of every answer, %s (#1854)', (_label, hsts) => {
  let publicServer: FastifyInstance;
  let adminServer: FastifyInstance;

  beforeAll(async () => {
    ({ publicServer, adminServer } = await listeners(hsts));
  }, 120_000);

  it.each([
    ['the 404 of a path no route serves', '/no-such-route', 404],
    ['the 400 of a path that does not decode', '/items/%E0%A4%A', 400],
    ['the 414 of an over-long segment', `/items/${LONG_SEGMENT}`, 414],
    ['the 200 of a route', '/items/1', 200],
  ])('are on %s, on both listeners', async (_answer, path, status) => {
    for (const server of [publicServer, adminServer]) {
      const answer = await get(server, path);
      expect(answer.status).toBe(status);
      expectFiveHeaders(answer, hsts);
      expectStrictPolicy(answer);
    }
  });

  it('are on the 421 of a host that names no realm', async () => {
    const answer = await get(publicServer, '/realm-route', 'unknown.example');
    expect(answer.status).toBe(421);
    expectFiveHeaders(answer, hsts);
    expectStrictPolicy(answer);
  });

  it('are on the answer to a request that cannot be read, on both listeners', async () => {
    for (const server of [publicServer, adminServer]) {
      const answer = await sendUnreadable(server);
      expect(answer.status).toBe(400);
      expectFiveHeaders(answer, hsts);
      expectStrictPolicy(answer);
      expect(JSON.parse(answer.body)).toMatchObject({ code: 'bad_request' });
    }
  });

  it('are on the Swagger UI, with the relaxed policy', async () => {
    for (const path of ['/docs', '/docs/', '/docs/json']) {
      const answer = await get(publicServer, path);
      expect(answer.status, path).toBe(200);
      expectFiveHeaders(answer, hsts);
      expectRelaxedPolicy(answer);
    }
  });

  it("are on a page once, and its policy names the nonce of the page's <style>", async () => {
    const answer = await get(publicServer, '/page');
    expect(answer.status).toBe(200);
    expectFiveHeaders(answer, hsts);
    const nonce = /<style nonce="([^"]+)">/.exec(answer.body)?.[1];
    expect(nonce).toMatch(/^[0-9a-f]{32}$/);
    expect(policyOf(answer)).toContain(`style-src 'self' 'nonce-${nonce}'`);
  });
});

describe('the Swagger UI under /docs (#1854)', () => {
  let publicServer: FastifyInstance;

  beforeAll(async () => {
    ({ publicServer } = await listeners(true));
  }, 120_000);

  it('serves its files with the relaxed policy, and no other path has it', async () => {
    const file = await get(publicServer, '/docs/static/swagger-ui.css');
    expect(file.status).toBe(200);
    expectRelaxedPolicy(file);

    for (const [path, status] of [
      ['/docsx', 200],
      ['/docs-other', 404],
      ['/docs/no-such-page', 404],
      ['/docs/static/no-such-file.js', 404],
      ['/items/docs?next=/docs/', 200],
      ['/no-such-route?/docs/', 404],
    ] as const) {
      const answer = await get(publicServer, path);
      expect(answer.status, path).toBe(status);
      expectStrictPolicy(answer);
    }
  });

  it('refuses an address over the limit with 429 and Retry-After, and no other', async () => {
    const ask = (remoteAddress: string, url = '/docs') =>
      publicServer.inject({ method: 'GET', url, remoteAddress });

    // One count for every route of the UI.
    for (let made = 0; made < DOCS_LIMIT; made += 1) {
      const answer = await ask('192.0.2.1', made % 2 ? '/docs' : '/docs/json');
      expect(answer.statusCode).toBe(200);
    }
    const refused = await ask('192.0.2.1');
    expect(refused.statusCode).toBe(429);
    expect(Number(refused.headers['retry-after'])).toBeGreaterThan(0);
    expect(refused.json()).toMatchObject({ code: 'too_many_requests' });
    for (const name of FIVE_HEADERS) {
      expect(refused.headers[name], name).toEqual(expect.any(String));
    }
    expect(
      (await ask('192.0.2.1', '/docs/static/swagger-ui.css')).statusCode
    ).toBe(429);

    expect((await ask('192.0.2.2')).statusCode).toBe(200);
  });

  it('leaves the strict policy on the 404 of /docs where it is off', async () => {
    const { publicServer: withoutDocs } = await listeners(true, {
      apiDocs: false,
    });
    const answer = await get(withoutDocs, '/docs');
    expect(answer.status).toBe(404);
    expectFiveHeaders(answer);
    expectStrictPolicy(answer);
  }, 120_000);
});
