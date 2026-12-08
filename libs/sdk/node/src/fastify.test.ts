import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';

import { qauthLogin, type QAuthLoginOptions } from './fastify.js';
import { createClient, type LoginCallbackResult } from './lib/client.js';
import {
  CLIENT_ID,
  CLIENT_SECRET,
  createFakeServer,
  type FakeServer,
  REDIRECT_URI,
} from './testing/fake-authorization-server.js';

/** The Fastify adapter (#598): the two routes, the cookies they set and their refusals. */

let app: FastifyInstance | undefined;

afterEach(async () => {
  await app?.close();
  app = undefined;
});

async function boot(
  server: FakeServer,
  options: Partial<QAuthLoginOptions> = {}
): Promise<{ app: FastifyInstance; logins: LoginCallbackResult[] }> {
  const client = createClient({
    issuer: server.issuer,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    clientAuthentication: { method: 'client_secret_basic', clientSecret: CLIENT_SECRET },
    fetch: server.fetch,
  });
  const logins: LoginCallbackResult[] = [];
  app = Fastify();
  await app.register(qauthLogin, {
    client,
    onLogin: (result, _request, reply) => {
      logins.push(result);
      reply.header('set-cookie', 'app-session=s1; Path=/; HttpOnly');
    },
    ...options,
  });
  return { app, logins };
}

const setCookies = (header: string | string[] | number | undefined): string[] =>
  header === undefined ? [] : Array.isArray(header) ? header : [String(header)];

const pathOf = (url: string) => {
  const parsed = new URL(url);
  return `${parsed.pathname}${parsed.search}`;
};

describe('qauthLogin (Fastify)', () => {
  it('redirects to the authorization server, then back to returnTo with the session started', async () => {
    const server = await createFakeServer();
    const { app: fastify, logins } = await boot(server);

    const login = await fastify.inject({ method: 'GET', url: '/login?returnTo=%2Fdashboard' });
    expect(login.statusCode).toBe(302);
    const location = String(login.headers['location']);
    expect(location.startsWith(`${server.issuer}/oauth/authorize?`)).toBe(true);
    expect(login.headers['cache-control']).toBe('no-store');
    const [loginCookie] = setCookies(login.headers['set-cookie']);
    expect(loginCookie).toMatch(/^__Host-qauth-login=/);

    const callback = await fastify.inject({
      method: 'GET',
      url: pathOf(await server.authorize(location)),
      headers: { cookie: loginCookie?.split(';')[0] ?? '' },
    });
    expect(callback.statusCode).toBe(302);
    expect(callback.headers['location']).toBe('/dashboard');
    expect(setCookies(callback.headers['set-cookie'])).toEqual([
      '__Host-qauth-login=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure',
      'app-session=s1; Path=/; HttpOnly',
    ]);
    expect(logins).toHaveLength(1);
    expect(logins[0]?.claims?.sub).toBe('user-0001');
  });

  it('answers a refused callback with 400 and its code, and removes the login cookie', async () => {
    const server = await createFakeServer();
    const { app: fastify, logins } = await boot(server);
    const login = await fastify.inject({ method: 'GET', url: '/login' });
    const [loginCookie] = setCookies(login.headers['set-cookie']);
    const callback = await fastify.inject({
      method: 'GET',
      url: pathOf(await server.authorize(String(login.headers['location']), { state: 'forged' })),
      headers: { cookie: loginCookie?.split(';')[0] ?? '' },
    });
    expect(callback.statusCode).toBe(400);
    expect(callback.json()).toEqual({ error: 'state_mismatch' });
    expect(setCookies(callback.headers['set-cookie'])[0]).toContain('Max-Age=0');
    expect(logins).toEqual([]);
  });

  it('answers an absolute returnTo with 400', async () => {
    const server = await createFakeServer();
    const { app: fastify } = await boot(server);
    const login = await fastify.inject({
      method: 'GET',
      url: '/login?returnTo=https%3A%2F%2Fevil.example',
    });
    expect(login.statusCode).toBe(400);
    expect(login.json()).toEqual({ error: 'invalid_return_to' });
  });

  it('hands refusals to onError, and takes routes and start options', async () => {
    const server = await createFakeServer();
    const { app: fastify } = await boot(server, {
      loginPath: '/sign-in',
      loginOptions: () => ({ prompt: 'login' }),
      onError: (error, _request, reply) => reply.code(401).send(`refused: ${error.code}`),
    });
    const login = await fastify.inject({ method: 'GET', url: '/sign-in' });
    expect(new URL(String(login.headers['location'])).searchParams.get('prompt')).toBe('login');
    const callback = await fastify.inject({ method: 'GET', url: '/callback?code=x&state=y' });
    expect(callback.statusCode).toBe(401);
    expect(callback.body).toBe('refused: login_not_found');
  });
});
