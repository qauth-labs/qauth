import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

import { afterEach, describe, expect, it } from 'vitest';

import { type ExpressHandler, qauthLogin } from './express.js';
import { createClient, type LoginCallbackResult } from './lib/client.js';
import {
  CLIENT_ID,
  CLIENT_SECRET,
  createFakeServer,
  REDIRECT_URI,
} from './testing/fake-authorization-server.js';

/**
 * The Express adapter (#598), mounted the way Express mounts handlers: on a
 * Node HTTP server, with `originalUrl` set and an error handler behind
 * `next`, as Express's own answers with an error's `status`.
 */

let server: Server | undefined;

afterEach(async () => {
  await new Promise<void>((resolve) =>
    server ? server.close(() => resolve()) : resolve()
  );
  server = undefined;
});

/** A server routing GET paths to handlers, as `app.get(path, handler)` does. */
async function listen(routes: Record<string, ExpressHandler>): Promise<string> {
  server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://localhost').pathname;
    const handler = routes[path];
    const request = Object.assign(req, { originalUrl: req.url });
    const next = (error?: unknown) => {
      const status = (error as { status?: number } | undefined)?.status ?? 404;
      res.statusCode = status;
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          error: (error as { code?: string } | undefined)?.code ?? 'none',
        })
      );
    };
    if (handler === undefined) next();
    else handler(request, res, next);
  });
  await new Promise<void>((resolve) => server?.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function setup() {
  const authorizationServer = await createFakeServer();
  const client = createClient({
    issuer: authorizationServer.issuer,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    clientAuthentication: {
      method: 'client_secret_basic',
      clientSecret: CLIENT_SECRET,
    },
    fetch: authorizationServer.fetch,
  });
  const logins: LoginCallbackResult[] = [];
  const login = qauthLogin({
    client,
    onLogin: (result, _req, res) => {
      logins.push(result);
      const existing = res.getHeader('set-cookie') as string[];
      res.setHeader('set-cookie', [
        ...existing,
        'app-session=s1; Path=/; HttpOnly',
      ]);
    },
  });
  const base = await listen({
    '/login': login.start,
    '/callback': login.callback,
  });
  return { authorizationServer, base, logins };
}

const pathOf = (url: string) => {
  const parsed = new URL(url);
  return `${parsed.pathname}${parsed.search}`;
};

describe('qauthLogin (Express)', () => {
  it('redirects to the authorization server, then back to returnTo with the session started', async () => {
    const { authorizationServer, base, logins } = await setup();
    const login = await fetch(`${base}/login?returnTo=%2Fdashboard`, {
      redirect: 'manual',
    });
    expect(login.status).toBe(302);
    const location = login.headers.get('location') ?? '';
    expect(
      location.startsWith(`${authorizationServer.issuer}/oauth/authorize?`)
    ).toBe(true);
    const [loginCookie] = login.headers.getSetCookie();
    expect(loginCookie).toMatch(/^__Host-qauth-login=/);

    const callback = await fetch(
      `${base}${pathOf(await authorizationServer.authorize(location))}`,
      {
        redirect: 'manual',
        headers: { cookie: loginCookie?.split(';')[0] ?? '' },
      }
    );
    expect(callback.status).toBe(302);
    expect(callback.headers.get('location')).toBe('/dashboard');
    expect(callback.headers.getSetCookie()).toEqual([
      '__Host-qauth-login=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure',
      'app-session=s1; Path=/; HttpOnly',
    ]);
    expect(logins[0]?.claims?.sub).toBe('user-0001');
  });

  it('passes a refused callback to next, whose status is 400, and removes the login cookie', async () => {
    const { authorizationServer, base, logins } = await setup();
    const login = await fetch(`${base}/login`, { redirect: 'manual' });
    const [loginCookie] = login.headers.getSetCookie();
    const forged = await authorizationServer.authorize(
      login.headers.get('location') ?? '',
      {
        iss: 'https://attacker.example.com',
      }
    );
    const callback = await fetch(`${base}${pathOf(forged)}`, {
      redirect: 'manual',
      headers: { cookie: loginCookie?.split(';')[0] ?? '' },
    });
    expect(callback.status).toBe(400);
    expect(await callback.json()).toEqual({ error: 'iss_mismatch' });
    expect(callback.headers.getSetCookie()[0]).toContain('Max-Age=0');
    expect(logins).toEqual([]);
  });

  it('passes an absolute returnTo to next', async () => {
    const { base } = await setup();
    const login = await fetch(`${base}/login?returnTo=%2F%2Fevil.example`, {
      redirect: 'manual',
    });
    expect(login.status).toBe(400);
    expect(await login.json()).toEqual({ error: 'invalid_return_to' });
  });
});
