import { describe, expect, it, vi } from 'vitest';

import { createTestApp, NONCE, TRACE_ID } from '../testing/render';
import { createSignedInApp, TEST_ISSUER } from '../testing/signed-in';
import { resumePath } from './account-actions';
import { createConsoleAuth } from './console-auth';
import {
  createConsoleHandler,
  MAX_REQUEST_BODY_BYTES,
  reachesServerFunctions,
  returnPathOf,
} from './handler';
import { contentSecurityPolicy, newNonce, securityHeaders } from './headers';
import {
  MIN_SESSION_SECRET_LENGTH,
  type RawConsoleSettings,
  readConsoleSettings,
} from './settings';

const SECURITY_HEADERS = [
  'content-security-policy',
  'cross-origin-opener-policy',
  'referrer-policy',
  'x-content-type-options',
  'x-frame-options',
];

/** Every answer the handler can give, one request each. */
const ANSWERS: ReadonlyArray<{
  what: string;
  path: string;
  init?: RequestInit;
}> = [
  { what: 'the signed-out page', path: '/signed-out' },
  { what: 'a protected route', path: '/' },
  { what: 'a path no route matches', path: '/nowhere' },
  { what: 'a missing asset', path: '/assets/missing-abcdefgh.css' },
  { what: 'a server function', path: '/_serverFn/abc' },
  { what: 'the health route', path: '/health' },
  {
    what: 'a method it refuses',
    path: '/signed-out',
    init: { method: 'POST' },
  },
  {
    what: 'a body over the limit',
    path: '/signed-out',
    init: {
      method: 'POST',
      headers: { 'content-length': String(MAX_REQUEST_BODY_BYTES + 1) },
    },
  },
];

describe('the security headers', () => {
  it.each(ANSWERS)('are on $what', async ({ path, init }) => {
    const response = await createTestApp().fetch(path, init);
    for (const name of SECURITY_HEADERS) {
      expect(response.headers.get(name), name).toBe(
        securityHeaders(NONCE)[name]
      );
    }
  });

  it('allow script from the origin and the answer’s nonce, and frame the page nowhere', () => {
    const policy = contentSecurityPolicy('n0nce');
    const directives = new Map(
      policy.split('; ').map((directive) => {
        const [name, ...values] = directive.split(' ');
        return [name, values.join(' ')] as const;
      })
    );
    expect(directives.get('default-src')).toBe("'none'");
    expect(directives.get('script-src')).toBe("'self' 'nonce-n0nce'");
    expect(directives.get('style-src')).toBe("'self'");
    expect(directives.get('frame-ancestors')).toBe("'none'");
    expect(directives.get('object-src')).toBe("'none'");
    expect(directives.get('base-uri')).toBe("'none'");
    expect(directives.get('form-action')).toBe("'self'");
    expect(policy).not.toMatch(/unsafe-|strict-dynamic|\*|https?:|data:|blob:/);
    expect(securityHeaders('n0nce')).toEqual({
      'content-security-policy': policy,
      'cross-origin-opener-policy': 'same-origin',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
    });
  });

  it('carry a new nonce on each answer', async () => {
    const handler = createConsoleHandler({
      assets: (_request, next) => next(),
      render: () => new Response('<p>page</p>'),
      log: () => undefined,
    });
    const nonces = new Set<string>();
    for (let i = 0; i < 5; i += 1) {
      const policy = (
        await handler(new Request('https://account.example/signed-out'))
      ).headers.get('content-security-policy');
      const nonce = /'nonce-([^']+)'/.exec(policy ?? '')?.[1];
      expect(nonce).toMatch(/^[A-Za-z0-9+/]{22}==$/);
      nonces.add(nonce ?? '');
    }
    expect(nonces.size).toBe(5);
    expect(newNonce()).not.toBe(newNonce());
  });

  it('are set on a redirect, whose headers cannot change, by a copy of it', async () => {
    const handler = createConsoleHandler({
      assets: (_request, next) => next(),
      render: () =>
        Response.redirect('https://account.example/signed-out', 307),
      log: () => undefined,
      newNonce: () => NONCE,
    });
    const response = await handler(new Request('https://account.example/'));
    expect(response.status).toBe(307);
    expect(response.headers.get('location')).toBe(
      'https://account.example/signed-out'
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
    for (const name of SECURITY_HEADERS) {
      expect(response.headers.get(name)).toBe(securityHeaders(NONCE)[name]);
    }
  });

  it('replace any the renderer or the asset server set', async () => {
    const handler = createConsoleHandler({
      assets: () =>
        new Response('body{}', {
          headers: {
            'content-security-policy': 'script-src *',
            'referrer-policy': 'unsafe-url',
          },
        }),
      render: () =>
        new Response('<p>page</p>', {
          headers: { 'x-content-type-options': 'no' },
        }),
      log: () => undefined,
      newNonce: () => NONCE,
    });
    const asset = await handler(
      new Request('https://account.example/assets/app-abcdefgh.css')
    );
    const page = await handler(
      new Request('https://account.example/signed-out')
    );
    for (const response of [asset, page]) {
      for (const name of SECURITY_HEADERS) {
        expect(response.headers.get(name)).toBe(securityHeaders(NONCE)[name]);
      }
    }
  });
});

describe('Strict-Transport-Security (#1855)', () => {
  const CLIENT_KEY = { kty: 'EC', crv: 'P-256', d: 'd', alg: 'ES256' };
  const ORIGIN = 'https://account.example';

  /** The header on each kind of answer of a console deployed with `changes`. */
  async function sent(
    changes: Partial<RawConsoleSettings> = {}
  ): Promise<Record<string, string | null>> {
    const settings = readConsoleSettings(
      {
        sessionSecret: 's'.repeat(MIN_SESSION_SECRET_LENGTH),
        issuer: 'https://id.example',
        clientId: undefined,
        clientKeyFile: '/run/secrets/client-key.json',
        publicUrl: ORIGIN,
        hstsEnabled: undefined,
        hstsMaxAge: undefined,
        ...changes,
      },
      () => JSON.stringify(CLIENT_KEY)
    );
    if (settings === undefined) throw new Error('sign-in is not set up');
    const log = () => undefined;
    const handler = createConsoleHandler({
      assets: () => new Response('body{}'),
      render: (request) => {
        const { pathname } = new URL(request.url);
        if (pathname === '/broken') throw new Error('no page');
        return pathname === '/'
          ? Response.redirect(`${ORIGIN}/signed-out`, 307)
          : new Response('<p>page</p>');
      },
      auth: createConsoleAuth({ settings, log }),
      log,
    });
    const requests: ReadonlyArray<[string, number, string, RequestInit?]> = [
      ['a page', 200, '/signed-out'],
      ['a redirect', 307, '/'],
      ['a refusal', 405, '/signed-out', { method: 'POST' }],
      ['a missing page', 404, '/_serverFn/abc'],
      ['a failure', 500, '/broken'],
      ['a static file', 200, '/assets/app-abcdefgh.css'],
    ];
    const headers: Record<string, string | null> = {};
    for (const [what, status, path, init] of requests) {
      const response = await handler(new Request(`${ORIGIN}${path}`, init));
      expect(response.status, what).toBe(status);
      headers[what] = response.headers.get('strict-transport-security');
    }
    return headers;
  }

  const onEvery = (value: string | null) => ({
    'a page': value,
    'a redirect': value,
    'a refusal': value,
    'a missing page': value,
    'a failure': value,
    'a static file': value,
  });

  it('is on every answer when the public URL is https, for its own host alone', async () => {
    expect(await sent()).toEqual(onEvery('max-age=31536000'));
    expect(await sent({ hstsMaxAge: '300' })).toEqual(onEvery('max-age=300'));
    // Browsers then forget the rule.
    expect(await sent({ hstsMaxAge: '0' })).toEqual(onEvery('max-age=0'));
  });

  it.each(['http://localhost', 'http://127.0.0.1', 'https://localhost'])(
    'is on no answer when the public URL is %s',
    async (publicUrl) => {
      expect(await sent({ publicUrl })).toEqual(onEvery(null));
    }
  );

  it('is on no answer when the operator turns it off', async () => {
    expect(await sent({ hstsEnabled: 'false' })).toEqual(onEvery(null));
  });

  it('is on no answer when the console has no public URL yet', async () => {
    const response = await createTestApp().fetch('/signed-out');
    expect(response.headers.has('strict-transport-security')).toBe(false);
  });
});

describe('the address a new sign-in comes back to', () => {
  /** A query past the limit of an address. */
  const LONG = 'x'.repeat(600);

  it('is the posted address, with its query, when it is a path of the console', () => {
    for (const address of [
      '/',
      '/security/recovery-codes',
      '/security?tab=password&note=%C3%A9',
    ]) {
      expect(returnPathOf(address)).toBe(address);
    }
  });

  it('is the path alone when the query is too long, or has a character no address has', () => {
    for (const query of [
      `?q=${LONG}`,
      `#${LONG}`,
      '?q=é',
      '?q=a b',
      '?q=\n',
      '?q=\u0000',
      '?q=\\',
      `?q=//host/${LONG}`,
      '?q=1?é#é',
    ]) {
      expect(returnPathOf(`/security/recovery-codes${query}`), query).toBe(
        '/security/recovery-codes'
      );
    }
  });

  it('is the overview for a value that is no path of the console', () => {
    for (const value of [
      '//host',
      '//host/security/recovery-codes',
      `//host?q=${LONG}`,
      'https://host/security/recovery-codes',
      `https://host/security/recovery-codes?q=${LONG}`,
      '/\\host',
      `/\\host?q=${LONG}`,
      '/security\\recovery-codes',
      '/security\\recovery-codes?q=é',
      '/\t/host',
      '/\n/host?q=é',
      '/sécurité',
      `/${LONG}`,
      `/${LONG}?q=1`,
      'security/recovery-codes',
      '?q=é',
      '',
      undefined,
      null,
      42,
      ['/security'],
    ]) {
      expect(returnPathOf(value), String(value)).toBe('/');
    }
  });

  it('passes the check of the sign-in that starts with it, with the kept action named', async () => {
    const { browser } = await createSignedInApp();
    // As long as an address may be, of what grows most when it is percent-encoded again.
    for (const address of [
      `/${'"'.repeat(511)}`,
      `/?${'"'.repeat(510)}`,
      `/?${'"&'.repeat(255)}`,
      `/?${'%FF'.repeat(170)}`,
    ]) {
      const returnTo = returnPathOf(address);
      expect(returnTo).toBe(address);
      const back = resumePath(returnTo, 'A'.repeat(22));
      const start = await browser.fetch(
        `/auth/login?returnTo=${encodeURIComponent(back)}`
      );
      expect(start.headers.get('location'), address).toMatch(
        new RegExp(`^${TEST_ISSUER}/`)
      );
    }
  });
});

describe('the request rules', () => {
  it('refuse a body declared larger than 1 MiB with 413, before the page', async () => {
    const render = vi.fn(() => new Response('<p>page</p>'));
    const handler = createConsoleHandler({
      assets: (_request, next) => next(),
      render,
      log: () => undefined,
    });
    for (const method of ['POST', 'GET']) {
      const response = await handler(
        new Request('https://account.example/signed-out', {
          method,
          headers: { 'content-length': String(MAX_REQUEST_BODY_BYTES + 1) },
        })
      );
      expect(response.status, method).toBe(413);
      expect(response.headers.get('connection')).toBe('close');
    }
    expect(render).not.toHaveBeenCalled();
  });

  it('answer GET and HEAD only', async () => {
    const app = createTestApp();
    for (const method of ['POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH']) {
      const response = await app.fetch('/signed-out', { method });
      expect(response.status, method).toBe(405);
      expect(response.headers.get('allow')).toBe('GET, HEAD');
    }
    expect((await app.fetch('/signed-out', { method: 'HEAD' })).status).toBe(
      200
    );
  });

  it('answer the health route, without storing it', async () => {
    const response = await createTestApp().fetch('/health');
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  it('answer a missing asset with a 404 page that no cache keeps', async () => {
    const response = await createTestApp().fetch(
      '/assets/missing-abcdefgh.css'
    );
    expect(response.status).toBe(404);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(await response.text()).toContain(TRACE_ID);
  });

  it('hand /assets/ to the asset server, and pages to the renderer, no-store', async () => {
    const assets = vi.fn(
      () => new Response('body{}', { headers: { 'cache-control': 'x' } })
    );
    const render = vi.fn(
      () => new Response('<p>page</p>', { headers: { 'cache-control': 'y' } })
    );
    const handler = createConsoleHandler({
      assets,
      render,
      log: () => undefined,
    });

    const asset = await handler(
      new Request('https://account.example/assets/app-abcdefgh.css')
    );
    expect(asset.headers.get('cache-control')).toBe('x');
    expect(assets).toHaveBeenCalledOnce();
    expect(render).not.toHaveBeenCalled();

    const page = await handler(
      new Request('https://account.example/signed-out')
    );
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(render).toHaveBeenCalledOnce();
  });

  it('keep Start’s server-function endpoint out of reach', async () => {
    const render = vi.fn(() => new Response('<p>page</p>'));
    const handler = createConsoleHandler({
      assets: (_request, next) => next(),
      render,
      log: () => undefined,
    });
    for (const path of [
      '/_serverFn',
      '/_serverFn/',
      '/_serverFn/abc',
      // Start decodes a path before it routes it: each of these reaches its
      // server-function endpoint unless the handler refuses it first.
      '/%5FserverFn/abc',
      '/%5fserverFn/abc',
      '/_server%46n/abc',
      '/%5F%73%65%72%76%65%72%46%6E/abc',
      '/_serverFn%2Fabc',
      '/%5FserverFn%2F..%2F..%2Fsigned-out',
      // Decoded, these are no path of the console: a tab, a line feed or a
      // carriage return dropped leaves `//`, which names a host.
      '/%09/',
      '/%0A/',
      '/%0D%0A/evil.example',
      '/%09/evil.example/signed-out',
    ]) {
      const response = await handler(
        new Request(`https://account.example${path}`)
      );
      expect(response.status, path).toBe(404);
      expect(response.headers.get('cache-control')).toBe('no-store');
    }
    expect(render).not.toHaveBeenCalled();
  });

  it('leave every other path, encoded or not, to the renderer', () => {
    for (const path of [
      '/',
      '/signed-out',
      '/%73igned-out',
      '/serverFn',
      '/x/_serverFn',
      '/%255FserverFn/abc',
      '/%5CserverFn',
      '/%E0%A4%A',
    ]) {
      expect(reachesServerFunctions(path), path).toBe(false);
    }
  });

  it('answer a rule that throws with a 500 error page that carries the headers', async () => {
    const logged: unknown[][] = [];
    const handler = createConsoleHandler({
      assets: () => {
        throw new Error('the asset server failed');
      },
      render: () => new Response('<p>page</p>'),
      log: (...line) => logged.push(line),
      newTraceId: () => TRACE_ID,
      newNonce: () => NONCE,
    });
    const response = await handler(
      new Request('https://account.example/assets/app-abcdefgh.css')
    );
    expect(response.status).toBe(500);
    expect(response.headers.get('cache-control')).toBe('no-store');
    for (const name of SECURITY_HEADERS) {
      expect(response.headers.get(name)).toBe(securityHeaders(NONCE)[name]);
    }
    expect(await response.text()).toContain(TRACE_ID);
    expect(logged).toEqual([
      [
        'error',
        'a request failed',
        { traceId: TRACE_ID, error: 'Error: the asset server failed' },
      ],
    ]);
  });

  it('answer a renderer that throws with a 500 error page and a log line', async () => {
    const logged: unknown[][] = [];
    const handler = createConsoleHandler({
      assets: (_request, next) => next(),
      render: () => Promise.reject(new Error('the renderer failed')),
      log: (...line) => logged.push(line),
      newTraceId: () => TRACE_ID,
    });
    const response = await handler(
      new Request('https://account.example/signed-out?q=secret')
    );
    expect(response.status).toBe(500);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(await response.text()).toContain(TRACE_ID);
    expect(logged).toEqual([
      [
        'error',
        'a page failed to render',
        {
          traceId: TRACE_ID,
          path: '/signed-out',
          error: 'Error: the renderer failed',
        },
      ],
    ]);
  });

  it('log a page the renderer answers with a server error', async () => {
    const logged: unknown[][] = [];
    const handler = createConsoleHandler({
      assets: (_request, next) => next(),
      render: () => new Response('failed', { status: 500 }),
      log: (...line) => logged.push(line),
      newTraceId: () => TRACE_ID,
    });
    expect(
      (await handler(new Request('https://account.example/x'))).status
    ).toBe(500);
    expect(logged).toEqual([
      [
        'error',
        'a page failed to render',
        { traceId: TRACE_ID, path: '/x', status: 500 },
      ],
    ]);
  });
});
