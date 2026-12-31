import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { serve } from 'srvx';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { createPortalHandler, MAX_REQUEST_BODY_BYTES } from './handler';
import { contentSecurityPolicy } from './headers';
import { answerNonce } from './request-nonce';
import { type RawPortalSettings, readPortalSettings } from './settings';

/**
 * The portal's handler behind srvx, as `node-entry.ts` serves it, over a
 * client build of two files: every answer carries the portal's own headers,
 * whatever made it.
 */
const NONCE = 'cG9ydGFsLXRlc3Qtbm9uY2U=';
const REALM = 'https://id.example.com';
const SCRIPT = `console.log(1);\n${'void 0;\n'.repeat(4000)}`;

let dir: string;
let server: ReturnType<typeof serve>;
let origin: string;
const log = vi.fn<(message: string, error: unknown) => void>();

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'portal-public-'));
  mkdirSync(join(dir, 'assets'));
  writeFileSync(join(dir, 'assets', 'index-T3sTHa5h.js'), SCRIPT);
  writeFileSync(
    join(dir, 'favicon.svg'),
    '<svg xmlns="http://www.w3.org/2000/svg"/>'
  );
  server = serve({
    port: 0,
    hostname: '127.0.0.1',
    silent: true,
    gracefulShutdown: false,
    fetch: createPortalHandler({
      publicDir: dir,
      formTargets: [REALM],
      hstsMaxAge: 31_536_000,
      newNonce: () => NONCE,
      log,
      render: (request) => {
        const { pathname } = new URL(request.url);
        if (pathname === '/broken') throw new Error('a secret cause');
        if (pathname === '/moved')
          return Response.redirect('https://id.example.com/start', 303);
        if (pathname === '/missing')
          return new Response('Not Found', { status: 404 });
        return new Response(`<p>${String(answerNonce())}</p>`, {
          headers: { 'content-type': 'text/html' },
        });
      },
    }),
  });
  await server.ready();
  const address = server.node?.server?.address() as
    | AddressInfo
    | null
    | undefined;
  if (!address) throw new Error('the server is not listening');
  origin = `http://127.0.0.1:${String(address.port)}`;
});

afterAll(async () => {
  await server.close(true);
  rmSync(dir, { recursive: true, force: true });
});

const get = (path: string, init: RequestInit = {}) =>
  fetch(`${origin}${path}`, { redirect: 'manual', ...init });

describe('every answer of the portal', () => {
  it.for([
    ['a page', '/login', 200],
    ['a redirect whose headers cannot change', '/moved', 303],
    ['a page that is not there', '/missing', 404],
    ['a page that failed', '/broken', 500],
    ['a hashed file', '/assets/index-T3sTHa5h.js', 200],
    ['another file of the build', '/favicon.svg', 200],
    ['a file that is not there', '/assets/none.js', 200],
  ] as const)('%s carries the security headers', async ([, path, status]) => {
    const response = await get(path);

    expect(response.status).toBe(status);
    expect(response.headers.get('content-security-policy')).toBe(
      contentSecurityPolicy(NONCE, [REALM])
    );
    expect(response.headers.get('x-frame-options')).toBe('DENY');
    expect(response.headers.get('x-content-type-options')).toBe('nosniff');
    expect(response.headers.get('referrer-policy')).toBe('same-origin');
    expect(response.headers.get('cross-origin-opener-policy')).toBe(
      'same-origin'
    );
    expect(response.headers.get('strict-transport-security')).toBe(
      'max-age=31536000'
    );
    await response.arrayBuffer();
  });

  it('refuses a body declared over the limit, with the same headers', async () => {
    const response = await get('/_serverFn/x', {
      method: 'POST',
      body: 'x'.repeat(MAX_REQUEST_BODY_BYTES + 1),
    });

    expect(response.status).toBe(413);
    expect(response.headers.get('content-security-policy')).toContain(
      "frame-ancestors 'none'"
    );
    expect(response.headers.get('strict-transport-security')).toBe(
      'max-age=31536000'
    );
  });

  it('gives the page the nonce its policy names', async () => {
    expect(await (await get('/login')).text()).toBe(`<p>${NONCE}</p>`);
  });

  it('sends a hashed file whole, kept for good', async () => {
    const response = await get('/assets/index-T3sTHa5h.js');

    expect(response.headers.get('cache-control')).toBe(
      'max-age=31536000, immutable'
    );
    expect(await response.text()).toBe(SCRIPT);
  });

  it('keeps the cause of a failure in the log', async () => {
    log.mockClear();

    expect(await (await get('/broken')).text()).not.toContain('secret');
    expect(log).toHaveBeenCalledWith('a request failed', expect.any(Error));
  });
});

describe('Strict-Transport-Security (#1855)', () => {
  /** The header on each kind of answer of a portal deployed with `changes`. */
  async function sent(
    changes: Partial<RawPortalSettings>
  ): Promise<(string | null)[]> {
    const settings = readPortalSettings(
      {
        issuer: REALM,
        clientId: undefined,
        clientKeyFile: '/run/secrets/client-key.json',
        publicUrl: 'https://portal.example.com',
        hstsEnabled: undefined,
        hstsMaxAge: undefined,
        ...changes,
      },
      () => JSON.stringify({ kty: 'EC', crv: 'P-256', d: 'd', alg: 'ES256' })
    );
    const handler = createPortalHandler({
      publicDir: dir,
      hstsMaxAge: settings?.hstsMaxAge,
      log,
      render: (request) => {
        const { pathname } = new URL(request.url);
        if (pathname === '/broken') throw new Error('no page');
        return pathname === '/moved'
          ? Response.redirect('https://id.example.com/start', 303)
          : new Response('<p>page</p>');
      },
    });
    const headers: (string | null)[] = [];
    for (const [status, path, init] of [
      [200, '/login'],
      [303, '/moved'],
      [500, '/broken'],
      [200, '/assets/index-T3sTHa5h.js'],
      [200, '/favicon.svg'],
      [
        413,
        '/_serverFn/x',
        {
          method: 'POST',
          headers: { 'content-length': String(MAX_REQUEST_BODY_BYTES + 1) },
        },
      ],
    ] as const satisfies readonly (readonly [number, string, RequestInit?])[]) {
      const response = await handler(
        new Request(`https://portal.example.com${path}`, init)
      );
      expect(response.status, path).toBe(status);
      headers.push(response.headers.get('strict-transport-security'));
      await response.arrayBuffer();
    }
    return headers;
  }

  const onEvery = (value: string | null) => Array<typeof value>(6).fill(value);

  it('is on every answer when the public URL is https, for its own host alone', async () => {
    expect(await sent({})).toEqual(onEvery('max-age=31536000'));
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

  it('is on no answer when the portal has no public URL yet', async () => {
    expect(
      await sent({
        issuer: undefined,
        clientKeyFile: undefined,
        publicUrl: undefined,
      })
    ).toEqual(onEvery(null));
  });
});

describe('the policy', () => {
  it('lets no page frame the portal and runs no script without the nonce', () => {
    const policy = contentSecurityPolicy(NONCE);

    expect(policy).toContain("frame-ancestors 'none'");
    expect(policy).toContain(`script-src 'self' 'nonce-${NONCE}'`);
    expect(policy).toContain("form-action 'self';");
    expect(policy).not.toContain('unsafe');
  });

  it('has no nonce outside a request', () => {
    expect(answerNonce()).toBeUndefined();
  });
});
