import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  API_ORIGIN,
  createTestApp,
  INTERACTION_ID,
  json,
  TRACE_ID,
} from '../testing/render';
import { qauthCookieNames } from './cookies';
import { createCeremonyHandler, MAX_REQUEST_BODY_BYTES } from './handler';

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;

const aStep = () =>
  json(200, {
    step: 'urn:qauth:ia:identifier:v1-rc.0',
    alternatives: [],
    params: {},
    csrf: 'csrf-value',
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
  });

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('a request that carries a QAuth cookie', () => {
  it('gets a 400 error page with the trace id and none of the page', async () => {
    const app = createTestApp(aStep);
    const response = await app.fetch(START_PAGE, {
      headers: { cookie: 'theme=dark; __Host-qauth_session=session-secret' },
    });

    expect(response.status).toBe(400);
    expect(response.headers.get('content-type')).toBe(
      'text/html; charset=utf-8'
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain('Sign-in is not available');
    expect(html).toContain(TRACE_ID);
    // None of the start page: the step was never read, nothing of it shown.
    expect(app.apiCalls).toHaveLength(0);
    expect(html).not.toContain('data-step');
    expect(html).not.toContain('session-secret');
  });

  it('is logged with the cookie name, never its value', async () => {
    const app = createTestApp(aStep);
    await app.fetch(`${START_PAGE}?q=1`, {
      headers: { cookie: '__Host-qauth_session=session-secret' },
    });

    expect(app.logged).toHaveLength(1);
    const [line] = app.logged;
    expect(line?.level).toBe('warn');
    expect(line?.fields).toMatchObject({
      traceId: TRACE_ID,
      cookies: '__Host-qauth_session',
      method: 'GET',
      route: '/ui/interaction/{id}',
    });
    expect(JSON.stringify(line)).not.toContain('session-secret');
    expect(JSON.stringify(line)).not.toContain(INTERACTION_ID);
  });

  it('is refused on every path, and in any spelling of the prefix', async () => {
    const app = createTestApp(aStep);
    for (const [path, cookie] of [
      ['/ui/error', '__Host-qauth_flow=x'],
      ['/ui/assets/app-abcdefgh.css', '__Host-qauth_flow=x'],
      ['/ui/nowhere', '__host-QAUTH_later=x'],
      [START_PAGE, 'a=1;__HOST-qauth_session'],
    ] as const) {
      const response = await app.fetch(path, { headers: { cookie } });
      expect(response.status, `${path} with ${cookie}`).toBe(400);
    }
  });

  it('passes when the cookies are not QAuth’s', async () => {
    const app = createTestApp(aStep);
    const response = await app.fetch(START_PAGE, {
      headers: { cookie: 'theme=dark; qauth_session=x; __Host-other=y' },
    });
    expect(response.status).toBe(200);
  });
});

describe('qauthCookieNames', () => {
  it('names the QAuth cookies of a Cookie header, and nothing of their values', () => {
    expect(qauthCookieNames(undefined)).toEqual([]);
    expect(qauthCookieNames('')).toEqual([]);
    expect(qauthCookieNames('a=__Host-qauth_session')).toEqual([]);
    expect(
      qauthCookieNames(' __Host-qauth_session=a ;b=c; __Host-qauth_flow=d')
    ).toEqual(['__Host-qauth_session', '__Host-qauth_flow']);
  });
});

describe('the request rules', () => {
  it('refuses a body declared larger than 1 MiB with 413, before the page', async () => {
    const app = createTestApp(aStep);
    const response = await app.fetch(START_PAGE, {
      method: 'POST',
      headers: { 'content-length': String(MAX_REQUEST_BODY_BYTES + 1) },
    });
    expect(response.status).toBe(413);
    expect(response.headers.get('connection')).toBe('close');
    expect(app.apiCalls).toHaveLength(0);
  });

  it('answers GET and HEAD only', async () => {
    const app = createTestApp(aStep);
    for (const method of ['POST', 'PUT', 'DELETE', 'OPTIONS', 'PATCH']) {
      const response = await app.fetch(START_PAGE, { method });
      expect(response.status, method).toBe(405);
      expect(response.headers.get('allow')).toBe('GET, HEAD');
    }
    expect(app.apiCalls).toHaveLength(0);
    expect((await app.fetch(START_PAGE, { method: 'HEAD' })).status).toBe(200);
  });

  it('answers the health route outside /ui/, without storing it', async () => {
    const app = createTestApp();
    const response = await app.fetch('/health');
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  it('serves nothing outside /ui/', async () => {
    const app = createTestApp();
    for (const path of [
      '/',
      '/ui',
      '/interaction/x',
      '/uix/interaction/x',
      '/assets/a.css',
    ]) {
      expect((await app.fetch(path)).status, path).toBe(404);
    }
  });

  it('answers a missing asset with a 404 page that no cache keeps', async () => {
    const app = createTestApp();
    const response = await app.fetch('/ui/assets/missing-abcdefgh.css');
    expect(response.status).toBe(404);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.headers.get('cache-control')).not.toContain('immutable');
  });

  it('hands /ui/assets/ to the asset server, and pages to the renderer', async () => {
    const assets = vi.fn(
      () => new Response('body{}', { headers: { 'cache-control': 'x' } })
    );
    const render = vi.fn(() => new Response('<p>page</p>'));
    const handler = createCeremonyHandler({
      assets,
      render,
      log: () => undefined,
    });

    const asset = await handler(
      new Request('https://realm.example/ui/assets/app-abcdefgh.css')
    );
    expect(asset.headers.get('cache-control')).toBe('x');
    expect(assets).toHaveBeenCalledOnce();
    expect(render).not.toHaveBeenCalled();

    const page = await handler(new Request('https://realm.example/ui/error'));
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(render).toHaveBeenCalledOnce();
  });

  it('answers a renderer that throws with a 500 error page and a log line', async () => {
    const logged: unknown[][] = [];
    const handler = createCeremonyHandler({
      assets: (_request, next) => next(),
      render: () => Promise.reject(new Error('the renderer failed')),
      log: (...line) => logged.push(line),
      newTraceId: () => TRACE_ID,
    });
    const response = await handler(
      new Request(`https://realm.example${START_PAGE}?q=1`)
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
          route: '/ui/interaction/{id}',
          error: 'Error: the renderer failed',
        },
      ],
    ]);
  });

  it('answers a brand stylesheet from its path, before the renderer', async () => {
    const render = vi.fn(() => new Response('<p>page</p>'));
    const handler = createCeremonyHandler({
      assets: (_request, next) => next(),
      render,
      log: () => undefined,
    });
    const css = await handler(
      new Request('https://realm.example/ui/brand/1d4ed8-default.css')
    );
    expect(css.status).toBe(200);
    expect(css.headers.get('content-type')).toBe('text/css; charset=utf-8');
    expect(css.headers.get('cache-control')).toBe('no-store');
    expect(await css.text()).toContain('--primary: #1d4ed8;');

    const head = await handler(
      new Request('https://realm.example/ui/brand/1d4ed8-default.css', {
        method: 'HEAD',
      })
    );
    expect(head.status).toBe(200);
    expect(await head.text()).toBe('');
    expect(render).not.toHaveBeenCalled();

    // A path under /ui/brand/ that is not a stylesheet's is a page, and the renderer's.
    await handler(new Request('https://realm.example/ui/brand/logo.svg'));
    expect(render).toHaveBeenCalledOnce();
  });

  it('answers a page to a navigation only, so another site cannot spend the step reads', async () => {
    const render = vi.fn(() => new Response('<p>page</p>'));
    const handler = createCeremonyHandler({
      assets: (_request, next) => next(),
      render,
      log: () => undefined,
    });
    const page = (dest?: string) =>
      handler(
        new Request(`https://realm.example${START_PAGE}`, {
          headers: dest === undefined ? {} : { 'sec-fetch-dest': dest },
        })
      );
    for (const dest of [
      'image',
      'iframe',
      'frame',
      'empty',
      'script',
      'style',
      'object',
    ]) {
      const refused = await page(dest);
      expect(refused.status, dest).toBe(400);
      expect(refused.headers.get('cache-control')).toBe('no-store');
    }
    expect(render).not.toHaveBeenCalled();

    expect((await page('document')).status).toBe(200);
    expect((await page()).status).toBe(200);
    expect(render).toHaveBeenCalledTimes(2);

    // The brand stylesheet is a style, and answered before the rule.
    const css = await handler(
      new Request('https://realm.example/ui/brand/1d4ed8-default.css', {
        headers: { 'sec-fetch-dest': 'style' },
      })
    );
    expect(css.status).toBe(200);
  });

  it('answers the hosted challenge’s frame to a frame’s load, with no step read (#1021)', async () => {
    const render = vi.fn(() => new Response('<p>page</p>'));
    const handler = createCeremonyHandler({
      assets: (_request, next) => next(),
      render,
      log: () => undefined,
      challengeFrameScript: '/ui/assets/challenge-frame-Fr4m3abc.js',
    });
    const frame = (dest?: string, path = '/ui/challenge/', method = 'GET') =>
      handler(
        new Request(`https://challenge.example${path}`, {
          method,
          headers: dest === undefined ? {} : { 'sec-fetch-dest': dest },
        })
      );

    for (const dest of ['iframe', undefined]) {
      const response = await frame(dest);
      expect(response.status, dest).toBe(200);
      expect(response.headers.get('content-type')).toBe(
        'text/html; charset=utf-8'
      );
      expect(response.headers.get('cache-control')).toBe('no-store');
      const html = await response.text();
      expect(html).toContain(
        '<script src="/ui/assets/challenge-frame-Fr4m3abc.js" defer></script>'
      );
      expect(html).toContain('<div data-challenge-widget></div>');
      expect(html).toContain('<html lang="en">');
    }
    expect(await (await frame('iframe', '/ui/challenge/', 'HEAD')).text()).toBe(
      ''
    );
    // A top-level navigation, an image, a fetch: not a frame.
    for (const dest of ['document', 'image', 'empty', 'script']) {
      expect((await frame(dest)).status, dest).toBe(400);
    }
    expect(render).not.toHaveBeenCalled();

    // Any other path is a page, and a frame's load of it is refused as before.
    expect((await frame('iframe', '/ui/challenge')).status).toBe(400);
    expect((await frame('document', '/ui/challenge/x')).status).toBe(200);
    expect(render).toHaveBeenCalledOnce();
  });

  it('has no challenge frame without its script', async () => {
    const render = vi.fn(() => new Response('<p>page</p>'));
    const handler = createCeremonyHandler({
      assets: (_request, next) => next(),
      render,
      log: () => undefined,
    });
    const response = await handler(
      new Request('https://realm.example/ui/challenge/', {
        headers: { 'sec-fetch-dest': 'iframe' },
      })
    );
    expect(response.status).toBe(400);
    expect(render).not.toHaveBeenCalled();
  });

  it('keeps Start’s server-function endpoint out of reach', async () => {
    const render = vi.fn(() => new Response('<p>page</p>'));
    const handler = createCeremonyHandler({
      assets: (_request, next) => next(),
      render,
      log: () => undefined,
    });
    for (const path of [
      '/ui/_serverFn',
      '/ui/_serverFn/',
      '/ui/_serverFn/abc',
    ]) {
      const response = await handler(
        new Request(`https://realm.example${path}`)
      );
      expect(response.status, path).toBe(404);
      expect(response.headers.get('cache-control')).toBe('no-store');
    }
    expect(render).not.toHaveBeenCalled();
  });

  it('gives each request its own trace id', async () => {
    const seen = new Set<string>();
    const handler = createCeremonyHandler({
      assets: (_request, next) => next(),
      render: () => new Response(''),
      log: () => undefined,
    });
    for (let i = 0; i < 3; i += 1) {
      const html = await (
        await handler(
          new Request('https://realm.example/ui/assets/missing-abcdefgh.css')
        )
      ).text();
      const traceId =
        /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/.exec(
          html
        )?.[0];
      expect(traceId).toBeDefined();
      seen.add(traceId ?? '');
    }
    expect(seen.size).toBe(3);
  });

  it('reads the step from the Interaction API it is given', async () => {
    const app = createTestApp(aStep);
    await app.fetch(START_PAGE);
    expect(app.apiCalls.map((request) => request.url)).toEqual([
      `${API_ORIGIN}/interaction/v1-rc.0/${INTERACTION_ID}`,
    ]);
  });
});
