import { afterEach, describe, expect, it, vi } from 'vitest';

import { otherOrigins, readPage } from '../testing/page-code';
import { createTestApp, INTERACTION_ID, json, REALM_ORIGIN } from '../testing/render';

// Vitest builds no stylesheet and reads a CSS import as an empty string, so
// the pages get the URL the build gives it: a file under /ui/assets/ named by
// a hash of its content.
vi.mock('../styles/stylesheet', () => ({ STYLESHEET_URL: '/ui/assets/app-T3sTHa5h.css' }));

/**
 * Every page the app renders, read as a browser reads it: none holds inline
 * script or style, which the proxy's policy refuses (`script-src 'self'`,
 * `style-src 'self'`, no nonce), and none loads or leads to anything of
 * another origin (ADR-019 Decision 5, ADR-020 §6).
 */
const STEP = {
  step: 'urn:qauth:ia:identifier:v1-rc.0',
  alternatives: [],
  params: {},
  csrf: 'csrf-value',
  brand: {},
  expiresAt: '2030-01-01T00:00:00Z',
};

const PAGES: ReadonlyArray<{
  readonly name: string;
  readonly path: string;
  readonly answer?: () => Response | Promise<Response>;
  readonly headers?: Record<string, string>;
}> = [
  {
    name: 'the start page',
    path: `/ui/interaction/${INTERACTION_ID}`,
    answer: () => json(200, STEP),
  },
  { name: 'an ended interaction', path: `/ui/interaction/${INTERACTION_ID}` },
  {
    name: 'a rate-limited read',
    path: `/ui/interaction/${INTERACTION_ID}`,
    answer: () => json(429, { code: 'rate_limited', trace_id: 't' }),
  },
  {
    name: 'an unreachable API',
    path: `/ui/interaction/${INTERACTION_ID}`,
    answer: () => Promise.reject(new TypeError('fetch failed')),
  },
  {
    name: 'the error page',
    path: '/ui/error?code=interaction_expired&trace_id=7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
  },
  { name: 'the not-found page', path: '/ui/not/a/page' },
  { name: 'a missing asset', path: '/ui/assets/missing-abcdefgh.css' },
  {
    name: 'a refused QAuth cookie',
    path: `/ui/interaction/${INTERACTION_ID}`,
    headers: { cookie: '__Host-qauth_session=x' },
  },
];

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('the server-rendered HTML', () => {
  for (const { name, path, answer, headers } of PAGES) {
    it(`of ${name} holds no inline code and nothing of another origin`, async () => {
      const app = createTestApp(answer);
      const response = await app.fetch(path, headers ? { headers } : undefined);
      expect(response.headers.get('content-type')).toBe('text/html; charset=utf-8');
      const page = readPage(await response.text());

      expect(page.scripts).toEqual([]);
      expect(page.styles).toEqual([]);
      expect(otherOrigins(page, `${REALM_ORIGIN}${path}`)).toEqual([]);
      // The stylesheet is the app's own hashed file, and no script is loaded:
      // the pages are rendered on the server only.
      expect(page.urls).toContainEqual({
        at: 'link[href]',
        url: expect.stringMatching(/^\/ui\/assets\/[^/]+\.css$/),
      });
      expect(page.urls.filter(({ at }) => at.startsWith('script'))).toEqual([]);
    });
  }
});

describe('the page reader', () => {
  it('finds inline code, wherever the parser puts it', () => {
    const page = readPage(
      '<!DOCTYPE html><html><head><style>a{}</style><script>x()</script>' +
        '<script type="application/json">{}</script></head>' +
        '<body><a href="javascript:x()" onclick="y()" style="color:red">a</a>' +
        '<template><script>t()</script></template></body></html><script>after()</script>'
    );
    expect(page.scripts.map(({ kind }) => kind).sort()).toEqual([
      'event-handler',
      'inline-script',
      'inline-script',
      'inline-script',
      'javascript-url',
    ]);
    expect(page.styles.map(({ kind }) => kind).sort()).toEqual([
      'style-attribute',
      'style-element',
    ]);
  });

  it('finds every URL that leads to another origin', () => {
    const pageUrl = 'https://realm.example/ui/error';
    const page = readPage(
      '<html><head><link rel="stylesheet" href="/ui/assets/a-12345678.css">' +
        '<link rel="preconnect" href="https://fonts.example">' +
        '<meta http-equiv="refresh" content="0; url=https://elsewhere.example/">' +
        '<script src="//cdn.example/x.js"></script></head>' +
        '<body><img srcset="/ui/assets/i-12345678.png 1x, https://img.example/i.png 2x">' +
        '<form action="https://forms.example/"></form><a href="relative">r</a>' +
        '<img src="data:image/png;base64,AA"></body></html>'
    );
    expect(otherOrigins(page, pageUrl).map(({ url }) => url)).toEqual([
      'https://fonts.example',
      'https://elsewhere.example/',
      '//cdn.example/x.js',
      'https://img.example/i.png',
      'https://forms.example/',
      'data:image/png;base64,AA',
    ]);
  });
});
