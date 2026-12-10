import { afterEach, describe, expect, it, vi } from 'vitest';

import { ERROR_TEXTS } from '../components/console-error';
import { securityHeaders } from '../server/headers';
import { readPage } from '../testing/page-code';
import { CONSOLE_ORIGIN, createTestApp, NONCE, TRACE_ID } from '../testing/render';
import { OVERVIEW_HEADING } from './_signed-in/index';
import { SIGNED_OUT_HEADING } from './signed-out';

// Vitest builds no stylesheet and reads a CSS import as an empty string, so
// the pages get the URL the build gives it: a file under /assets/ named by a
// hash of its content.
vi.mock('../styles/stylesheet', () => ({ STYLESHEET_URL: '/assets/app-T3sTHa5h.css' }));

// Whether the test's browser has a session. The console has none to give yet
// (src/session.ts); a test sets this only to show what the guard keeps shut.
const session = vi.hoisted(() => ({ signedIn: false, fails: false }));
vi.mock('../session', () => ({
  hasSession: () => {
    if (session.fails) throw new Error('the session store is down: SECRET-DETAIL');
    return session.signedIn;
  },
}));

afterEach(() => {
  session.signedIn = false;
  session.fails = false;
});

describe('the signed-out page', () => {
  it('says sign-in is not set up, with nothing to navigate', async () => {
    const response = await createTestApp().fetch('/signed-out');
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toMatch(/^text\/html; charset=utf-8$/i);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html.startsWith('<!DOCTYPE html><html lang="en">')).toBe(true);
    expect(html).toContain('<title>Signed out · Admin console</title>');
    expect(html).toContain(SIGNED_OUT_HEADING);
    expect(html).toContain('data-layout="desktop-first"');
    expect(html).toContain('<main id="main-content"');
    expect(html).not.toContain('<nav');
  });
});

describe('a protected route', () => {
  it('sends a browser with no session to the signed-out page, and renders nothing of its own', async () => {
    const response = await createTestApp().fetch('/');
    expect(response.status).toBe(307);
    expect(response.headers.get('location')).toBe('/signed-out');
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(response.headers.get('content-security-policy')).toBe(
      securityHeaders(NONCE)['content-security-policy']
    );
    expect(await response.text()).not.toContain(OVERVIEW_HEADING);
  });

  it('leads nowhere a query names', async () => {
    const app = createTestApp();
    for (const query of [
      '?redirect=https%3A%2F%2Fattacker.example%2F',
      '?return_to=%2F%2Fattacker.example',
      '?to=%2Fnowhere',
    ]) {
      const response = await app.fetch(`/${query}`);
      expect(response.status, query).toBe(307);
      expect(response.headers.get('location'), query).toBe('/signed-out');
    }
  });

  it('opens once a session exists: the guard alone keeps it shut', async () => {
    session.signedIn = true;
    const response = await createTestApp().fetch('/');
    expect(response.status).toBe(200);
    expect(await response.text()).toContain(OVERVIEW_HEADING);
  });
});

describe('a route that fails', () => {
  it('gets the console’s error page in the document, and its cause stays in the log', async () => {
    session.fails = true;
    const app = createTestApp();
    const response = await app.fetch('/');
    expect(response.status).toBe(500);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain(ERROR_TEXTS.unavailable.title);
    expect(html).toContain(TRACE_ID);
    expect(html).not.toContain('SECRET-DETAIL');
    expect(html).not.toContain('session store');
    expect(html.match(/<html/g)).toHaveLength(1);
    const page = readPage(html);
    expect(page.inlineStyles).toEqual([]);
    for (const script of page.scripts) expect(script.nonce).toBe(NONCE);
    expect(app.logged).toContainEqual({
      level: 'error',
      message: 'a route failed',
      fields: { traceId: TRACE_ID, error: 'Error: the session store is down: SECRET-DETAIL' },
    });
  });
});

describe('a path no route matches', () => {
  it('gets a 404 page with the trace id', async () => {
    const response = await createTestApp().fetch('/somewhere/else');
    expect(response.status).toBe(404);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain(`<title>${ERROR_TEXTS['not-found'].title}</title>`);
    expect(html).toContain(TRACE_ID);
  });
});

describe('the server-rendered HTML', () => {
  for (const path of ['/signed-out', '/somewhere/else', '/assets/missing-abcdefgh.css']) {
    it(`of ${path} runs only scripts the answer's nonce allows, and loads nothing of another origin`, async () => {
      const response = await createTestApp().fetch(path);
      const policy = response.headers.get('content-security-policy') ?? '';
      expect(policy).toContain(`'nonce-${NONCE}'`);
      const page = readPage(await response.text());

      for (const script of page.scripts) {
        expect(script.nonce, script.snippet || script.src).toBe(NONCE);
        if (script.src !== undefined) expect(script.src).toMatch(/^\/assets\//);
      }
      expect(page.scriptAttributes).toEqual([]);
      expect(page.inlineStyles).toEqual([]);
      for (const url of page.urls) {
        expect(new URL(url, `${CONSOLE_ORIGIN}${path}`).origin, url).toBe(CONSOLE_ORIGIN);
      }
      expect(page.urls).toContain('/assets/app-T3sTHa5h.css');
    });
  }

  it('hydrates: the page writes the router’s state in inline scripts, each with the nonce', async () => {
    const page = readPage(await (await createTestApp().fetch('/signed-out')).text());
    const inline = page.scripts.filter((script) => script.src === undefined);
    expect(inline.length).toBeGreaterThan(0);
    expect(page.metaNonce).toBe(NONCE);
  });
});
