import { PSEUDO_LOCALE, translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { securityHeaders } from '../server/headers';
import { readPage } from '../testing/page-code';
import {
  CONSOLE_ORIGIN,
  createTestApp,
  NONCE,
  TRACE_ID,
} from '../testing/render';
import { createSignedInApp } from '../testing/signed-in';

// Vitest builds no stylesheet and reads a CSS import as an empty string, so
// the pages get the URL the build gives it: a file under /assets/ named by a
// hash of its content.
vi.mock('../styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));
// The same for the theme script, which Vitest serves from its source.
vi.mock('../theme/script', () => ({
  THEME_SCRIPT_URL: '/assets/theme-T3sTHa5h.js',
  THEME_STORAGE_KEY: 'qauth-ui-theme',
}));

/** The console's English, the one locale it ships. */
const en = translatorFor('en');

describe('the signed-out page', () => {
  it('says sign-in is not set up when the console has no sign-in settings, with nothing to navigate', async () => {
    const response = await createTestApp().fetch('/signed-out');
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toMatch(
      /^text\/html; charset=utf-8$/i
    );
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html.startsWith('<!DOCTYPE html><html lang="en" dir="ltr">')).toBe(
      true
    );
    expect(html).toContain('<title>Signed out · Account</title>');
    expect(html).toContain(en.t('account.signed-out.not-set-up.heading'));
    expect(html).toContain('Sign-in is not set up yet');
    expect(html).not.toContain('action="/auth/login"');
    expect(html).toContain('data-layout="phone-first"');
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
    expect(await response.text()).not.toContain(
      en.t('account.overview.heading')
    );
  });

  it('keeps the profile and its address page shut to a browser with no session (#690)', async () => {
    const app = createTestApp();
    for (const path of ['/profile', '/profile/address']) {
      const response = await app.fetch(path);
      expect(response.status, path).toBe(307);
      expect(response.headers.get('location'), path).toBe('/signed-out');
      expect(await response.text(), path).not.toContain(
        en.t('account.address.title')
      );
    }
  });

  it('keeps the account deletion page shut to a browser with no session (#692)', async () => {
    const response = await createTestApp().fetch('/security/delete-account');
    expect(response.status).toBe(307);
    expect(response.headers.get('location')).toBe('/signed-out');
    expect(await response.text()).not.toContain(en.t('account.deletion.title'));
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
    const { browser } = await createSignedInApp();
    await browser.signIn();
    const response = await browser.fetch('/');
    expect(response.status).toBe(200);
    expect(await response.text()).toContain(en.t('account.overview.heading'));
  });
});

describe('the realm’s own texts (#1599)', () => {
  const TEXTS = {
    EN: {
      'account.name': 'Example account',
      'account.overview.heading': 'Everything about <b>you</b>',
      'account.shell.sign-out': 'Leave {nowhere',
    },
    de: { 'account.shell.sign-out': 'Abmelden' },
  };

  it('are on a signed-in page in its locale, and in its title', async () => {
    const { app, browser, realm } = await createSignedInApp();
    realm.setTextOverrides(TEXTS);
    await browser.signIn();
    const html = await (await browser.fetch('/')).text();
    expect(html).toContain('Everything about you');
    expect(html).toMatch(/<title>[^<]*Example account<\/title>/);
    // One the page cannot format shows QAuth's own message, and another locale's is not shown.
    expect(html).toContain(`>${en.t('account.shell.sign-out')}</button>`);
    expect(html).not.toContain('Abmelden');
    // The page's script carries them on, under the page's nonce: hydration shows the same texts.
    for (const script of readPage(html).scripts)
      expect(script.nonce).toBe(NONCE);
    expect(app.logged).toEqual([]);
  });

  it('are not on the signed-out page, which has no token to ask with', async () => {
    const { browser, realm } = await createSignedInApp();
    realm.setTextOverrides(TEXTS);
    const html = await (await browser.fetch('/signed-out')).text();
    expect(html).toContain('<title>Signed out · Account</title>');
    expect(
      realm.requests.filter(({ url }) => url.includes('/text-overrides'))
    ).toEqual([]);
  });

  it('give way to QAuth’s when they cannot be read, which the log says', async () => {
    const { app, browser, realm } = await createSignedInApp();
    realm.setTextOverrides(TEXTS);
    await browser.signIn();
    realm.failAccountApi();
    const failed = await browser.fetch('/');
    expect(failed.status).toBe(200);
    expect(await failed.text()).toContain(en.t('account.overview.heading'));
    expect(app.logged).toContainEqual({
      level: 'warn',
      message:
        'the realm’s texts could not be read, so the page shows QAuth’s own',
      fields: {
        traceId: TRACE_ID,
        status: 503,
        upstreamTraceId: expect.any(String),
      },
    });
  });

  it('cannot end the page’s script', async () => {
    const { browser, realm } = await createSignedInApp();
    realm.setTextOverrides({
      en: { 'account.name': 'x</script><script>alert(1)</script>' },
    });
    await browser.signIn();
    const html = await (await browser.fetch('/')).text();
    expect(html).not.toContain('<script>alert(1)');
    for (const script of readPage(html).scripts)
      expect(script.nonce).toBe(NONCE);
  });
});

describe('a route that fails', () => {
  it('gets the console’s error page in the document, and its cause stays in the log', async () => {
    const { app, browser, store } = await createSignedInApp();
    await browser.signIn();
    (store as { get: unknown }).get = async () => {
      throw new Error('the session store is down: SECRET-DETAIL');
    };
    const response = await browser.fetch('/');
    expect(response.status).toBe(500);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain(en.t('account.error.unavailable.title'));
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
      fields: {
        traceId: TRACE_ID,
        error: 'SessionError: the session store failed',
      },
    });
  });
});

describe('a path no route matches', () => {
  it('gets a 404 page with the trace id', async () => {
    const response = await createTestApp().fetch('/somewhere/else');
    expect(response.status).toBe(404);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain(
      `<title>${en.t('account.error.not-found.title')}</title>`
    );
    expect(html).toContain(TRACE_ID);
  });
});

describe('the server-rendered HTML', () => {
  for (const path of [
    '/signed-out',
    '/somewhere/else',
    '/assets/missing-abcdefgh.css',
  ]) {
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
        expect(new URL(url, `${CONSOLE_ORIGIN}${path}`).origin, url).toBe(
          CONSOLE_ORIGIN
        );
      }
      expect(page.urls).toContain('/assets/app-T3sTHa5h.css');
    });
  }

  it('hydrates: the page writes the router’s state in inline scripts, each with the nonce', async () => {
    const page = readPage(
      await (await createTestApp().fetch('/signed-out')).text()
    );
    const inline = page.scripts.filter((script) => script.src === undefined);
    expect(inline.length).toBeGreaterThan(0);
    expect(page.metaNonce).toBe(NONCE);
  });
});

describe('the page’s language', () => {
  it('falls back to English for a language that is not installed, and says so in lang', async () => {
    const html = await (
      await createTestApp().fetch('/signed-out', {
        headers: { 'accept-language': 'de' },
      })
    ).text();
    expect(html.startsWith('<!DOCTYPE html><html lang="en" dir="ltr">')).toBe(
      true
    );
    expect(html).toContain('<title>Signed out · Account</title>');
  });

  it('is the first installed language of Accept-Language, in every text of the page', async () => {
    const app = createTestApp({ locales: ['en', PSEUDO_LOCALE] });
    const pseudo = translatorFor(PSEUDO_LOCALE);
    const headers = { 'accept-language': `de, ${PSEUDO_LOCALE};q=0.9` };
    const html = await (await app.fetch('/signed-out', { headers })).text();
    expect(
      html.startsWith(`<!DOCTYPE html><html lang="${PSEUDO_LOCALE}" dir="ltr">`)
    ).toBe(true);
    const title = pseudo.t('account.page-title', {
      page: pseudo.t('account.signed-out.title'),
      console: pseudo.t('account.name'),
    });
    expect(html).toContain(`<title>${title}</title>`);
    expect(html).toContain(pseudo.t('account.signed-out.not-set-up.heading'));
    expect(html).not.toContain(
      en.t('account.signed-out.not-set-up.explanation')
    );

    const missing = await (
      await app.fetch('/somewhere/else', { headers })
    ).text();
    expect(missing).toContain(
      `<title>${pseudo.t('account.error.not-found.title')}</title>`
    );
    const asset = await (
      await app.fetch('/assets/missing-abcdefgh.css', { headers })
    ).text();
    expect(asset).toContain(`<html lang="${PSEUDO_LOCALE}" dir="ltr">`);
    expect(asset).toContain(pseudo.t('account.error.not-found.title'));
  });
});
