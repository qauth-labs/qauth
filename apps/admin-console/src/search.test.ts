import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  FOREIGN_TOKEN,
  SEARCHED_SESSION_ID,
  SEARCHED_TOKEN_ID,
} from './testing/fake-search';
import { GRACE_USER_ID } from './testing/fake-users';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * The search box and the token inspector of the admin console (#607): the search page, which
 * works without JavaScript, and the two JSON actions the palette and the inspector post. A token
 * never reaches a URL, a log line or an answer.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';

/** An access token the fake realm reads as one of the docs app's. */
const TOKEN =
  'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJncmFjZSJ9.c2lnbmF0dXJlLW9mLXRoZS10b2tlbg';

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get(SESSION_COOKIE) ?? ''
  );
  const post = async (
    path: string,
    body: Record<string, unknown>,
    origin = CONSOLE_ORIGIN
  ) => {
    const response = await setup.browser.fetch(path, {
      method: 'POST',
      headers: { origin, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    return {
      status: response.status,
      body: (await response.json()) as Record<string, unknown>,
    };
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  const realmId = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
  return { ...setup, csrf, post, page, realmId };
}

describe('the search page', () => {
  it('searches the realm for ?q and links each result to its page', async () => {
    const { page } = await signedIn();
    const html = await page('/search?q=grace');
    expect(html).toContain(en.t('admin.search.heading'));
    expect(html).toContain(en.t('admin.search.group.users'));
    expect(html).toContain(`href="/users/${GRACE_USER_ID}"`);
    expect(html).toContain('Grace Hopper');
    // The query stays in the field, so the admin can change it.
    expect(html).toMatch(
      /name="q"[^>]*value="grace"|value="grace"[^>]*name="q"/
    );
  });

  it('finds a session by its sid and a revoked token by its jti', async () => {
    const { page } = await signedIn();
    const session = await page(`/search?q=${SEARCHED_SESSION_ID}`);
    expect(session).toContain(`href="/users/${GRACE_USER_ID}?tab=sessions"`);
    const token = await page(`/search?q=${SEARCHED_TOKEN_ID}`);
    expect(token).toContain(en.t('admin.search.group.tokens'));
    expect(token).toContain(
      en.t('admin.search.token-revoked', { client: 'docs-app' })
    );
  });

  it('says when nothing matches, and asks for a query first', async () => {
    const { page } = await signedIn();
    expect(await page('/search')).toContain('Press Ctrl+K or ⌘K on any page');
    expect(await page('/search?q=nobody')).toContain(
      'Nothing in this realm matches'
    );
  });

  it('never searches a token put in the address, and points to the inspector', async () => {
    const { page, realm } = await signedIn();
    const before = realm.requests.length;
    const html = await page(`/search?q=${encodeURIComponent(TOKEN)}`);
    expect(html).toContain(en.t('admin.search.open-inspector'));
    expect(html).toContain('href="/token-inspector"');
    const searched = realm.requests
      .slice(before)
      .filter((r) => r.url.includes('/search'));
    expect(searched).toEqual([]);
  });
});

describe('the console shell', () => {
  it('carries the search box, a link to the search page without JavaScript, and the inspector', async () => {
    const { page } = await signedIn();
    const html = await page('/');
    expect(html).toMatch(
      /<a href="\/search"[^>]*aria-keyshortcuts="Control\+K Meta\+K"/
    );
    expect(html).toContain(`>${en.t('admin.nav.token-inspector')}</a>`);
  });
});

describe('POST /actions/search', () => {
  it('answers the realm’s results to the console’s own page', async () => {
    const { post, csrf, realmId } = await signedIn();
    const answer = await post('/actions/search', { csrf, realmId, q: 'grace' });
    expect(answer.status).toBe(200);
    expect(answer.body).toMatchObject({
      kind: 'shown',
      result: { users: [{ id: GRACE_USER_ID, name: 'Grace Hopper' }] },
    });
  });

  it('refuses another origin, a missing check value and a token as the query', async () => {
    const { post, csrf, realmId } = await signedIn();
    expect(
      (
        await post(
          '/actions/search',
          { csrf, realmId, q: 'grace' },
          'https://evil.example'
        )
      ).status
    ).toBe(403);
    expect(
      (await post('/actions/search', { realmId, q: 'grace' })).status
    ).toBe(403);
    expect(
      (await post('/actions/search', { csrf, realmId, q: TOKEN })).status
    ).toBe(400);
    expect(
      (
        await post('/actions/search', {
          csrf,
          realmId: 'not-a-realm',
          q: 'grace',
        })
      ).status
    ).toBe(400);
  });
});

describe('POST /actions/inspect-token', () => {
  it('answers what the realm says of a token, and never logs, keeps or echoes it', async () => {
    const { post, csrf, realmId, app, realm } = await signedIn();
    const answer = await post('/actions/inspect-token', {
      csrf,
      realmId,
      token: TOKEN,
    });
    expect(answer.status).toBe(200);
    expect(answer.body).toMatchObject({
      kind: 'inspected',
      inspection: { client_id: 'docs-app', revocation: { token: true } },
    });
    // The token went to the admin API in the call's body, and nowhere else.
    const calls = realm.requests.filter((r) =>
      r.url.includes('/tokens/inspect')
    );
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).not.toContain(TOKEN.split('.')[2]);
    expect(JSON.stringify(answer.body)).not.toContain(TOKEN.split('.')[2]);
    expect(JSON.stringify(app.logged)).not.toContain(TOKEN.split('.')[2]);
  });

  it('says only that the realm did not issue another realm’s token', async () => {
    const { post, csrf, realmId } = await signedIn();
    const answer = await post('/actions/inspect-token', {
      csrf,
      realmId,
      token: FOREIGN_TOKEN,
    });
    expect(answer.body).toEqual({ kind: 'not-issued' });
  });

  it('refuses another origin, a missing check value and an empty token', async () => {
    const { post, csrf, realmId } = await signedIn();
    expect(
      (
        await post(
          '/actions/inspect-token',
          { csrf, realmId, token: TOKEN },
          'https://evil.example'
        )
      ).status
    ).toBe(403);
    expect(
      (await post('/actions/inspect-token', { realmId, token: TOKEN })).status
    ).toBe(403);
    expect(
      (await post('/actions/inspect-token', { csrf, realmId, token: '' }))
        .status
    ).toBe(400);
  });

  it('is a page of its own, whose form never puts the token in an address', async () => {
    const { page } = await signedIn();
    const html = await page('/token-inspector');
    expect(html).toContain(en.t('admin.token-inspector.heading'));
    expect(html).toMatch(/<form[^>]*method="post"/);
    expect(html).toContain('name="token"');
  });
});
