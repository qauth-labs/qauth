import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  DASHBOARD_CONSENT_ID,
  type FakeConsent,
  NOTES_CONSENT_ID,
  OTHER_PERSON_CONSENT_ID,
  OTHER_SUBJECT,
  PERSON_SUBJECT,
  PRINTER_CONSENT_ID,
  SHARED_CONSENT_ID,
} from './testing/fake-account-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import {
  createSignedInApp,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * THE CONNECTED APPS (#691, ACC-11), signed in to the fake realm through the
 * console's own sign-in, with the console's own action: the person's apps a
 * page at a time, each led by what the server verified, and the removal of
 * one's access. The fake realm answers the account API's consents as QAuth
 * does.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const csrfOf = (browser: TestBrowser) =>
    csrfValue(TEST_SESSION_SECRET, browser.cookies.get(SESSION_COOKIE) ?? '');
  const remove = async (input: unknown) => {
    const response = await setup.browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrfOf(setup.browser),
        returnTo: '/connected-apps',
        action: 'run',
        name: 'connectedApps.remove',
        input,
      }),
    });
    return (await response.json()) as ActionResult;
  };
  const page = async (path = '/connected-apps') => {
    const response = await setup.browser.fetch(path);
    return { status: response.status, html: await response.text(), response };
  };
  return { ...setup, remove, page };
}

/** The ids of the consents a page lists, in its order. */
const listed = (html: string) =>
  [...html.matchAll(/data-connected-app="([^"]+)"/g)].map((match) => match[1]);

/** The part of the page about one app, up to the next one. */
function entryOf(html: string, consentId: string): string {
  const [, rest = ''] = html.split(`data-connected-app="${consentId}"`);
  return rest.split('data-connected-app="')[0] ?? '';
}

/** `count` consents of unverified apps. */
const many = (count: number): FakeConsent[] =>
  Array.from({ length: count }, (_, index) => ({
    id: `b${String(index).padStart(7, '0')}-1a2b-4c3d-8e4f-5a6b7c8d9e0f`,
    client_id: `dcr-${index}`,
    client_name: `App ${index}`,
    client: {
      kind: 'unverified',
      declaredName: `App ${index}`,
      newClient: false,
    },
    scopes: ['openid'],
    grantedAt: '2026-12-01T10:05:00Z',
  }));

describe('the connected apps page', () => {
  it('lists the person’s apps, each led by what the server verified', async () => {
    const { page } = await signedIn();
    const { status, html, response } = await page();
    expect(status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(html).toContain('<title>Connected apps · Account</title>');
    expect(html).toContain('<a href="/connected-apps" aria-current="page">');
    expect(listed(html)).toEqual([
      PRINTER_CONSENT_ID,
      NOTES_CONSENT_ID,
      DASHBOARD_CONSENT_ID,
      SHARED_CONSENT_ID,
    ]);
    // Never another person's.
    expect(html).not.toContain(OTHER_PERSON_CONSENT_ID);
    expect(html).not.toContain('Private Journal');

    const notes = entryOf(html, NOTES_CONSENT_ID);
    expect(notes).toContain(
      'notes.</span><strong class="font-semibold">example.com</strong>'
    );
    expect(notes).toContain('Dec 12, 2026, 3:03 PM UTC');
    expect(notes).toContain(
      en.t('account.connected-apps.scope.offline-access')
    );

    expect(notes).toContain('https://notes.example.com/oauth/client.json');

    const printer = entryOf(html, PRINTER_CONSENT_ID);
    expect(printer).toContain('data-client-lead="unverified"');
    expect(printer).toContain(en.t('account.connected-apps.how.unverified'));
    expect(printer).toContain(en.t('account.connected-apps.new-client'));
    expect(printer).toContain('photos:read');

    const dashboard = entryOf(html, DASHBOARD_CONSENT_ID);
    expect(dashboard).toContain(en.t('account.connected-apps.how.operator'));
    expect(dashboard).not.toContain('data-client-id=""');
    expect(entryOf(html, SHARED_CONSENT_ID)).toContain(
      'data-shared-hosting=""'
    );

    // The dialog opens on a press: the server renders none. One page alone links to no other.
    expect(html).not.toContain('role="alertdialog"');
    expect(html).not.toContain('data-connected-apps-pages');
    const code = readPage(html);
    for (const script of code.scripts) expect(script.nonce).toBe(NONCE);
    expect(code.inlineStyles).toEqual([]);
  });

  it('writes an app’s own name as text', async () => {
    const { page, realm } = await signedIn();
    const name = '<img src=x onerror=alert(1)>';
    realm.setConsents(
      PERSON_SUBJECT,
      many(1).map((consent) => ({
        ...consent,
        client: { kind: 'unverified', declaredName: name, newClient: false },
      }))
    );
    const { html } = await page();
    expect(html).toContain(escaped(name));
    expect(html).not.toContain('<img src=x');
  });

  it('says when no app is connected', async () => {
    const { page, realm } = await signedIn();
    realm.setConsents(PERSON_SUBJECT, []);
    const { html } = await page();
    expect(listed(html)).toEqual([]);
    expect(html).toContain(en.t('account.connected-apps.none'));
  });

  it('shows fifty at a time, with a link to the rest and back', async () => {
    const { page, realm } = await signedIn();
    realm.setConsents(PERSON_SUBJECT, many(51));
    const first = await page();
    expect(listed(first.html)).toHaveLength(50);
    expect(first.html).toMatch(
      /href="\/connected-apps\?cursor=NTA"[^>]*>Show more</
    );
    const next = await page('/connected-apps?cursor=NTA');
    expect(listed(next.html)).toHaveLength(1);
    expect(next.html).toMatch(
      /href="\/connected-apps"[^>]*>Back to the first apps</
    );
  });

  it('starts again from the first page when the API refuses the cursor, and sends it no other', async () => {
    const { page, realm } = await signedIn();
    const { status, response } = await page('/connected-apps?cursor=bm9wZQ');
    expect(status).toBe(307);
    expect(response.headers.get('location')).toBe('/connected-apps');
    expect((await page('/connected-apps?cursor=..%2Fsessions')).status).toBe(
      200
    );
    expect(realm.requests.some((request) => request.url.includes('..'))).toBe(
      false
    );
  });

  it('sends the browser to the signed-out page when the account API no longer takes the token', async () => {
    const { page, realm } = await signedIn();
    realm.failAccountApi({ status: 401 });
    const { status, response } = await page();
    expect(status).toBe(307);
    expect(response.headers.get('location')).toBe('/signed-out');
  });

  it('shows its error state when the account API fails', async () => {
    const { page, realm } = await signedIn();
    realm.failAccountApi({ status: 503 });
    const { html } = await page();
    expect(html).toContain('data-section-state="error"');
    expect(html).toContain(escaped(en.t('account.section.error.title')));
  });
});

describe('the removal of an app’s access', () => {
  it('removes the consent, with no recent sign-in asked, and the page no longer lists it', async () => {
    const { remove, realm, page } = await signedIn();
    realm.ageSignIn(3600);
    expect(await remove({ consentId: NOTES_CONSENT_ID })).toEqual({
      kind: 'done',
      name: 'connectedApps.remove',
      data: { removed: NOTES_CONSENT_ID },
    });
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'DELETE',
        path: `/consents/${NOTES_CONSENT_ID}`,
        body: undefined,
      },
    ]);
    const { html } = await page();
    expect(listed(html)).toEqual([
      PRINTER_CONSENT_ID,
      DASHBOARD_CONSENT_ID,
      SHARED_CONSENT_ID,
    ]);
    // Removed before: not found, as one that never was.
    expect(await remove({ consentId: NOTES_CONSENT_ID })).toMatchObject({
      kind: 'refused',
      status: 404,
      code: 'not_found',
    });
  });

  it('never says that nothing was removed when the API answers 503, as it may once the access is gone (#1711)', async () => {
    const { remove, realm } = await signedIn();
    realm.failAccountApi({ status: 503 });
    // The code of an answer that leaves it open, which the page tells the person to check.
    expect(await remove({ consentId: NOTES_CONSENT_ID })).toMatchObject({
      kind: 'refused',
      status: 503,
      code: 'account_api_unavailable',
    });
  });

  it('refuses another person’s consent as not found, and an id that is not one before any call', async () => {
    const { remove, realm } = await signedIn();
    expect(await remove({ consentId: OTHER_PERSON_CONSENT_ID })).toMatchObject({
      kind: 'refused',
      status: 404,
      code: 'not_found',
    });
    expect(realm.consentsOf(OTHER_SUBJECT)).toHaveLength(1);
    const before = realm.requests.length;
    for (const input of [
      { consentId: '../sessions/end-all' },
      { consentId: NOTES_CONSENT_ID.toUpperCase() },
      { consentId: NOTES_CONSENT_ID, all: true },
      {},
    ]) {
      expect(await remove(input)).toEqual({
        kind: 'refused',
        status: 400,
        code: 'bad_request',
      });
    }
    expect(realm.requests).toHaveLength(before);
    expect(realm.changes()).toEqual([]);
  });
});
