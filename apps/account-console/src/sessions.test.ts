import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  FAKE_SESSION_LAST_SEEN_AT,
  FAKE_SESSION_STARTED_AT,
  LAPTOP_SESSION_ID,
  OTHER_PERSON_SESSION_ID,
  OTHER_SUBJECT,
  PERSON_SUBJECT,
  PHONE_SESSION_ID,
} from './testing/fake-account-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import {
  createSignedInApp,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * THE SESSIONS SECTION (#688, ACC-06), signed in to the fake realm through
 * the console's own sign-in, with the console's own actions: the list, with
 * this browser's session marked, ending one session, signing out everywhere,
 * and everywhere else, through the renewals of the console's sign-in. The
 * fake realm answers the account API's sessions as QAuth does: the browser
 * the console signs in through keeps one session at the realm, and the
 * person has a phone's and a laptop's besides.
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
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const csrfOf = (browser: TestBrowser) =>
    csrfValue(TEST_SESSION_SECRET, browser.cookies.get(SESSION_COOKIE) ?? '');
  const post = async (
    body: Record<string, unknown>,
    browser: TestBrowser = setup.browser
  ) => {
    const response = await browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrfOf(browser),
        returnTo: '/sessions',
        ...body,
      }),
    });
    return {
      status: response.status,
      body: (await response.json()) as ActionResult,
    };
  };
  const page = async (path = '/sessions') => {
    const response = await setup.browser.fetch(path);
    return { status: response.status, html: await response.text() };
  };
  const own = setup.realm.browserSession(PERSON_SUBJECT);
  if (own === undefined)
    throw new Error('the sign-in left no session at the realm');
  return { ...setup, post, page, own };
}

/** The `resume` or `renewed` id a console sign-in URL comes back with, and which. */
function comesBackWith(url: string): {
  readonly parameter: string;
  readonly id: string;
} {
  const back = new URL(url, CONSOLE_ORIGIN).searchParams.get('returnTo') ?? '';
  const params = new URL(back, CONSOLE_ORIGIN).searchParams;
  const resume = params.get('resume');
  return resume === null
    ? { parameter: 'renewed', id: params.get('renewed') ?? '' }
    : { parameter: 'resume', id: resume };
}

/** The `<li>` of one session in the page's HTML. */
function entryOf(html: string, sessionId: string): string {
  const at = html.indexOf(`data-session="${sessionId}"`);
  if (at === -1) return '';
  const start = html.lastIndexOf('<li', at);
  return html.slice(start, html.indexOf('</li>', at) + '</li>'.length);
}

describe('the sessions page', () => {
  it('lists the person’s sessions, the most recently used first, and marks this browser’s', async () => {
    const { page, own } = await signedIn();
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toContain(
      `<title>${escaped(en.t('account.nav.sessions'))} · Account</title>`
    );
    expect(html).toContain('<a href="/sessions" aria-current="page">');
    expect(html).toContain(escaped(en.t('account.sessions.list.heading')));
    // This browser's, then the phone's, then the laptop's: the most recently used first.
    const order = [own, PHONE_SESSION_ID, LAPTOP_SESSION_ID].map((id) =>
      html.indexOf(`data-session="${id}"`)
    );
    expect(order.every((at) => at > 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    // Never another person's.
    expect(html).not.toContain(OTHER_PERSON_SESSION_ID);

    const mine = entryOf(html, own);
    expect(mine).toContain('data-current-session=""');
    expect(mine).toContain('Firefox on Linux');
    expect(mine).toContain(escaped(en.t('account.sessions.this-session')));
    expect(mine).toContain('Berlin, Germany');
    // Its times, in UTC on the server.
    expect(mine).toContain(
      `<time dateTime="${FAKE_SESSION_STARTED_AT}">Dec 21, 2026, 8:14 AM UTC`
    );
    expect(mine).toContain(
      `<time dateTime="${FAKE_SESSION_LAST_SEEN_AT}">Dec 21, 2026, 8:31 AM UTC`
    );
    // This browser's has no sign-out of its own: the header's signs it out.
    expect(mine).not.toContain(en.t('account.sessions.end'));
    expect(mine).toContain(escaped(en.t('account.sessions.this-session.note')));

    const phone = entryOf(html, PHONE_SESSION_ID);
    expect(phone).toContain('Safari on iPhone');
    expect(phone).toContain('Tokyo, Japan');
    expect(phone).not.toContain('data-current-session');
    expect(phone).toContain(en.t('account.sessions.end'));
    // Its button is described by its device, for a screen reader.
    expect(phone).toMatch(/aria-describedby="([^"]+)"[^>]*>End session</);
    // A session whose address the realm places nowhere: its location is unknown.
    const laptop = entryOf(html, LAPTOP_SESSION_ID);
    expect(laptop).toContain('Edge on Windows');
    expect(laptop).toContain(`>${en.t('account.sessions.location.unknown')}<`);

    // Sign out everywhere, behind a button that opens its confirmation.
    expect(html).toContain('data-sign-out-everywhere=""');
    expect(html).toContain(escaped(en.t('account.sessions.everywhere.open')));
    // The dialog opens on a press: the server renders none.
    expect(html).not.toContain('role="alertdialog"');
    const code = readPage(html);
    for (const script of code.scripts) expect(script.nonce).toBe(NONCE);
    expect(code.inlineStyles).toEqual([]);
  });

  it('marks this browser’s session by the sign-in’s own when the access token names none', async () => {
    const { page, realm, browser, own } = await signedIn();
    // A refreshed access token names no session; a code's, in this realm, none either.
    realm.nameSessionInTokens(false);
    await browser.signIn();
    expect(realm.browserSession(PERSON_SUBJECT)).toBe(own);
    const { html } = await page();
    expect(entryOf(html, own)).toContain('data-current-session=""');
    expect(html.match(/data-current-session/g)).toHaveLength(1);
  });

  it('ends one session at once, with no recent sign-in asked, and nothing else', async () => {
    const { post, realm, page, own } = await signedIn();
    // A sign-in of an hour ago: ending a session needs no recent one.
    realm.ageSignIn(3600);
    const ended = await post({
      action: 'run',
      name: 'sessions.end',
      input: { sessionId: PHONE_SESSION_ID },
    });
    expect(ended).toEqual({
      status: 200,
      body: {
        kind: 'done',
        name: 'sessions.end',
        data: { ended: PHONE_SESSION_ID },
      },
    });
    expect([...realm.liveSessions(PERSON_SUBJECT)].sort()).toEqual(
      [own, LAPTOP_SESSION_ID].sort()
    );
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'DELETE',
        path: `/sessions/${PHONE_SESSION_ID}`,
        body: undefined,
      },
    ]);
    // The console stays signed in.
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).not.toContain(PHONE_SESSION_ID);

    // Ended already: refused as not found, which the page says.
    expect(
      (
        await post({
          action: 'run',
          name: 'sessions.end',
          input: { sessionId: PHONE_SESSION_ID },
        })
      ).body
    ).toMatchObject({
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: 'sessions.end',
    });
  });

  it('cannot end another person’s session, and sends no session id that is not one', async () => {
    const { post, realm } = await signedIn();
    const theirs = await post({
      action: 'run',
      name: 'sessions.end',
      input: { sessionId: OTHER_PERSON_SESSION_ID },
    });
    expect(theirs.body).toMatchObject({
      kind: 'refused',
      status: 404,
      code: 'not_found',
    });
    expect(realm.liveSessions(OTHER_SUBJECT)).toEqual([
      OTHER_PERSON_SESSION_ID,
    ]);

    // A path, an id of another form, or more than the id: refused before any call.
    for (const input of [
      { sessionId: '../password/change' },
      { sessionId: PHONE_SESSION_ID.toUpperCase() },
      { sessionId: PHONE_SESSION_ID, keepCurrent: true },
      {},
    ]) {
      expect(
        (await post({ action: 'run', name: 'sessions.end', input })).body
      ).toEqual({
        kind: 'refused',
        status: 400,
        code: 'bad_request',
      });
    }
    expect(realm.changes()).toEqual([]);
    expect(realm.liveSessions(PERSON_SUBJECT)).toContain(PHONE_SESSION_ID);
  });

  it('signs out everywhere: every session ends, every refresh token too, then the console signs out', async () => {
    const { post, realm, browser } = await signedIn();
    const ended = await post({ action: 'run', name: 'sessions.endAll' });
    expect(ended.body).toEqual({
      kind: 'done',
      name: 'sessions.endAll',
      data: null,
    });
    expect(realm.liveSessions(PERSON_SUBJECT)).toEqual([]);
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'POST',
        path: '/sessions/end-all',
        body: { keepCurrent: false },
      },
    ]);
    // The console's own refresh token ended with them.
    const refreshTokens = realm
      .issuedTokens()
      .filter((token) => token.startsWith('fake-refresh'));
    expect(refreshTokens.some((token) => realm.refreshTokenLive(token))).toBe(
      false
    );

    // The page then posts the console's sign-out: the browser leaves through
    // the realm's end-session endpoint, and the console keeps no session.
    const form = new URLSearchParams({
      csrf: csrfValue(
        TEST_SESSION_SECRET,
        browser.cookies.get(SESSION_COOKIE) ?? ''
      ),
    });
    const out = await browser.fetch('/auth/logout', {
      method: 'POST',
      headers: {
        origin: CONSOLE_ORIGIN,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
    });
    expect(out.status).toBe(303);
    expect(out.headers.get('location')).toMatch(/\/oauth\/end-session\?/);
    expect(browser.cookies.has(SESSION_COOKIE)).toBe(false);
    // The other person's session is untouched.
    expect(realm.liveSessions(OTHER_SUBJECT)).toEqual([
      OTHER_PERSON_SESSION_ID,
    ]);
  });

  it('signs out everywhere else: this browser’s session stays, and the console signs in again through it', async () => {
    const { post, realm, browser, own } = await signedIn();
    const oldCookie = browser.cookies.get(SESSION_COOKIE);
    const run = await post({ action: 'run', name: 'sessions.endOthers' });
    expect(run.body.kind).toBe('renewSignIn');
    // The change is made: every other session ended, this browser's stays.
    expect(realm.liveSessions(PERSON_SUBJECT)).toEqual([own]);
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'POST',
        path: '/sessions/end-all',
        body: { keepCurrent: true },
      },
    ]);
    // The console's own refresh token ended with them: it signs in again,
    // asking the realm for nothing more, and its session answers.
    const url = (run.body as { url: string }).url;
    const login = new URL(url, CONSOLE_ORIGIN);
    expect(login.pathname).toBe('/auth/login');
    expect(login.searchParams.has('maxAge')).toBe(false);
    const back = comesBackWith(url);
    expect(back.parameter).toBe('renewed');
    const callback = await browser.signIn(url);
    expect(callback.headers.get('location')).toBe(
      `/sessions?renewed=${back.id}`
    );
    expect(browser.cookies.get(SESSION_COOKIE)).not.toBe(oldCookie);
    expect(realm.browserSession(PERSON_SUBJECT)).toBe(own);
    expect(
      (await post({ action: 'resume', id: back.id, confirmed: true })).body
    ).toEqual({
      kind: 'done',
      name: 'sessions.endOthers',
      data: null,
    });
    expect(realm.changes()).toHaveLength(1);
  });

  it('signs in again first when the access token names no session, so this browser’s is kept', async () => {
    const { post, realm, browser, own } = await signedIn();
    // As after a refresh: the token names no session, and the API would end this one too.
    realm.nameSessionInTokens(false);
    await browser.signIn();
    const run = await post({ action: 'run', name: 'sessions.endOthers' });
    expect(run.body.kind).toBe('renewSignIn');
    // Nothing ended yet.
    expect(realm.changes()).toEqual([]);
    expect(realm.liveSessions(PERSON_SUBJECT)).toHaveLength(3);
    const first = (run.body as { url: string }).url;
    expect(new URL(first, CONSOLE_ORIGIN).searchParams.has('maxAge')).toBe(
      false
    );
    const waiting = comesBackWith(first);
    expect(waiting.parameter).toBe('resume');

    // The new sign-in's token names the session; the resume makes the change.
    realm.nameSessionInTokens(true);
    await browser.signIn(first);
    const resumed = await post({
      action: 'resume',
      id: waiting.id,
      confirmed: true,
    });
    expect(resumed.body.kind).toBe('renewSignIn');
    expect(realm.liveSessions(PERSON_SUBJECT)).toEqual([own]);
    const second = (resumed.body as { url: string }).url;
    const renewed = comesBackWith(second);
    expect(renewed.parameter).toBe('renewed');
    await browser.signIn(second);
    expect(
      (await post({ action: 'resume', id: renewed.id, confirmed: true })).body
    ).toEqual({
      kind: 'done',
      name: 'sessions.endOthers',
      data: null,
    });
  });

  it('ends nothing when a new sign-in still gives no token that names this browser’s session', async () => {
    const { post, realm, browser } = await signedIn();
    realm.nameSessionInTokens(false);
    await browser.signIn();
    const run = await post({ action: 'run', name: 'sessions.endOthers' });
    const url = (run.body as { url: string }).url;
    await browser.signIn(url);
    // Once: it is not sent round again.
    expect(
      (
        await post({
          action: 'resume',
          id: comesBackWith(url).id,
          confirmed: true,
        })
      ).body
    ).toEqual({
      kind: 'refused',
      status: 409,
      code: 'sign_in_not_renewed',
      name: 'sessions.endOthers',
    });
    expect(realm.changes()).toEqual([]);
    expect(realm.liveSessions(PERSON_SUBJECT)).toHaveLength(3);
  });

  it('sends the browser to the signed-out page when the account API no longer takes the token', async () => {
    const { page, realm } = await signedIn();
    realm.failAccountApi({ status: 401 });
    const { status } = await page();
    expect(status).toBe(307);
  });

  it('shows its error state when the account API fails', async () => {
    const { page, realm } = await signedIn();
    realm.failAccountApi({ status: 503 });
    const { html } = await page();
    expect(html).toContain('data-section-state="error"');
    expect(html).toContain(escaped(en.t('account.section.error.title')));
  });
});
