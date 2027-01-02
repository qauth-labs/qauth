import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  DEFAULT_SIGN_IN_METHODS,
  FAKE_ADDRESS,
  OTHER_SUBJECT,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import {
  createSignedInApp,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * THE ACCOUNT'S DELETION (#692, ACC-12), signed in to the fake realm through
 * the console's own sign-in, with the console's own action: what the page says
 * goes, the deletion after the recent sign-in the account API asks for
 * (ACC-02), and the console's session, which ends with the account. The fake
 * realm answers the account API's deletion as QAuth does.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';
const PATH = '/security/delete-account';
const DELETE = {
  action: 'run',
  name: 'account.delete',
  input: { confirmation: 'delete-account' },
} as const;

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const postFrom = async (
    browser: TestBrowser,
    body: Record<string, unknown>
  ) => {
    const response = await browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrfValue(
          TEST_SESSION_SECRET,
          browser.cookies.get(SESSION_COOKIE) ?? ''
        ),
        returnTo: PATH,
        ...body,
      }),
    });
    return { response, body: (await response.json()) as ActionResult };
  };
  const post = (body: Record<string, unknown>) => postFrom(setup.browser, body);
  const page = async (path = PATH) => {
    const response = await setup.browser.fetch(path);
    return { status: response.status, html: await response.text(), response };
  };
  return { ...setup, post, postFrom, page };
}

describe('the way to the page', () => {
  it('is on the sign-in and security section, a passkey-only account’s too', async () => {
    const { page, realm } = await signedIn();
    expect((await page('/security')).html).toMatch(
      /<a [^>]*href="\/security\/delete-account"/
    );
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      password: {
        ...DEFAULT_SIGN_IN_METHODS.password,
        set: false,
        changedAt: null,
      },
      passkeys: { count: 1, available: true },
    });
    expect((await page('/security')).html).toMatch(
      /<a [^>]*href="\/security\/delete-account"/
    );
  });
});

describe('the account deletion page', () => {
  it('says what goes with the account before anything is confirmed', async () => {
    const { page, realm } = await signedIn();
    const { status, html, response } = await page();
    expect(status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(html).toContain(
      `<title>${en.t('account.deletion.title')} · Account</title>`
    );
    expect(html).toContain('<a href="/security" aria-current="page">');
    const count = realm.liveSessions(PERSON_SUBJECT).length;
    expect(count).toBeGreaterThan(1);
    expect(html).toContain(
      en.t('account.deletion.goes.sessions.value', { count })
    );
    expect(html).toContain(
      en.t('account.deletion.goes.consents.value', {
        count: realm.consentsOf(PERSON_SUBJECT).length,
      })
    );
    expect(html).toContain(
      en.t('account.deletion.goes.credentials.value', { count: 1 })
    );
    // Nothing of a developer's for a person who owns none.
    expect(html).not.toContain(en.t('account.deletion.goes.clients'));
    expect(html).not.toContain(en.t('account.deletion.goes.api-keys'));
    expect(html).not.toContain(en.t('account.deletion.goes.agents'));
    expect(html).toContain('data-deletion-form=""');
    // The dialog opens on a press, and reading the page deletes nothing.
    expect(html).not.toContain('role="alertdialog"');
    expect(realm.changes()).toEqual([]);
    const code = readPage(html);
    for (const script of code.scripts) expect(script.nonce).toBe(NONCE);
    expect(code.inlineStyles).toEqual([]);
  });

  it('counts a developer’s own apps and API keys', async () => {
    const { page, realm } = await signedIn();
    realm.setDeveloperOwned(PERSON_SUBJECT, { clients: 1, apiKeys: 0 });
    const { html } = await page();
    expect(html).toContain(
      en.t('account.deletion.goes.clients.value', { count: 1 })
    );
    expect(html).toContain(en.t('account.deletion.goes.api-keys'));
  });

  it('says to ask an admin when the realm keeps deletion for one, with no form', async () => {
    const { page, realm } = await signedIn();
    realm.blockSelfDeletion(true);
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toContain('data-account-deletion="blocked"');
    expect(html).toContain(escaped(en.t('account.deletion.blocked')));
    expect(html).not.toContain('data-deletion-form');
    expect(html).not.toContain('data-deletion-preview');
  });

  it('says to deactivate the agents first while one is active, with no form, and counts those that go once none is (#1715)', async () => {
    const { page, realm } = await signedIn();
    realm.setAgentsOwned(PERSON_SUBJECT, { inactive: 1, active: 1 });
    const held = (await page()).html;
    expect(held).toContain('data-account-deletion="blocked"');
    expect(held).toContain(escaped(en.t('account.deletion.agents-active')));
    expect(held).not.toContain(escaped(en.t('account.deletion.blocked')));
    expect(held).not.toContain('data-deletion-form');

    realm.setAgentsOwned(PERSON_SUBJECT, { inactive: 2, active: 0 });
    const open = (await page()).html;
    expect(open).toContain('data-deletion-form');
    expect(open).toContain(
      en.t('account.deletion.goes.agents.value', { count: 2 })
    );
  });

  it('shows its error state when the account API fails or answers what it cannot read', async () => {
    const { page, realm } = await signedIn();
    realm.failAccountApi({ status: 503 });
    expect((await page()).html).toContain('data-section-state="error"');
    realm.failAccountApi({ status: 401 });
    const { status, response } = await page();
    expect(status).toBe(307);
    expect(response.headers.get('location')).toBe('/signed-out');
  });
});

describe('the deletion', () => {
  it('deletes the account and ends the console’s session with the same answer', async () => {
    const { browser, realm, store, post, page } = await signedIn();
    const sessionId = browser.cookies.get(SESSION_COOKIE) ?? '';
    expect(await store.get(sessionId)).toBeDefined();

    const { response, body } = await post(DELETE);
    expect(body).toEqual({
      kind: 'ended',
      name: 'account.delete',
      url: '/signed-out?deleted=true',
    });
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(realm.accountDeleted(PERSON_SUBJECT)).toBe(true);
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'POST',
        path: '/deletion',
        body: { confirmation: 'delete-account' },
      },
    ]);
    expect(realm.liveSessions(PERSON_SUBJECT)).toEqual([]);
    expect(realm.mailbox()).toEqual([
      { to: FAKE_ADDRESS, account: PERSON_SUBJECT, kind: 'account-deleted' },
    ]);
    // The session is gone from the console, and its cookie from the browser.
    expect(await store.get(sessionId)).toBeUndefined();
    expect(response.headers.get('set-cookie')).toMatch(
      /^__Host-qauth-session=;.*Max-Age=0/i
    );
    expect(browser.cookies.get(SESSION_COOKIE) ?? '').toBe('');
    const after = await page('/');
    expect(after.status).toBe(307);
    expect(after.response.headers.get('location')).toBe('/signed-out');
  });

  it('waits for a recent sign-in, keeps the confirmed deletion for it, and runs it once', async () => {
    const { browser, realm, post } = await signedIn();
    realm.ageSignIn(301);
    const { body: challenged, response } = await post(DELETE);
    expect(challenged.kind).toBe('signInAgain');
    expect(response.headers.get('set-cookie')).toBeNull();
    expect(realm.accountDeleted(PERSON_SUBJECT)).toBe(false);
    const url = new URL((challenged as { url: string }).url, CONSOLE_ORIGIN);
    expect(url.searchParams.get('maxAge')).toBe('300');
    const back = await browser.signIn(`${url.pathname}${url.search}`);
    const landed = new URL(back.headers.get('location') ?? '', CONSOLE_ORIGIN);
    expect(landed.pathname).toBe(PATH);
    const id = landed.searchParams.get('resume') ?? '';
    // The sign-in alone deletes nothing: the page's resume does.
    expect(realm.accountDeleted(PERSON_SUBJECT)).toBe(false);

    const { body: ended } = await post({
      action: 'resume',
      id,
      confirmed: true,
    });
    expect(ended).toMatchObject({
      kind: 'ended',
      url: '/signed-out?deleted=true',
    });
    expect(realm.accountDeleted(PERSON_SUBJECT)).toBe(true);
    expect(
      (await post({ action: 'resume', id, confirmed: true })).body
    ).toEqual({
      kind: 'signedOut',
    });
  });

  it('is not resumed by another person who signs in on the same browser', async () => {
    const { browser, realm, post } = await signedIn();
    realm.ageSignIn(301);
    const { body: challenged } = await post(DELETE);
    const url = new URL((challenged as { url: string }).url, CONSOLE_ORIGIN);
    realm.signInAs(OTHER_SUBJECT);
    const back = await browser.signIn(`${url.pathname}${url.search}`);
    const id = new URL(
      back.headers.get('location') ?? '',
      CONSOLE_ORIGIN
    ).searchParams.get('resume');
    expect(
      (await post({ action: 'resume', id, confirmed: true })).body
    ).toEqual({
      kind: 'closed',
    });
    expect(realm.accountDeleted(PERSON_SUBJECT)).toBe(false);
    expect(realm.accountDeleted(OTHER_SUBJECT)).toBe(false);
  });

  it('takes the confirmation and nothing else, and calls nothing without it', async () => {
    const { realm, post } = await signedIn();
    for (const input of [
      undefined,
      {},
      { confirmation: 'delete' },
      { confirmation: 'delete-account', subject: OTHER_SUBJECT },
      'delete-account',
    ]) {
      expect(
        (await post({ ...DELETE, input })).body,
        JSON.stringify(input)
      ).toEqual({
        kind: 'refused',
        status: 400,
        code: 'bad_request',
      });
    }
    expect(
      realm.requests.some((request) => request.url.endsWith('/deletion'))
    ).toBe(false);
  });

  it('keeps the account and the session when the realm refuses', async () => {
    const { realm, post, page } = await signedIn();
    // The realm turned self-deletion off after the page was loaded.
    realm.blockSelfDeletion(true);
    const { body, response } = await post(DELETE);
    expect(body).toMatchObject({
      kind: 'refused',
      status: 403,
      code: 'disabled_by_realm',
      name: 'account.delete',
    });
    expect(response.headers.get('set-cookie')).toBeNull();
    expect(realm.accountDeleted(PERSON_SUBJECT)).toBe(false);
    expect((await page('/')).status).toBe(200);
  });

  it('keeps the account when an agent was made active after the page was loaded (#1715)', async () => {
    const { realm, post } = await signedIn();
    realm.setAgentsOwned(PERSON_SUBJECT, { inactive: 0, active: 1 });
    const { body } = await post(DELETE);
    expect(body).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'active_agents',
    });
    expect(realm.accountDeleted(PERSON_SUBJECT)).toBe(false);
  });

  it('refuses a post without the session’s check value', async () => {
    const { realm, post } = await signedIn();
    const { response } = await post({ ...DELETE, csrf: 'x'.repeat(43) });
    expect(response.status).toBe(403);
    expect(realm.accountDeleted(PERSON_SUBJECT)).toBe(false);
  });

  it('signs out the person’s other browsers on their next page', async () => {
    const { realm, post, newBrowser } = await signedIn();
    const other = newBrowser();
    await other.signIn();
    await post(DELETE);
    const response = await other.fetch(PATH);
    expect(response.status).toBe(307);
    expect(response.headers.get('location')).toBe('/signed-out');
    expect(realm.changes()).toHaveLength(1);
  });

  it('removes the cookie even when the console’s session store fails', async () => {
    const { app, store, post, realm } = await signedIn();
    (store as { delete: unknown }).delete = async () => {
      throw new Error('the session store is down: SECRET-DETAIL');
    };
    const { body, response } = await post(DELETE);
    expect(body.kind).toBe('ended');
    expect(realm.accountDeleted(PERSON_SUBJECT)).toBe(true);
    expect(response.headers.get('set-cookie')).toMatch(
      /^__Host-qauth-session=;/
    );
    expect(JSON.stringify(app.logged)).not.toContain('SECRET-DETAIL');
  });
});

describe('the signed-out page after a deletion', () => {
  it('says the account is deleted, and offers a sign-in', async () => {
    const { newBrowser } = await signedIn();
    const response = await newBrowser().fetch('/signed-out?deleted=true');
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain(
      `<title>${en.t('account.signed-out.deleted.title')} · Account</title>`
    );
    expect(html).toContain(en.t('account.signed-out.deleted.heading'));
    expect(html).toContain(en.t('account.signed-out.deleted.status'));
    expect(html).not.toContain(`>${en.t('account.signed-out.heading')}<`);
    expect(html).toContain('action="/auth/login"');
    expect(html).not.toContain('<nav');
  });
});
