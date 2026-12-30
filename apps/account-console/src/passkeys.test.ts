import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  DEFAULT_SIGN_IN_METHODS,
  type FakePasskey,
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
 * THE PASSKEYS PAGE (#686, ACC-04), signed in to the fake realm through the
 * console's own sign-in, with the console's own actions: the list, adding a
 * passkey through the realm's set-up (`qauth_action=setup_passkey`), and
 * renaming and removing one, each after a recent sign-in with the account's
 * strongest factor (ACC-02): the account API asks it of a removal, the
 * console of a rename. The fake realm answers the account API's passkeys as
 * QAuth does.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';
const PATH = '/security/passkeys';

const PHONE: FakePasskey = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5b',
  nickname: 'Phone',
  provider: 'Example Passkey Manager',
  backedUp: true,
  createdAt: '2026-10-02T09:30:00Z',
  lastUsedAt: '2026-12-21T08:14:05Z',
};

const KEY: FakePasskey = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5c',
  nickname: 'Blue security key',
  backedUp: false,
  createdAt: '2026-11-18T16:45:12Z',
  lastUsedAt: null,
};

const THEIRS: FakePasskey = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5d',
  nickname: 'Their laptop',
  backedUp: true,
  createdAt: '2026-12-01T10:00:00Z',
  lastUsedAt: null,
};

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

async function signedIn(passkeys: readonly FakePasskey[] = [PHONE, KEY]) {
  const setup = await createSignedInApp();
  setup.realm.setPasskeys(PERSON_SUBJECT, passkeys);
  setup.realm.setPasskeys(OTHER_SUBJECT, [THEIRS]);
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
      body: JSON.stringify({ csrf: csrfOf(browser), returnTo: PATH, ...body }),
    });
    return {
      status: response.status,
      body: (await response.json()) as ActionResult,
    };
  };
  const page = async (path = PATH) => {
    const response = await setup.browser.fetch(path);
    return { status: response.status, html: await response.text() };
  };
  return { ...setup, post, page };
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

/** The `<li>` of one passkey in the page's HTML. */
function entryOf(html: string, passkeyId: string): string {
  const at = html.indexOf(`data-passkey="${passkeyId}"`);
  if (at === -1) return '';
  const start = html.lastIndexOf('<li', at);
  return html.slice(start, html.indexOf('</li>', at) + '</li>'.length);
}

const urlOf = (result: ActionResult) =>
  (result as { readonly url: string }).url;

describe('the passkeys page', () => {
  it('lists the person’s passkeys, the newest first, with what each one is', async () => {
    const { page } = await signedIn();
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toContain(escaped(en.t('account.passkeys.list.heading')));
    const order = [KEY.id, PHONE.id].map((id) =>
      html.indexOf(`data-passkey="${id}"`)
    );
    expect(order.every((at) => at > 0)).toBe(true);
    expect(order[0]).toBeLessThan(order[1] ?? 0);
    // Never another person's.
    expect(html).not.toContain(THEIRS.id);

    const phone = entryOf(html, PHONE.id);
    expect(phone).toContain('>Phone</h3>');
    expect(phone).toContain(escaped(en.t('account.passkeys.synced')));
    expect(phone).toContain('Example Passkey Manager');
    // Its dates, in UTC on the server.
    expect(phone).toContain(
      `<time dateTime="${PHONE.createdAt}">Oct 2, 2026</time>`
    );
    expect(phone).toContain(
      `<time dateTime="${PHONE.lastUsedAt}">Dec 21, 2026, 8:14 AM UTC`
    );
    // Its buttons are described by its name, for a screen reader.
    expect(phone).toMatch(/aria-describedby="([^"]+)"[^>]*>Rename</);
    expect(phone).toMatch(/aria-describedby="([^"]+)"[^>]*>Remove</);

    const key = entryOf(html, KEY.id);
    expect(key).toContain(escaped(en.t('account.passkeys.device-bound')));
    expect(key).toContain(`>${en.t('account.passkeys.never-used')}<`);
    expect(key).not.toContain(escaped(en.t('account.passkeys.provider')));
    // The account has a password: no passkey is its only way in.
    expect(html).not.toContain('data-only-way-in');

    // Adding needs JavaScript: the server renders the button disabled, and
    // says why to a browser that runs none.
    expect(html).toContain('data-add-passkey=""');
    expect(html).toMatch(
      /<button[^>]*disabled=""[^>]*>Add a passkey<\/button>/
    );
    expect(html).toContain(escaped(en.t('account.passkeys.add.needs-script')));
    // The dialogs open on a press: the server renders none.
    expect(html).not.toContain('role="dialog"');
    expect(html).not.toContain('role="alertdialog"');
    const code = readPage(html);
    for (const script of code.scripts) expect(script.nonce).toBe(NONCE);
    expect(code.inlineStyles).toEqual([]);
  });

  it('says when there is no passkey yet, and when the realm offers none to add', async () => {
    const { page, realm } = await signedIn([]);
    expect((await page()).html).toContain(
      escaped(en.t('account.passkeys.none'))
    );
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      passkeys: { count: 0, available: false },
    });
    const { html } = await page();
    expect(html).toContain(escaped(en.t('account.passkeys.add.unavailable')));
    expect(html).not.toContain('>Add a passkey</button>');
  });

  it('marks the only passkey of an account with no password as its only way in', async () => {
    const { page, realm } = await signedIn([PHONE]);
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      password: {
        ...DEFAULT_SIGN_IN_METHODS.password,
        set: false,
        changedAt: null,
      },
      freshAuthenticationFactor: 'pop',
    });
    expect(entryOf((await page()).html, PHONE.id)).toContain(
      escaped(en.t('account.passkeys.only-way'))
    );
  });

  it('shows its error state when the account API fails', async () => {
    const { page, realm } = await signedIn();
    realm.failAccountApi({ status: 503 });
    const { html } = await page();
    expect(html).toContain('data-section-state="error"');
  });
});

describe('adding a passkey', () => {
  it('sends the person to the realm’s set-up, then reads the new passkey back', async () => {
    const { post, realm, browser, page } = await signedIn([]);
    const run = await post({ action: 'run', name: 'passkeys.add' });
    expect(run.body.kind).toBe('setUpPasskey');
    // Nothing is added before the realm's pages run.
    expect(realm.changes()).toEqual([]);

    const url = urlOf(run.body);
    const login = new URL(url, CONSOLE_ORIGIN);
    expect(login.pathname).toBe('/auth/login');
    expect(login.searchParams.get('action')).toBe('setup_passkey');
    const back = comesBackWith(url);
    expect(back.parameter).toBe('renewed');

    // The console's sign-in asks the realm for the set-up.
    const start = await browser.fetch(url);
    expect(start.status).toBe(302);
    const authorization = new URL(start.headers.get('location') ?? '');
    expect(authorization.pathname).toBe('/oauth/authorize');
    expect(authorization.searchParams.get('qauth_action')).toBe(
      'setup_passkey'
    );
    expect(authorization.searchParams.get('code_challenge_method')).toBe(
      'S256'
    );

    const callback = await browser.signIn(url);
    expect(callback.headers.get('location')).toBe(`${PATH}?renewed=${back.id}`);
    const added = realm.passkeysOf(PERSON_SUBJECT);
    expect(added).toHaveLength(1);
    // The page lists it, and the kept result says which passkeys were known:
    // none, so it is the account's first factor beyond its password.
    expect((await page()).html).toContain(`data-passkey="${added[0]?.id}"`);
    expect(
      (await post({ action: 'resume', id: back.id, confirmed: true })).body
    ).toEqual({
      kind: 'done',
      name: 'passkeys.add',
      data: { known: [], firstFactor: true },
    });
    // Once.
    expect(
      (await post({ action: 'resume', id: back.id, confirmed: true })).body
    ).toEqual({
      kind: 'closed',
    });
  });

  it('notes the passkeys the account has, and that a new one is no first factor then', async () => {
    const { post, browser } = await signedIn();
    const run = await post({ action: 'run', name: 'passkeys.add' });
    const url = urlOf(run.body);
    await browser.signIn(url);
    expect(
      (
        await post({
          action: 'resume',
          id: comesBackWith(url).id,
          confirmed: true,
        })
      ).body
    ).toEqual({
      kind: 'done',
      name: 'passkeys.add',
      data: { known: [KEY.id, PHONE.id], firstFactor: false },
    });
  });

  it('adds nothing when the set-up binds none, and the kept result says what was known', async () => {
    const { post, realm, browser } = await signedIn([PHONE]);
    realm.declinePasskeySetUps(true);
    const run = await post({ action: 'run', name: 'passkeys.add' });
    const url = urlOf(run.body);
    await browser.signIn(url);
    expect(realm.passkeysOf(PERSON_SUBJECT)).toEqual([PHONE]);
    expect(
      (
        await post({
          action: 'resume',
          id: comesBackWith(url).id,
          confirmed: true,
        })
      ).body
    ).toMatchObject({
      kind: 'done',
      data: { known: [PHONE.id] },
    });
  });

  it('comes back to the page, still signed in, when the person cancels at the realm (#1507)', async () => {
    const { post, realm, browser } = await signedIn([PHONE]);
    const run = await post({ action: 'run', name: 'passkeys.add' });
    const url = urlOf(run.body);
    realm.cancelSignIns(true);
    const callback = await browser.signIn(url);
    expect(callback.headers.get('location')).toBe(
      `${PATH}?renewed=${comesBackWith(url).id}`
    );
    expect(
      (
        await post({
          action: 'resume',
          id: comesBackWith(url).id,
          confirmed: true,
        })
      ).body
    ).toMatchObject({
      kind: 'done',
      data: { known: [PHONE.id] },
    });
  });

  it('is refused before the person leaves when the realm offers no passkeys', async () => {
    const { post, realm } = await signedIn([]);
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      passkeys: { count: 0, available: false },
    });
    expect((await post({ action: 'run', name: 'passkeys.add' })).body).toEqual({
      kind: 'refused',
      status: 409,
      code: 'passkeys_unavailable',
      name: 'passkeys.add',
    });
  });

  it('answers nothing to another account the set-up signed in', async () => {
    const { post, realm, browser } = await signedIn([]);
    const run = await post({ action: 'run', name: 'passkeys.add' });
    const url = urlOf(run.body);
    realm.signInAs(OTHER_SUBJECT);
    await browser.signIn(url);
    expect(
      (
        await post({
          action: 'resume',
          id: comesBackWith(url).id,
          confirmed: true,
        })
      ).body
    ).toEqual({
      kind: 'closed',
    });
  });

  it('asks the realm for no set-up on any other sign-in', async () => {
    const { browser } = await signedIn();
    for (const path of [
      '/auth/login',
      '/auth/login?action=setup_totp',
      '/auth/login?maxAge=0',
    ]) {
      const start = await browser.fetch(path);
      const authorization = new URL(start.headers.get('location') ?? '');
      expect(authorization.searchParams.has('qauth_action')).toBe(false);
    }
  });
});

describe('renaming a passkey', () => {
  it('renames it after a recent sign-in, as a merge patch under the passkey’s entity tag', async () => {
    const { post, realm, requests, page } = await signedInWithRequests();
    const renamed = await post({
      action: 'run',
      name: 'passkeys.rename',
      input: { passkeyId: PHONE.id, nickname: '  Work phone ' },
    });
    expect(renamed.body).toEqual({
      kind: 'done',
      name: 'passkeys.rename',
      data: { renamed: { id: PHONE.id, nickname: 'Work phone' } },
    });
    const patch = requests().find((request) => request.method === 'PATCH');
    expect(patch?.headers.get('content-type')).toBe(
      'application/merge-patch+json'
    );
    expect(patch?.headers.get('if-match')).toMatch(/^"[^"]+"$/);
    expect(JSON.parse(patch?.body ?? '')).toEqual({ nickname: 'Work phone' });
    expect(
      realm.passkeysOf(PERSON_SUBJECT).find((one) => one.id === PHONE.id)
        ?.nickname
    ).toBe('Work phone');
    expect(entryOf((await page()).html, PHONE.id)).toContain(
      '>Work phone</h3>'
    );
  });

  it('asks for a recent sign-in first when the session’s is old, then renames on the resume', async () => {
    const { post, realm, browser } = await signedIn();
    // A sign-in of ten minutes ago: the account API would rename, the console asks first.
    realm.backdateSignIns(600);
    await browser.signIn();
    realm.backdateSignIns(0);
    const run = await post({
      action: 'run',
      name: 'passkeys.rename',
      input: { passkeyId: PHONE.id, nickname: 'Work phone' },
    });
    expect(run.body.kind).toBe('signInAgain');
    const url = urlOf(run.body);
    expect(new URL(url, CONSOLE_ORIGIN).searchParams.get('maxAge')).toBe('300');
    const back = comesBackWith(url);
    expect(back.parameter).toBe('resume');
    expect(realm.changes()).toEqual([]);

    await browser.signIn(url);
    expect(
      (await post({ action: 'resume', id: back.id, confirmed: true })).body
    ).toMatchObject({
      kind: 'done',
      data: { renamed: { id: PHONE.id, nickname: 'Work phone' } },
    });
    expect(realm.changes()).toHaveLength(1);
  });

  it('asks for a sign-in now when the session’s did not use the account’s strongest factor', async () => {
    const { post, realm } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      freshAuthenticationFactor: 'pop',
    });
    const run = await post({
      action: 'run',
      name: 'passkeys.rename',
      input: { passkeyId: PHONE.id, nickname: 'Work phone' },
    });
    expect(run.body.kind).toBe('signInAgain');
    expect(
      new URL(urlOf(run.body), CONSOLE_ORIGIN).searchParams.get('maxAge')
    ).toBe('0');
    expect(realm.changes()).toEqual([]);
  });

  it('refuses a name it cannot take, or an id that is not one, before any call', async () => {
    const { post, realm } = await signedIn();
    for (const input of [
      { passkeyId: PHONE.id, nickname: '' },
      { passkeyId: PHONE.id, nickname: '   ' },
      { passkeyId: PHONE.id, nickname: 'x'.repeat(65) },
      { passkeyId: PHONE.id, nickname: '<b>Phone</b>' },
      { passkeyId: PHONE.id, nickname: 'Pho\u200Bne' },
      { passkeyId: '../password/change', nickname: 'Phone' },
      { passkeyId: PHONE.id.toUpperCase(), nickname: 'Phone' },
      { passkeyId: PHONE.id, nickname: 'Phone', provider: 'x' },
      {},
    ]) {
      expect(
        (await post({ action: 'run', name: 'passkeys.rename', input })).body
      ).toEqual({
        kind: 'refused',
        status: 400,
        code: 'bad_request',
      });
    }
    expect(realm.changes()).toEqual([]);
  });

  it('cannot rename another person’s passkey', async () => {
    const { post, realm } = await signedIn();
    expect(
      (
        await post({
          action: 'run',
          name: 'passkeys.rename',
          input: { passkeyId: THEIRS.id, nickname: 'Mine now' },
        })
      ).body
    ).toMatchObject({ kind: 'refused', status: 404, code: 'not_found' });
    expect(realm.passkeysOf(OTHER_SUBJECT)).toEqual([THEIRS]);
  });
});

describe('removing a passkey', () => {
  it('removes it after the recent sign-in the account API asks for', async () => {
    const { post, realm, browser, page } = await signedIn();
    realm.ageSignIn(600);
    const run = await post({
      action: 'run',
      name: 'passkeys.remove',
      input: { passkeyId: KEY.id },
    });
    expect(run.body.kind).toBe('signInAgain');
    const url = urlOf(run.body);
    expect(new URL(url, CONSOLE_ORIGIN).searchParams.get('maxAge')).toBe('300');
    expect(realm.passkeysOf(PERSON_SUBJECT)).toHaveLength(2);

    await browser.signIn(url);
    expect(
      (
        await post({
          action: 'resume',
          id: comesBackWith(url).id,
          confirmed: true,
        })
      ).body
    ).toEqual({
      kind: 'done',
      name: 'passkeys.remove',
      data: { removed: KEY.id },
    });
    expect(realm.passkeysOf(PERSON_SUBJECT)).toEqual([PHONE]);
    expect((await page()).html).not.toContain(KEY.id);
    // Removed already: not found, which the page says.
    expect(
      (
        await post({
          action: 'run',
          name: 'passkeys.remove',
          input: { passkeyId: KEY.id },
        })
      ).body
    ).toMatchObject({
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: 'passkeys.remove',
    });
  });

  it('refuses the only passkey of an account with no password', async () => {
    const { post, realm } = await signedIn([PHONE]);
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      password: {
        ...DEFAULT_SIGN_IN_METHODS.password,
        set: false,
        changedAt: null,
      },
      freshAuthenticationFactor: 'pop',
    });
    expect(
      (
        await post({
          action: 'run',
          name: 'passkeys.remove',
          input: { passkeyId: PHONE.id },
        })
      ).body
    ).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'last_credential',
      name: 'passkeys.remove',
    });
    expect(realm.passkeysOf(PERSON_SUBJECT)).toEqual([PHONE]);
  });

  it('cannot remove another person’s passkey, and sends no id that is not one', async () => {
    const { post, realm } = await signedIn();
    expect(
      (
        await post({
          action: 'run',
          name: 'passkeys.remove',
          input: { passkeyId: THEIRS.id },
        })
      ).body
    ).toMatchObject({ kind: 'refused', status: 404, code: 'not_found' });
    expect(realm.passkeysOf(OTHER_SUBJECT)).toEqual([THEIRS]);
    for (const input of [
      { passkeyId: '../sessions/end-all' },
      { passkeyId: KEY.id, x: 1 },
      {},
    ]) {
      expect(
        (await post({ action: 'run', name: 'passkeys.remove', input })).body
      ).toEqual({
        kind: 'refused',
        status: 400,
        code: 'bad_request',
      });
    }
    expect(realm.changes()).toEqual([]);
  });
});

/** {@link signedIn}, with the requests the realm was sent from here on. */
async function signedInWithRequests() {
  const setup = await signedIn();
  const from = setup.realm.requests.length;
  return { ...setup, requests: () => setup.realm.requests.slice(from) };
}
