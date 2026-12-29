import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  DEFAULT_SIGN_IN_METHODS,
  FAKE_ADDRESS,
  FAKE_ADDRESS_CODE_CAP,
  LAPTOP_SESSION_ID,
  OTHER_ADDRESS,
  OTHER_SUBJECT,
  PERSON_SUBJECT,
  PHONE_SESSION_ID,
} from './testing/fake-account-realm';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE PROFILE'S EMAIL ADDRESS AND THE ADDRESS PAGE (#690), signed in to the
 * fake realm through the console's own sign-in, with the console's own
 * actions: a change that starts with a code mailed to the new address and
 * completes with it, each step after the recent sign-in the account API asks
 * for (ACC-02). The fake realm answers the account API's addresses as QAuth
 * does.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';
const PATH = '/profile/address';
const NEW = 'ada.lovelace@example.org';

/** A person who signs in with passkeys alone, with no contact address. */
const PASSKEY_ONLY = {
  ...DEFAULT_SIGN_IN_METHODS,
  password: {
    ...DEFAULT_SIGN_IN_METHODS.password,
    set: false,
    changedAt: null,
  },
  passkeys: { count: 1, available: true },
  hasContactAddress: false,
  freshAuthenticationFactor: 'pop',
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
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrfValue(
          TEST_SESSION_SECRET,
          setup.browser.cookies.get(SESSION_COOKIE) ?? ''
        ),
        returnTo: PATH,
        ...body,
      }),
    });
    return {
      status: response.status,
      cacheControl: response.headers.get('cache-control'),
      body: (await response.json()) as ActionResult,
    };
  };
  const page = async (path = PATH) => {
    const response = await setup.browser.fetch(path);
    return { status: response.status, html: await response.text() };
  };
  const start = (address: string) =>
    post({ action: 'run', name: 'addressChange.start', input: { address } });
  const confirm = (code: string) =>
    post({ action: 'run', name: 'addressChange.confirm', input: { code } });
  return { ...setup, post, page, start, confirm };
}

/** The id a console sign-in URL comes back with, as `?resume=` or `?renewed=`. */
function keptIdOf(url: string): string {
  const back = new URL(url, CONSOLE_ORIGIN).searchParams.get('returnTo') ?? '';
  const params = new URL(back, CONSOLE_ORIGIN).searchParams;
  return params.get('resume') ?? params.get('renewed') ?? '';
}

const urlOf = (result: ActionResult) =>
  (result as { readonly url: string }).url;
const maxAgeOf = (result: ActionResult) =>
  new URL(urlOf(result), CONSOLE_ORIGIN).searchParams.get('maxAge');

describe('the profile section', () => {
  it('shows the address the account signs in with, and links to its change', async () => {
    const { page } = await signedIn();
    const { status, html } = await page('/profile');
    expect(status).toBe(200);
    expect(html).toContain('data-profile-email="sign-in"');
    expect(html).toContain(
      escaped(en.t('account.profile.email.sign-in', { address: FAKE_ADDRESS }))
    );
    expect(html).toMatch(
      /<a [^>]*href="\/profile\/address"[^>]*>Change your email address</
    );
    expect(html).not.toContain('data-section-state="empty"');
  });

  it('says only an admin changes it when the realm blocks the change, with no link', async () => {
    const { page, realm } = await signedIn();
    realm.blockAddressChanges(true);
    const { html } = await page('/profile');
    expect(html).toContain(escaped(en.t('account.profile.email.blocked')));
    expect(html).not.toContain('href="/profile/address"');
  });

  it('shows a passkey-only account that its notices reach it only in its log, with a way to add an address', async () => {
    const { page, realm } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, PASSKEY_ONLY);
    const { html } = await page('/profile');
    expect(html).toContain('data-profile-email="none"');
    expect(html).toContain(escaped(en.t('account.profile.email.none')));
    expect(html).toMatch(
      /href="\/profile\/address"[^>]*>Add a contact address</
    );
  });

  it('shows its error state when the account API fails, and signs out a token it no longer takes', async () => {
    const { page, realm, browser } = await signedIn();
    realm.failAccountApi({ status: 503 });
    expect((await page('/profile')).html).toContain(
      'data-section-state="error"'
    );
    expect((await page(PATH)).html).toContain('data-section-state="error"');
    realm.failAccountApi({ status: 401 });
    for (const path of ['/profile', PATH]) {
      const response = await browser.fetch(path);
      expect(response.status, path).toBe(307);
      expect(response.headers.get('location'), path).toBe('/signed-out');
    }
  });
});

describe('the address page', () => {
  it('shows the current address and the form, under the profile section', async () => {
    const { page } = await signedIn();
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toContain(
      `<title>${escaped(en.t('account.address.title'))} · Account</title>`
    );
    expect(html).toContain('<a href="/profile" aria-current="page">');
    expect(html).toContain(
      `<span data-current-address="">${FAKE_ADDRESS}</span>`
    );
    expect(html).toContain('data-address-form=""');
    expect(html).toMatch(/<input[^>]*type="email"[^>]*autoComplete="email"/);
  });

  it('shows no form when the realm blocks the change', async () => {
    const { page, realm } = await signedIn();
    realm.blockAddressChanges(true);
    const { html } = await page();
    expect(html).toContain('data-address-blocked=""');
    expect(html).not.toContain('data-address-form');
  });
});

describe('changing the sign-in address', () => {
  it('mails a code to the new address alone, and changes nothing until it comes back', async () => {
    const { start, realm, page } = await signedIn();
    const started = await start(NEW);
    expect(started.status).toBe(200);
    expect(started.cacheControl).toBe('no-store');
    expect(started.body).toEqual({
      kind: 'done',
      name: 'addressChange.start',
      data: { use: 'sign_in', address: NEW, expiresAt: expect.any(String) },
    });
    const code = realm.addressCodeOf(PERSON_SUBJECT);
    expect(code).toMatch(/^\d{8}$/);
    expect(realm.mailbox()).toEqual([
      { to: NEW, account: PERSON_SUBJECT, kind: 'address-code', code },
    ]);
    // The code goes out, not back to the page.
    expect(JSON.stringify(started.body)).not.toContain(String(code));
    expect(realm.changes()).toEqual([]);
    expect(realm.addressesOf(PERSON_SUBJECT).signInAddress).toBe(FAKE_ADDRESS);
    expect((await page()).html).toContain(
      `<span data-current-address="">${FAKE_ADDRESS}</span>`
    );
  });

  it('completes with the code, ends the other sessions and refresh tokens, and renews the console’s sign-in', async () => {
    const { start, confirm, post, realm, browser, page } = await signedIn();
    await start(NEW);
    const code = String(realm.addressCodeOf(PERSON_SUBJECT));
    const refreshTokens = realm
      .issuedTokens()
      .filter((token) => token.startsWith('fake-refresh'));

    const confirmed = await confirm(code);
    expect(confirmed.body.kind).toBe('renewSignIn');
    const url = urlOf(confirmed.body);
    expect(new URL(url, CONSOLE_ORIGIN).searchParams.has('maxAge')).toBe(false);
    expect(url).not.toContain(code);
    expect(decodeURIComponent(url)).not.toContain(NEW);
    expect(realm.addressesOf(PERSON_SUBJECT)).toEqual({
      signInAddress: NEW,
      contactAddress: NEW,
    });
    // The other sessions ended; this browser's stays. Every refresh token ended, the console's too.
    const live = realm.liveSessions(PERSON_SUBJECT);
    expect(live).toEqual([realm.browserSession(PERSON_SUBJECT)]);
    expect(live).not.toContain(PHONE_SESSION_ID);
    expect(live).not.toContain(LAPTOP_SESSION_ID);
    expect(refreshTokens.some((token) => realm.refreshTokenLive(token))).toBe(
      false
    );
    // The old address is told.
    expect(realm.mailbox().at(-1)).toEqual({
      to: FAKE_ADDRESS,
      account: PERSON_SUBJECT,
      kind: 'address-changed',
    });

    const back = await browser.signIn(url);
    expect(back.headers.get('location')).toBe(
      `${PATH}?renewed=${keptIdOf(url)}`
    );
    expect(
      (await post({ action: 'resume', id: keptIdOf(url), confirmed: true }))
        .body
    ).toEqual({
      kind: 'done',
      name: 'addressChange.confirm',
      data: {
        signInAddress: NEW,
        contactAddress: NEW,
        signInAddressChange: 'allowed',
      },
    });
    expect((await page()).html).toContain(
      `<span data-current-address="">${NEW}</span>`
    );
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'POST',
        path: '/address-change/confirm',
        body: undefined,
      },
    ]);
  });

  it('answers an address another account holds as it answers a free one, and tells that account instead', async () => {
    const { start, confirm, realm } = await signedIn();
    const free = await start(NEW);
    const taken = await start(OTHER_ADDRESS);
    const shape = (result: ActionResult) => ({
      ...result,
      data: {
        ...(result as { data: Record<string, unknown> }).data,
        address: '',
        expiresAt: '',
      },
    });
    expect(shape(taken.body)).toEqual(shape(free.body));
    expect(taken.status).toBe(free.status);
    expect(realm.addressCodeOf(PERSON_SUBJECT)).toBeUndefined();
    expect(realm.mailbox().at(-1)).toEqual({
      to: OTHER_ADDRESS,
      account: OTHER_SUBJECT,
      kind: 'account-exists',
    });
    // No code went out, so none completes it: the account is never linked to the other.
    expect((await confirm('12345678')).body).toMatchObject({
      code: 'invalid_code',
    });
    expect(realm.addressesOf(PERSON_SUBJECT).signInAddress).toBe(FAKE_ADDRESS);
  });

  it('says a wrong code, and ends the change at the fifth', async () => {
    const { start, confirm, realm } = await signedIn();
    await start(NEW);
    const code = String(realm.addressCodeOf(PERSON_SUBJECT));
    const wrong = code === '00000000' ? '11111111' : '00000000';
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      expect((await confirm(wrong)).body, `attempt ${attempt}`).toEqual(
        expect.objectContaining({
          kind: 'refused',
          status: 400,
          code: 'invalid_code',
          name: 'addressChange.confirm',
        })
      );
    }
    expect((await confirm(code)).body).toMatchObject({
      status: 404,
      code: 'not_found',
    });
    expect(realm.changes()).toEqual([]);
  });

  it('refuses the address the account has, a realm that blocks the change, and too many codes', async () => {
    const { start, realm } = await signedIn();
    expect((await start(FAKE_ADDRESS.toUpperCase())).body).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'conflict',
      name: 'addressChange.start',
    });
    realm.blockAddressChanges(true);
    expect((await start(NEW)).body).toMatchObject({
      status: 403,
      code: 'disabled_by_realm',
    });
    realm.blockAddressChanges(false);
    for (let sent = 0; sent < FAKE_ADDRESS_CODE_CAP; sent += 1) {
      expect((await start(`n${sent}@example.org`)).body.kind).toBe('done');
    }
    expect((await start(NEW)).body).toMatchObject({
      status: 429,
      code: 'too_many_requests',
    });
    expect(realm.mailbox()).toHaveLength(FAKE_ADDRESS_CODE_CAP);
  });

  it('refuses the code once another account took the address, or the realm blocked the change', async () => {
    const { start, confirm, realm } = await signedIn();
    await start(NEW);
    realm.setAddresses(OTHER_SUBJECT, {
      signInAddress: NEW,
      contactAddress: NEW,
    });
    expect(
      (await confirm(String(realm.addressCodeOf(PERSON_SUBJECT)))).body
    ).toMatchObject({
      status: 409,
      code: 'conflict',
      name: 'addressChange.confirm',
    });
    await start('another@example.org');
    realm.blockAddressChanges(true);
    expect(
      (await confirm(String(realm.addressCodeOf(PERSON_SUBJECT)))).body
    ).toMatchObject({
      status: 403,
      code: 'disabled_by_realm',
    });
    expect(realm.addressesOf(PERSON_SUBJECT).signInAddress).toBe(FAKE_ADDRESS);
  });

  it('takes an address and a code alone, each as the contract states it, before any call', async () => {
    const { post, realm } = await signedIn();
    const before = realm.requests.length;
    for (const [name, input] of [
      ['addressChange.start', undefined],
      ['addressChange.start', { address: 'not an address' }],
      ['addressChange.start', { address: NEW, use: 'contact' }],
      ['addressChange.start', { address: `${'a'.repeat(250)}@example.org` }],
      ['addressChange.confirm', { code: '1234567' }],
      ['addressChange.confirm', { code: '1234 5678' }],
      ['addressChange.confirm', { code: 12345678 }],
      ['addressChange.confirm', { code: '12345678', address: NEW }],
    ] as const) {
      expect(
        (await post({ action: 'run', name, input })).body,
        `${name} ${JSON.stringify(input)}`
      ).toEqual({ kind: 'refused', status: 400, code: 'bad_request' });
    }
    expect(realm.requests.length).toBe(before);
  });
});

describe('a contact address', () => {
  it('is added to a passkey-only account with the code, ends no session, and needs no renewal', async () => {
    const { start, confirm, realm, page } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, PASSKEY_ONLY);
    expect((await page()).html).toContain(
      `<span data-current-address="">${escaped(en.t('account.address.current.none'))}</span>`
    );
    expect((await start(NEW)).body).toMatchObject({
      kind: 'done',
      data: { use: 'contact' },
    });
    const sessions = realm.liveSessions(PERSON_SUBJECT);
    expect(
      (await confirm(String(realm.addressCodeOf(PERSON_SUBJECT)))).body
    ).toEqual({
      kind: 'done',
      name: 'addressChange.confirm',
      data: {
        signInAddress: null,
        contactAddress: NEW,
        signInAddressChange: 'allowed',
      },
    });
    expect(realm.liveSessions(PERSON_SUBJECT)).toEqual(sessions);
    // No old address, so no notice but the code's.
    expect(realm.mailbox().map((mail) => mail.kind)).toEqual(['address-code']);
    expect((await page('/profile')).html).toContain(
      'data-profile-email="contact"'
    );
  });

  it('is never blocked by the realm', async () => {
    const { start, realm } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, PASSKEY_ONLY);
    realm.blockAddressChanges(true);
    expect((await start(NEW)).body).toMatchObject({
      kind: 'done',
      data: { use: 'contact' },
    });
  });
});

describe('the fresh sign-in', () => {
  it('asks a start for a sign-in with time left for the code, then starts on the resume', async () => {
    const { start, post, realm, browser } = await signedIn();
    // Four minutes ago: the account API would start, but too little would be left to confirm.
    realm.backdateSignIns(240);
    await browser.signIn();
    realm.backdateSignIns(0);
    const run = await start(NEW);
    expect(run.body.kind).toBe('signInAgain');
    expect(maxAgeOf(run.body)).toBe('120');
    expect(decodeURIComponent(urlOf(run.body))).not.toContain(NEW);
    expect(realm.mailbox()).toEqual([]);

    await browser.signIn(urlOf(run.body));
    const resumed = await post({
      action: 'resume',
      id: keptIdOf(urlOf(run.body)),
      confirmed: true,
    });
    expect(resumed.cacheControl).toBe('no-store');
    expect(resumed.body).toMatchObject({
      kind: 'done',
      name: 'addressChange.start',
      data: { use: 'sign_in', address: NEW },
    });
    expect(realm.mailbox()).toHaveLength(1);
  });

  it('keeps a code whose sign-in grew too old for the new sign-in, and runs it once on the resume', async () => {
    const { start, confirm, post, realm, browser, app } = await signedIn();
    await start(NEW);
    const code = String(realm.addressCodeOf(PERSON_SUBJECT));
    realm.ageSignIn(600);
    const run = await confirm(code);
    expect(run.body.kind).toBe('signInAgain');
    expect(maxAgeOf(run.body)).toBe('300');
    expect(urlOf(run.body)).not.toContain(code);
    expect(realm.changes()).toEqual([]);
    // Nothing new is mailed for the sign-in: the code still works.
    expect(realm.mailbox()).toHaveLength(1);

    await browser.signIn(urlOf(run.body));
    const resumed = await post({
      action: 'resume',
      id: keptIdOf(urlOf(run.body)),
      confirmed: true,
    });
    // Done, and the console's own refresh token with it: the sign-in is renewed.
    expect(resumed.body.kind).toBe('renewSignIn');
    expect(realm.addressesOf(PERSON_SUBJECT).signInAddress).toBe(NEW);
    expect(
      (
        await post({
          action: 'resume',
          id: keptIdOf(urlOf(run.body)),
          confirmed: true,
        })
      ).body
    ).toEqual({
      kind: 'closed',
    });
    const logged = JSON.stringify(app.logged);
    expect(logged).not.toContain(code);
    expect(logged).not.toContain(NEW);
  });

  it('runs a kept code only in the browser that kept it', async () => {
    const { start, confirm, realm, newBrowser } = await signedIn();
    await start(NEW);
    realm.ageSignIn(600);
    const run = await confirm(String(realm.addressCodeOf(PERSON_SUBJECT)));
    const theirs = newBrowser();
    await theirs.signIn(urlOf(run.body));
    const resumed = await theirs.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrfValue(
          TEST_SESSION_SECRET,
          theirs.cookies.get(SESSION_COOKIE) ?? ''
        ),
        returnTo: PATH,
        action: 'resume',
        confirmed: true,
        id: keptIdOf(urlOf(run.body)),
      }),
    });
    expect(await resumed.json()).toEqual({ kind: 'closed' });
    expect(realm.changes()).toEqual([]);
  });
});

describe('the new address and the code', () => {
  it('stay out of the logs, the realm’s addresses and every page’s HTML', async () => {
    const { start, confirm, realm, app, page, browser, post } =
      await signedIn();
    await start(NEW);
    const code = String(realm.addressCodeOf(PERSON_SUBJECT));
    const html = [
      (await page()).html,
      (await page('/profile')).html,
      (await page('/')).html,
    ];
    for (const value of [NEW, code]) {
      for (const shown of html) expect(shown).not.toContain(value);
      expect(
        realm.requests.some((request) => request.url.includes(value))
      ).toBe(false);
    }
    const confirmed = await confirm(code);
    await browser.signIn(urlOf(confirmed.body));
    await post({ action: 'resume', id: keptIdOf(urlOf(confirmed.body)) });
    const logged = JSON.stringify(app.logged);
    expect(logged).not.toContain(NEW);
    expect(logged).not.toContain(code);
    expect(realm.requests.some((request) => request.url.includes(code))).toBe(
      false
    );
  });
});
