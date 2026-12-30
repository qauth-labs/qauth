import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  DEFAULT_SIGN_IN_METHODS,
  FAKE_LISTED_PASSWORD,
  FAKE_PASSWORD,
  FAKE_PASSWORD_SET_AT,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE, TRACE_ID } from './testing/render';
import {
  createSignedInApp,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * THE SIGN-IN AND SECURITY SECTION (#685, ACC-04), signed in to the fake
 * realm through the console's own sign-in, with the console's own actions:
 * the page for each account state, and the password change through the
 * fresh-authentication challenge and the renewal of the console's sign-in.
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

/** A new password the fake realm takes: long enough and on no list. */
const NEW_PASSWORD = 'quiet lantern under a violet harbour';

async function signedIn() {
  // No actions of the tests': the console's own, `password.change` among them.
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
        returnTo: '/security',
        ...body,
      }),
    });
    return {
      status: response.status,
      body: (await response.json()) as ActionResult,
    };
  };
  const page = async (path = '/security') => {
    const response = await setup.browser.fetch(path);
    return { status: response.status, html: await response.text() };
  };
  return { ...setup, post, page };
}

/** The `resume` id a console sign-in URL comes back with. */
function resumeIdOf(url: string): string {
  const back = new URL(url, CONSOLE_ORIGIN).searchParams.get('returnTo') ?? '';
  const params = new URL(back, CONSOLE_ORIGIN).searchParams;
  return params.get('resume') ?? params.get('renewed') ?? '';
}

describe('the sign-in and security page', () => {
  it('shows a password-only account its password, its change and a passkey to add', async () => {
    const { page } = await signedIn();
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toContain(
      `<title>${escaped(en.t('account.nav.security'))} · Account</title>`
    );
    expect(html).toContain('<a href="/security" aria-current="page">');
    expect(html).toContain('data-method="password"');
    // The date the password was set, in UTC on the server.
    expect(html).toContain(`<time dateTime="${FAKE_PASSWORD_SET_AT}">`);
    expect(html).toContain(
      escaped(
        en.t('account.security.password.status.changed', {
          time: 'August 14, 2026',
        })
      )
    );
    expect(html).toContain('<a class="');
    expect(html).toMatch(/href="#change-password"/);
    // No passkey, where the realm offers them: the empty state, which suggests one.
    expect(html).toContain('data-empty-state="passkeys"');
    expect(html).toContain(
      escaped(en.t('account.security.passkeys.suggestion'))
    );
    expect(html).toMatch(/href="\/security\/passkeys"[^>]*>Add a passkey</);
    expect(html).toContain('data-method="authenticator-app"');
    expect(html).toMatch(
      /href="\/security\/authenticator-app"[^>]*>Set up an authenticator app</
    );
    // Recovery codes come with a passkey or an app: none yet.
    expect(html).not.toContain('data-method="recovery-codes"');
    // The change, with the rule under the new password before anything is sent.
    expect(html).toContain('data-password-change=""');
    expect(html).toContain(escaped(en.t('account.security.password.lead')));
    expect(html).toContain(
      escaped(en.t('account.security.password.rule', { min: 15, max: 256 }))
    );
    expect(html).toMatch(
      /<input[^>]*id="current-password"[^>]*autoComplete="current-password"/i
    );
    expect(html).toMatch(
      /<input[^>]*id="new-password"[^>]*autoComplete="new-password"/i
    );
    expect(html).toMatch(/aria-describedby="new-password-rule"/);
    // Without its script, the form posts to the action route, never to a URL.
    const form =
      /<form [^>]*>/.exec(
        html.slice(html.indexOf('data-password-change'))
      )?.[0] ?? '';
    expect(form).toContain('method="post"');
    expect(form).toContain('action="/actions/account"');
    const code = readPage(html);
    for (const script of code.scripts) expect(script.nonce).toBe(NONCE);
    expect(code.inlineStyles).toEqual([]);
  });

  it('shows a passkey-only account no password block, and its passkey to manage', async () => {
    const { page, realm } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      password: {
        ...DEFAULT_SIGN_IN_METHODS.password,
        set: false,
        changedAt: null,
      },
      passkeys: { count: 1, available: true },
      recoveryCodes: { remaining: 10 },
      hasContactAddress: false,
      freshAuthenticationFactor: 'pop',
    });
    const { html } = await page();
    expect(html).not.toContain('data-method="password"');
    expect(html).not.toContain('data-password-change');
    expect(html).not.toContain('id="current-password"');
    expect(html).not.toContain('data-empty-state');
    expect(html).toContain(
      escaped(en.t('account.security.passkeys.status', { count: 1 }))
    );
    expect(html).toMatch(/href="\/security\/passkeys"[^>]*>Manage passkeys</);
    expect(html).toContain(
      escaped(en.t('account.security.recovery-codes.status', { count: 10 }))
    );
  });

  it('shows an account with an authenticator app, and one with passkeys, each with its status', async () => {
    const { page, realm } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      password: { ...DEFAULT_SIGN_IN_METHODS.password, changedAt: null },
      passkeys: { count: 0, available: false },
      totp: { enabled: true },
      recoveryCodes: { remaining: 0 },
      freshAuthenticationFactor: 'otp',
    });
    let { html } = await page();
    expect(html).toContain(
      escaped(en.t('account.security.password.status.set'))
    );
    // Passkeys not offered, and none held: no entry, and nothing suggested.
    expect(html).not.toContain('data-method="passkeys"');
    expect(html).toMatch(
      /href="\/security\/authenticator-app"[^>]*>Manage the authenticator app</
    );
    expect(html).toContain(escaped(en.t('account.security.totp.on')));
    expect(html).toContain(
      escaped(en.t('account.security.recovery-codes.status', { count: 0 }))
    );

    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      passkeys: { count: 3, available: true },
      recoveryCodes: { remaining: 1 },
    });
    ({ html } = await page());
    expect(html).toContain(
      escaped(en.t('account.security.passkeys.status', { count: 3 }))
    );
    expect(html).not.toContain('data-empty-state');
    expect(html).toContain('data-password-change=""');
  });

  it('shows its error state with the trace id when the account API fails, and no preview outside the checks', async () => {
    const { page, realm, app } = await signedIn();
    expect((await page('/security?state=passkey-only')).html).toContain(
      'data-method="password"'
    );
    realm.failAccountApi({ status: 503 });
    const { status, html } = await page();
    expect(status).toBe(500);
    expect(html).toContain('data-section-state="error"');
    expect(html).toContain(TRACE_ID);
    expect(html).toContain('<nav');
    expect(html).not.toContain('service_unavailable');
    expect(app.logged.some((line) => line.level === 'error')).toBe(true);
  });

  it('sends a browser whose token the account API no longer takes to the signed-out page', async () => {
    const { browser, realm } = await signedIn();
    realm.failAccountApi({ status: 401 });
    const response = await browser.fetch('/security');
    expect(response.status).toBe(307);
    expect(response.headers.get('location')).toBe('/signed-out');
  });

  it('gives each method its own page, under the section', async () => {
    const { page } = await signedIn();
    // Each page is built: the passkeys' (#686, `passkeys.test.ts`), the
    // authenticator app's and the recovery codes' (#687,
    // `authenticator-app.test.ts`, `recovery-codes.test.ts`).
    for (const [path, name] of [
      ['/security/passkeys', 'account.security.passkeys.name'],
      ['/security/authenticator-app', 'account.security.totp.name'],
      ['/security/recovery-codes', 'account.security.recovery-codes.name'],
    ] as const) {
      const { status, html } = await page(path);
      expect(status, path).toBe(200);
      expect(html, path).toContain(
        `<title>${escaped(en.t(name))} · Account</title>`
      );
      expect(html, path).toContain('<a href="/security" aria-current="page">');
      expect(html, path).toMatch(
        /href="\/security"[^>]*>Back to sign-in and security</
      );
      expect(html, path).not.toContain('data-section-state="empty"');
    }
  });
});

describe('the password change', () => {
  it('changes it, then renews the console’s own sign-in, which the change ended', async () => {
    const { post, browser, realm, page } = await signedIn();
    const oldSession = browser.cookies.get(SESSION_COOKIE);
    const run = await post({
      action: 'run',
      name: 'password.change',
      input: { currentPassword: FAKE_PASSWORD, newPassword: NEW_PASSWORD },
    });
    expect(run.status).toBe(200);
    expect(run.body.kind).toBe('renewSignIn');
    expect(realm.passwordOf(PERSON_SUBJECT)).toBe(NEW_PASSWORD);
    const url = (run.body as { url: string }).url;
    // The console's sign-in, asking the realm for nothing more: its session answers.
    const login = new URL(url, CONSOLE_ORIGIN);
    expect(login.pathname).toBe('/auth/login');
    expect(login.searchParams.has('maxAge')).toBe(false);
    expect(url).not.toContain(NEW_PASSWORD.split(' ')[0]);
    // No password in the answer.
    expect(JSON.stringify(run.body)).not.toContain(FAKE_PASSWORD);

    const back = await browser.signIn(url);
    expect(back.status).toBe(303);
    expect(back.headers.get('location')).toBe(
      `/security?renewed=${resumeIdOf(url)}`
    );
    expect(browser.cookies.get(SESSION_COOKIE)).not.toBe(oldSession);
    // Back on the page, the shell reads the result, once.
    const resumed = await post({
      action: 'resume',
      id: resumeIdOf(url),
      confirmed: true,
    });
    expect(resumed.body).toEqual({
      kind: 'done',
      name: 'password.change',
      data: null,
    });
    expect(
      (await post({ action: 'resume', id: resumeIdOf(url), confirmed: true }))
        .body
    ).toEqual({
      kind: 'closed',
    });
    // The new session reads the account: the password's new time.
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).not.toContain(`<time dateTime="${FAKE_PASSWORD_SET_AT}">`);
    expect(realm.changes()).toHaveLength(1);
  });

  it('asks for a recent sign-in first, then renews the sign-in after the change', async () => {
    const { post, browser, realm } = await signedIn();
    realm.ageSignIn(600);
    const challenged = await post({
      action: 'run',
      name: 'password.change',
      input: { currentPassword: FAKE_PASSWORD, newPassword: NEW_PASSWORD },
    });
    expect(challenged.body.kind).toBe('signInAgain');
    expect((challenged.body as { url: string }).url).toContain('maxAge=300');
    expect(realm.changes()).toEqual([]);
    await browser.signIn((challenged.body as { url: string }).url);
    const resumed = await post({
      action: 'resume',
      confirmed: true,
      id: resumeIdOf((challenged.body as { url: string }).url),
    });
    expect(resumed.body.kind).toBe('renewSignIn');
    expect(realm.passwordOf(PERSON_SUBJECT)).toBe(NEW_PASSWORD);
    const url = (resumed.body as { url: string }).url;
    await browser.signIn(url);
    expect(
      (await post({ action: 'resume', id: resumeIdOf(url), confirmed: true }))
        .body
    ).toEqual({
      kind: 'done',
      name: 'password.change',
      data: null,
    });
  });

  it('says why it refused: a wrong current password, a short new one, a listed one', async () => {
    const { post, realm } = await signedIn();
    const change = (currentPassword: string, newPassword: string) =>
      post({
        action: 'run',
        name: 'password.change',
        input: { currentPassword, newPassword },
      });
    expect((await change('not the password', NEW_PASSWORD)).body).toMatchObject(
      {
        kind: 'refused',
        status: 400,
        code: 'invalid_current_password',
        name: 'password.change',
      }
    );
    expect((await change(FAKE_PASSWORD, 'short')).body).toMatchObject({
      kind: 'refused',
      status: 422,
      code: 'weak_password',
      reasons: ['too_short'],
    });
    expect(
      (await change(FAKE_PASSWORD, FAKE_LISTED_PASSWORD)).body
    ).toMatchObject({
      kind: 'refused',
      status: 422,
      code: 'weak_password',
      reasons: ['breached'],
    });
    expect(realm.changes()).toEqual([]);
    expect(realm.passwordOf(PERSON_SUBJECT)).toBe(FAKE_PASSWORD);
  });

  it('takes two passwords and nothing else, before the account API is called', async () => {
    const { post, realm } = await signedIn();
    const before = realm.requests.length;
    for (const input of [
      undefined,
      { currentPassword: FAKE_PASSWORD },
      { currentPassword: FAKE_PASSWORD, newPassword: '' },
      { currentPassword: FAKE_PASSWORD, newPassword: 'x'.repeat(257) },
      {
        currentPassword: FAKE_PASSWORD,
        newPassword: NEW_PASSWORD,
        extra: true,
      },
      { currentPassword: 1, newPassword: NEW_PASSWORD },
    ]) {
      expect(
        (await post({ action: 'run', name: 'password.change', input })).body,
        JSON.stringify(input)
      ).toEqual({ kind: 'refused', status: 400, code: 'bad_request' });
    }
    expect(realm.requests.length).toBe(before);
  });
});
