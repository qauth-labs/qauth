import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  DEFAULT_SIGN_IN_METHODS,
  type FakePasskey,
  fakeTotpCode,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE AUTHENTICATOR APP PAGE (#687, ACC-07), signed in to the fake realm
 * through the console's own sign-in, with the console's own actions: a
 * set-up that binds only after a valid first code, and the removal, each
 * after the recent sign-in the account API asks for (ACC-02). The fake realm
 * answers the account API's authenticator app as QAuth does.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';
const PATH = '/security/authenticator-app';

const PHONE: FakePasskey = {
  id: '019a2b3c-4d5e-7f60-8a9b-0c1d2e3f4a5b',
  nickname: 'Phone',
  backedUp: true,
  createdAt: '2026-10-02T09:30:00Z',
  lastUsedAt: null,
};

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
  /** Start a set-up and answer its secret. */
  const enrol = async () => {
    const started = await post({ action: 'run', name: 'totp.enrol' });
    expect(started.body.kind).toBe('done');
    return (started.body as { readonly data: { readonly secret: string } }).data
      .secret;
  };
  return { ...setup, post, page, enrol };
}

/** The `resume` id a console sign-in URL comes back with. */
function resumeIdOf(url: string): string {
  const back = new URL(url, CONSOLE_ORIGIN).searchParams.get('returnTo') ?? '';
  return new URL(back, CONSOLE_ORIGIN).searchParams.get('resume') ?? '';
}

const urlOf = (result: ActionResult) =>
  (result as { readonly url: string }).url;

describe('the authenticator app page', () => {
  it('offers a set-up when the account has no app, which needs JavaScript', async () => {
    const { page } = await signedIn();
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toContain(
      `<title>${escaped(en.t('account.security.totp.name'))} · Account</title>`
    );
    expect(html).toContain('data-totp-status="off"');
    expect(html).toContain(escaped(en.t('account.totp.set-up.heading')));
    expect(html).toContain(escaped(en.t('account.totp.set-up.needs-script')));
    expect(html).not.toContain('data-totp-remove');
    expect(html).not.toContain('data-section-state="empty"');
  });

  it('offers to remove the app the account has', async () => {
    const { page, realm } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      totp: { enabled: true },
    });
    const { html } = await page();
    expect(html).toContain('data-totp-status="on"');
    expect(html).toContain('data-totp-remove');
    expect(html).not.toContain('data-totp-set-up=""');
  });

  it('shows its error state when the account API fails, and signs out a token it no longer takes', async () => {
    const { page, realm, browser } = await signedIn();
    realm.failAccountApi({ status: 503 });
    expect((await page()).html).toContain('data-section-state="error"');
    realm.failAccountApi({ status: 401 });
    const response = await browser.fetch(PATH);
    expect(response.status).toBe(307);
    expect(response.headers.get('location')).toBe('/signed-out');
  });
});

describe('setting up an authenticator app', () => {
  it('binds the secret only after a valid first code, and answers the first recovery codes once', async () => {
    const { post, realm, page } = await signedIn();
    const started = await post({ action: 'run', name: 'totp.enrol' });
    expect(started.status).toBe(200);
    // The secret is the action's answer alone, which no cache keeps.
    expect(started.cacheControl).toBe('no-store');
    expect(started.body).toMatchObject({ kind: 'done', name: 'totp.enrol' });
    const data = (started.body as { readonly data: Record<string, unknown> })
      .data;
    expect(data['secret']).toMatch(/^[A-Z2-7]{32}$/);
    expect(data['secret']).toBe(realm.totpEnrolmentOf(PERSON_SUBJECT));
    expect(data['qr']).toMatchObject({ size: expect.any(Number) });
    expect((data['qr'] as { readonly path: string }).path).toMatch(
      /^(?:M\d+,\d+h\d+v1h-\d+z)+$/
    );
    // The otpauth URI is drawn on the console's server: no URI, link or address carries it.
    expect(JSON.stringify(started.body)).not.toContain('otpauth://');
    expect(Object.keys(data).sort()).toEqual(['expiresAt', 'qr', 'secret']);
    // Nothing is bound yet.
    expect(realm.changes()).toEqual([]);
    expect((await page()).html).toContain('data-totp-status="off"');

    // A wrong code binds nothing, and the same set-up waits for another.
    const secret = String(data['secret']);
    const right = fakeTotpCode(secret);
    const wrong = right === '000000' ? '111111' : '000000';
    expect(
      (
        await post({
          action: 'run',
          name: 'totp.confirm',
          input: { code: wrong },
        })
      ).body
    ).toEqual(
      expect.objectContaining({
        kind: 'refused',
        status: 400,
        code: 'invalid_code',
        name: 'totp.confirm',
      })
    );
    expect(realm.changes()).toEqual([]);
    expect(realm.totpEnrolmentOf(PERSON_SUBJECT)).toBe(secret);

    const confirmed = await post({
      action: 'run',
      name: 'totp.confirm',
      input: { code: right },
    });
    expect(confirmed.cacheControl).toBe('no-store');
    expect(confirmed.body).toMatchObject({
      kind: 'done',
      name: 'totp.confirm',
    });
    const answer = (
      confirmed.body as { readonly data: Record<string, unknown> }
    ).data;
    expect(answer['enabledAt']).toEqual(expect.any(String));
    // The account's first second factor: its first recovery codes, once.
    expect(answer['recoveryCodes']).toEqual({
      codes: [...realm.recoveryCodesOf(PERSON_SUBJECT)],
      issuedAt: expect.any(String),
    });
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'POST',
        path: '/totp/enrollment/confirm',
        body: undefined,
      },
    ]);
    expect((await page()).html).toContain('data-totp-status="on"');

    // A second set-up of an account with an app is refused.
    await expect(
      post({ action: 'run', name: 'totp.enrol' })
    ).resolves.toMatchObject({
      body: {
        kind: 'refused',
        status: 409,
        code: 'conflict',
        name: 'totp.enrol',
      },
    });
  });

  it('answers no recovery codes when the account had a passkey already', async () => {
    const { post, realm, enrol } = await signedIn();
    realm.setPasskeys(PERSON_SUBJECT, [PHONE]);
    const secret = await enrol();
    const confirmed = await post({
      action: 'run',
      name: 'totp.confirm',
      input: { code: fakeTotpCode(secret) },
    });
    expect(confirmed.body).toMatchObject({ kind: 'done' });
    expect(
      (confirmed.body as { readonly data: Record<string, unknown> }).data
    ).not.toHaveProperty('recoveryCodes');
  });

  it('asks a sign-in with time left for the set-up first, then starts it on the resume', async () => {
    const { post, realm, browser } = await signedIn();
    // Four minutes ago: the account API would start, but too little would be left to confirm.
    realm.backdateSignIns(240);
    await browser.signIn();
    realm.backdateSignIns(0);
    const run = await post({ action: 'run', name: 'totp.enrol' });
    expect(run.body.kind).toBe('signInAgain');
    const url = urlOf(run.body);
    expect(new URL(url, CONSOLE_ORIGIN).searchParams.get('maxAge')).toBe('120');
    expect(realm.totpEnrolmentOf(PERSON_SUBJECT)).toBeUndefined();

    await browser.signIn(url);
    const resumed = await post({
      action: 'resume',
      id: resumeIdOf(url),
      confirmed: true,
    });
    expect(resumed.cacheControl).toBe('no-store');
    expect(resumed.body).toMatchObject({ kind: 'done', name: 'totp.enrol' });
    expect(
      (resumed.body as { readonly data: { readonly secret: string } }).data
        .secret
    ).toBe(realm.totpEnrolmentOf(PERSON_SUBJECT));
  });

  it('starts it on its own page alone, whatever page the sign-in was asked from (#1838)', async () => {
    const { post, realm, browser } = await signedIn();
    realm.ageSignIn(600);
    const run = await post({
      action: 'run',
      name: 'totp.enrol',
      returnTo: '/',
    });
    const url = urlOf(run.body);
    const id = resumeIdOf(url);
    const back = await browser.signIn(url);
    expect(back.headers.get('location')).toBe(`${PATH}?resume=${id}`);

    const resume = { action: 'resume', id, confirmed: true };
    expect((await post({ ...resume, returnTo: '/' })).body).toEqual({
      kind: 'openPage',
      url: `${PATH}?resume=${id}`,
    });
    expect(realm.totpEnrolmentOf(PERSON_SUBJECT)).toBeUndefined();
    expect((await post(resume)).body).toMatchObject({
      kind: 'done',
      name: 'totp.enrol',
    });
  });

  it('gives a stale sign-in the account API’s challenge on the start', async () => {
    const { post, realm } = await signedIn();
    realm.ageSignIn(600);
    const run = await post({ action: 'run', name: 'totp.enrol' });
    expect(run.body.kind).toBe('signInAgain');
    expect(
      new URL(urlOf(run.body), CONSOLE_ORIGIN).searchParams.get('maxAge')
    ).toBe('300');
    expect(realm.totpEnrolmentOf(PERSON_SUBJECT)).toBeUndefined();
  });

  it('refuses a first code whose sign-in grew too old, and keeps nothing of it', async () => {
    const { post, realm, enrol, app } = await signedIn();
    const secret = await enrol();
    realm.ageSignIn(600);
    const code = fakeTotpCode(secret);
    const refused = await post({
      action: 'run',
      name: 'totp.confirm',
      input: { code },
    });
    expect(refused.body).toEqual({
      kind: 'refused',
      status: 401,
      code: 'insufficient_user_authentication',
      name: 'totp.confirm',
    });
    expect(realm.changes()).toEqual([]);
    // Nothing waits for a sign-in, so nothing could replay the code.
    expect(JSON.stringify(refused.body)).not.toContain('resume');
    expect(JSON.stringify(app.logged)).not.toContain(code);
  });

  it('says a set-up lapsed, or never started, as not found', async () => {
    const { post } = await signedIn();
    await expect(
      post({ action: 'run', name: 'totp.confirm', input: { code: '123456' } })
    ).resolves.toMatchObject({
      body: { kind: 'refused', status: 404, code: 'not_found' },
    });
  });

  it('takes the first code alone, as six digits, before any call', async () => {
    const { post, realm } = await signedIn();
    const before = realm.requests.length;
    for (const input of [
      { code: '12345' },
      { code: '1234567' },
      { code: '12345a' },
      { code: '123 456' },
      { code: 123456 },
      { code: '123456', emailCode: '123456' },
      {},
    ]) {
      expect(
        (await post({ action: 'run', name: 'totp.confirm', input })).body,
        JSON.stringify(input)
      ).toEqual({
        kind: 'refused',
        status: 400,
        code: 'bad_request',
      });
    }
    expect(realm.requests.length).toBe(before);
  });

  it('keeps the secret and the codes out of the logs, the realm’s addresses and the page', async () => {
    const { post, realm, enrol, app, page } = await signedIn();
    const secret = await enrol();
    const confirmed = await post({
      action: 'run',
      name: 'totp.confirm',
      input: { code: fakeTotpCode(secret) },
    });
    const codes = realm.recoveryCodesOf(PERSON_SUBJECT);
    expect(codes).toHaveLength(10);
    expect(JSON.stringify(confirmed.body)).toContain(codes[0]);
    const { html } = await page();
    const logged = JSON.stringify(app.logged);
    for (const value of [secret, ...codes]) {
      expect(logged).not.toContain(value);
      expect(html).not.toContain(value);
      expect(
        realm.requests.some((request) => request.url.includes(value))
      ).toBe(false);
    }
  });
});

describe('removing the authenticator app', () => {
  it('removes it after the recent sign-in the account API asks for, on the resume', async () => {
    const { post, realm, browser, page } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      totp: { enabled: true },
    });
    realm.ageSignIn(600);
    const run = await post({ action: 'run', name: 'totp.remove' });
    expect(run.body.kind).toBe('signInAgain');
    const url = urlOf(run.body);
    expect(new URL(url, CONSOLE_ORIGIN).searchParams.get('maxAge')).toBe('300');
    expect(realm.changes()).toEqual([]);

    await browser.signIn(url);
    expect(
      (await post({ action: 'resume', id: resumeIdOf(url), confirmed: true }))
        .body
    ).toEqual({
      kind: 'done',
      name: 'totp.remove',
      data: { removed: true },
    });
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'DELETE',
        path: '/totp',
        body: undefined,
      },
    ]);
    expect((await page()).html).toContain('data-totp-status="off"');
  });

  it('runs a kept removal only in the browser that kept it, never at another one’s fresh sign-in', async () => {
    // A sign-in left open elsewhere, too old for a removal, keeps one and
    // hands its link to the person, whose own fresh sign-in must not run it.
    const { post, realm, newBrowser } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      totp: { enabled: true },
    });
    realm.ageSignIn(600);
    const run = await post({ action: 'run', name: 'totp.remove' });
    expect(run.body.kind).toBe('signInAgain');
    const url = urlOf(run.body);

    const theirs = newBrowser();
    await theirs.signIn(url);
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
        id: resumeIdOf(url),
      }),
    });
    expect(await resumed.json()).toEqual({ kind: 'closed' });
    expect(realm.changes()).toEqual([]);
  });

  it('refuses the last second factor the realm requires, and says an app already gone', async () => {
    const { post, realm } = await signedIn();
    realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      totp: { enabled: true },
    });
    realm.requireSecondFactor(PERSON_SUBJECT, true);
    expect((await post({ action: 'run', name: 'totp.remove' })).body).toEqual(
      expect.objectContaining({
        kind: 'refused',
        status: 409,
        code: 'second_factor_required',
        name: 'totp.remove',
      })
    );
    expect(realm.changes()).toEqual([]);

    realm.requireSecondFactor(PERSON_SUBJECT, false);
    expect((await post({ action: 'run', name: 'totp.remove' })).body.kind).toBe(
      'done'
    );
    expect((await post({ action: 'run', name: 'totp.remove' })).body).toEqual(
      expect.objectContaining({
        kind: 'refused',
        status: 404,
        code: 'not_found',
        name: 'totp.remove',
      })
    );
  });
});
