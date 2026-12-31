import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  DEFAULT_SIGN_IN_METHODS,
  FAKE_RECOVERY_CODES_ISSUED_AT,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE RECOVERY CODES PAGE (#687, ACC-07), signed in to the fake realm through
 * the console's own sign-in, with the console's own action: how many codes
 * are left, never the codes, and a new set after the recent sign-in the
 * account API asks for (ACC-02), answered once, which stops the old one.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';
const PATH = '/security/recovery-codes';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

/** A person with an authenticator app and `remaining` codes left. */
async function signedIn(remaining = 8) {
  const setup = await createSignedInApp();
  setup.realm.setSignInMethods(PERSON_SUBJECT, {
    ...DEFAULT_SIGN_IN_METHODS,
    totp: { enabled: true },
    recoveryCodes: { remaining },
  });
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
  return { ...setup, post, page };
}

/** The page a console sign-in URL comes back to. */
const backOf = (url: string) =>
  new URL(
    new URL(url, CONSOLE_ORIGIN).searchParams.get('returnTo') ?? '',
    CONSOLE_ORIGIN
  );

/** The `resume` id a console sign-in URL comes back with. */
const resumeIdOf = (url: string) =>
  backOf(url).searchParams.get('resume') ?? '';

const urlOf = (result: ActionResult) =>
  (result as { readonly url: string }).url;

describe('the recovery codes page', () => {
  it('says how many codes are left and when the set was made, never the codes', async () => {
    const { page } = await signedIn(8);
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toContain(
      `<title>${escaped(en.t('account.security.recovery-codes.name'))} · Account</title>`
    );
    expect(html).toContain(
      escaped(en.t('account.security.recovery-codes.status', { count: 8 }))
    );
    expect(html).toContain(
      `<time dateTime="${FAKE_RECOVERY_CODES_ISSUED_AT}">`
    );
    expect(html).toContain('data-regenerate=""');
    expect(html).not.toContain('data-codes=""');
    expect(html).not.toContain(
      escaped(en.t('account.recovery-codes.few-left', { count: 8 }))
    );
    expect(html).not.toContain('data-section-state="empty"');
  });

  it('suggests a new set when few codes are left, or none', async () => {
    expect((await (await signedIn(2)).page()).html).toContain(
      escaped(en.t('account.recovery-codes.few-left', { count: 2 }))
    );
    expect((await (await signedIn(0)).page()).html).toContain(
      escaped(en.t('account.recovery-codes.used-up'))
    );
  });

  it('says the first codes come with a first passkey or app, for an account with neither', async () => {
    const setup = await createSignedInApp();
    await setup.browser.signIn();
    const html = await (await setup.browser.fetch(PATH)).text();
    expect(html).toContain('data-recovery-codes="none"');
    expect(html).toContain(escaped(en.t('account.recovery-codes.none')));
    expect(html).toMatch(/href="\/security\/passkeys"/);
    expect(html).toMatch(/href="\/security\/authenticator-app"/);
    expect(html).not.toContain('data-regenerate');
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

describe('making a new set', () => {
  it('asks for a recent sign-in, then answers the new set once on the resume, which stops the old one', async () => {
    const { post, realm, browser, page, app } = await signedIn();
    // A first set, made with a fresh sign-in.
    const first = await post({
      action: 'run',
      name: 'recoveryCodes.regenerate',
    });
    expect(first.body).toMatchObject({
      kind: 'done',
      name: 'recoveryCodes.regenerate',
    });
    const old = [...realm.recoveryCodesOf(PERSON_SUBJECT)];
    expect(old).toHaveLength(10);

    realm.ageSignIn(600);
    const run = await post({ action: 'run', name: 'recoveryCodes.regenerate' });
    expect(run.body.kind).toBe('signInAgain');
    const url = urlOf(run.body);
    expect(new URL(url, CONSOLE_ORIGIN).searchParams.get('maxAge')).toBe('300');
    expect(realm.recoveryCodesOf(PERSON_SUBJECT)).toEqual(old);

    await browser.signIn(url);
    const resumed = await post({
      action: 'resume',
      id: resumeIdOf(url),
      confirmed: true,
    });
    expect(resumed.cacheControl).toBe('no-store');
    expect(resumed.body).toMatchObject({
      kind: 'done',
      name: 'recoveryCodes.regenerate',
    });
    const set = (
      resumed.body as { readonly data: { codes: string[]; issuedAt: string } }
    ).data;
    expect(set.codes).toEqual([...realm.recoveryCodesOf(PERSON_SUBJECT)]);
    expect(set.codes).toHaveLength(10);
    for (const code of set.codes)
      expect(code).toMatch(/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}$/);
    // The old set is gone: none of its codes is in the new one.
    expect(set.codes.some((code) => old.includes(code))).toBe(false);
    // Once: the resume is spent.
    expect(
      (await post({ action: 'resume', id: resumeIdOf(url), confirmed: true }))
        .body
    ).toEqual({
      kind: 'closed',
    });

    // The page says the new set's count, and shows none of its codes.
    const { html } = await page();
    expect(html).toContain(
      escaped(en.t('account.security.recovery-codes.status', { count: 10 }))
    );
    const logged = JSON.stringify(app.logged);
    for (const code of [...old, ...set.codes]) {
      expect(html).not.toContain(code);
      expect(logged).not.toContain(code);
      expect(realm.requests.some((request) => request.url.includes(code))).toBe(
        false
      );
      expect(url).not.toContain(code);
    }
  });

  // The page's address, as the browser posts it: the overview, one too long, and one no sign-in takes.
  it.each([
    ['another page', '/'],
    ['an address too long to come back to', `${PATH}?q=${'x'.repeat(600)}`],
    ['an address with an unusual character', `${PATH}?q=é`],
  ])(
    'comes back from the new sign-in to the page that shows the codes, posted from %s (#1838)',
    async (_what, returnTo) => {
      const { post, realm, browser, page } = await signedIn();
      realm.ageSignIn(600);
      const run = await post({
        action: 'run',
        name: 'recoveryCodes.regenerate',
        returnTo,
      });
      expect(run.body.kind).toBe('signInAgain');
      const url = urlOf(run.body);
      const id = resumeIdOf(url);
      expect(id).toMatch(/^[A-Za-z0-9_-]{22}$/);
      expect(`${backOf(url).pathname}${backOf(url).search}`).toBe(
        `${PATH}?resume=${id}`
      );

      // The realm signs the person in, and the browser is on that page.
      const back = await browser.signIn(url);
      expect(back.headers.get('location')).toBe(`${PATH}?resume=${id}`);
      expect((await page(`${PATH}?resume=${id}`)).html).toContain(
        'data-recovery-codes=""'
      );
    }
  );

  it('makes no set on a page that cannot show it, and leads to the one that can (#1838)', async () => {
    const { post, realm, browser } = await signedIn();
    realm.ageSignIn(600);
    const run = await post({ action: 'run', name: 'recoveryCodes.regenerate' });
    const url = urlOf(run.body);
    const id = resumeIdOf(url);
    await browser.signIn(url);

    expect(
      (await post({ action: 'resume', id, confirmed: true, returnTo: '/' }))
        .body
    ).toEqual({ kind: 'openPage', url: `${PATH}?resume=${id}` });
    expect(realm.changes()).toEqual([]);

    // On its own page it is asked about, whatever the page's query, and then made.
    const returnTo = `${PATH}?q=${'x'.repeat(600)}`;
    expect((await post({ action: 'resume', id, returnTo })).body).toMatchObject(
      { kind: 'confirm', id, name: 'recoveryCodes.regenerate' }
    );
    expect(realm.changes()).toEqual([]);
    expect(
      (await post({ action: 'resume', id, confirmed: true, returnTo })).body
    ).toMatchObject({
      kind: 'done',
      data: { codes: [...realm.recoveryCodesOf(PERSON_SUBJECT)] },
    });
  });

  it('is refused for an account with no passkey and no authenticator app', async () => {
    const setup = await createSignedInApp();
    await setup.browser.signIn();
    const response = await setup.browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrfValue(
          TEST_SESSION_SECRET,
          setup.browser.cookies.get(SESSION_COOKIE) ?? ''
        ),
        returnTo: PATH,
        action: 'run',
        name: 'recoveryCodes.regenerate',
      }),
    });
    expect(await response.json()).toEqual(
      expect.objectContaining({
        kind: 'refused',
        status: 409,
        code: 'conflict',
        name: 'recoveryCodes.regenerate',
      })
    );
    expect(setup.realm.changes()).toEqual([]);
  });

  it('takes no input', async () => {
    const { post, realm } = await signedIn();
    const before = realm.requests.length;
    expect(
      (
        await post({
          action: 'run',
          name: 'recoveryCodes.regenerate',
          input: { codes: 20 },
        })
      ).body
    ).toMatchObject({ kind: 'done' });
    // An input is ignored, not sent: the regeneration has none.
    expect(realm.requests.slice(before).map((request) => request.body)).toEqual(
      ['']
    );
  });
});
