import { PSEUDO_LOCALE, translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ConsoleProfile } from './components/profile-data';
import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  FAKE_PROFILE,
  FAKE_TRACE_ID,
  OTHER_SUBJECT,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE PROFILE SECTION'S DETAILS, GROUPS AND LANGUAGE (#698), signed in to the
 * fake realm through the console's own sign-in, with the console's own
 * actions: the profile the page shows, a change of it, and the refusals the
 * page is told. The fake realm answers the account API's profile as QAuth
 * does.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');
const SESSION_COOKIE = '__Host-qauth-session';
const PATH = '/profile';

async function signedIn(
  options: { readonly locales?: readonly string[] } = {}
) {
  const setup = await createSignedInApp(options);
  await setup.browser.signIn();
  const csrf = () =>
    csrfValue(
      TEST_SESSION_SECRET,
      setup.browser.cookies.get(SESSION_COOKIE) ?? ''
    );
  const update = async (input: unknown) => {
    const response = await setup.browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({
        csrf: csrf(),
        returnTo: PATH,
        action: 'run',
        name: 'profile.update',
        input,
      }),
    });
    return (await response.json()) as ActionResult;
  };
  const page = async (path = PATH, init?: RequestInit) => {
    const response = await setup.browser.fetch(path, init);
    return { status: response.status, html: await response.text() };
  };
  const choose = (
    locale: string,
    over: { readonly csrf?: string; readonly origin?: string } = {}
  ) =>
    setup.browser.fetch('/actions/language', {
      method: 'POST',
      headers: {
        origin: over.origin ?? CONSOLE_ORIGIN,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: over.csrf ?? csrf(),
        locale,
      }).toString(),
    });
  return { ...setup, update, page, choose };
}

/** The `ETag` the fake realm answers for the profile a person starts with. */
async function firstEtag(realm: Awaited<ReturnType<typeof signedIn>>['realm']) {
  const token = realm
    .issuedTokens()
    .find((candidate) => candidate.startsWith('fake-access-token-'));
  const response = await realm.fetch(
    'https://id.example/account/v1-rc.1/profile',
    {
      headers: { authorization: `Bearer ${token}` },
    }
  );
  return response.headers.get('etag') ?? '';
}

describe('the profile page', () => {
  it('shows the person’s details, those they do not edit and their groups', async () => {
    const { page } = await signedIn();
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toMatch(/<input[^>]*id="profile-nickname"[^>]*value="Ada"/);
    expect(html).toMatch(
      /<input[^>]*type="date"[^>]*id="profile-birthdate"|id="profile-birthdate"[^>]*type="date"/
    );
    expect(html).toContain('data-profile-value="department"');
    expect(html).not.toContain('id="profile-department"');
    expect(html).toContain('Engineering');
    expect(html).toContain('data-profile-email="sign-in"');
    // One language is installed: no picker, and no route for it.
    expect(html).not.toContain('data-profile-language');
  });

  it('shows no block for a person with no details and no groups', async () => {
    const { page, realm } = await signedIn();
    realm.setProfile(PERSON_SUBJECT, { fields: [], groups: [] });
    const { html } = await page();
    expect(html).not.toContain('data-profile-details');
    expect(html).not.toContain('data-profile-fixed');
    expect(html).not.toContain('data-profile-groups');
    expect(html).toContain('data-profile-email="sign-in"');
  });

  it('fails with its error state when the account API answers a profile it cannot read', async () => {
    const { page, realm } = await signedIn();
    realm.setProfile(PERSON_SUBJECT, {
      fields: [],
      groups: undefined as never,
    });
    const { html } = await page();
    expect(html).toContain('data-section-state="error"');
    expect(html).not.toContain('cannot read');
  });
});

describe('a change of the details', () => {
  it('saves the changed values under the version the page read, and answers the next', async () => {
    const { update, realm, page } = await signedIn();
    const etag = await firstEtag(realm);
    const result = await update({
      etag,
      fields: { nickname: 'Countess', website: null },
    });
    expect(result).toMatchObject({ kind: 'done', name: 'profile.update' });
    const { data } = result as { readonly data: ConsoleProfile };
    expect(data.etag).not.toBe(etag);
    expect(data.groups).toEqual(FAKE_PROFILE.groups);
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'PATCH',
        path: '/profile',
        body: { fields: { nickname: 'Countess', website: null } },
      },
    ]);
    expect((await page()).html).toMatch(
      /<input[^>]*id="profile-nickname"[^>]*value="Countess"/
    );
    // Another person's profile is as it was.
    expect(realm.profileOf(OTHER_SUBJECT)).toEqual(FAKE_PROFILE);
  });

  it('names the refused fields and why, never the account API’s own words', async () => {
    const { update, realm } = await signedIn();
    const etag = await firstEtag(realm);
    expect(
      await update({
        etag,
        fields: { website: 'example', department: 'Sales', nobody: 'a' },
      })
    ).toEqual({
      kind: 'refused',
      status: 422,
      code: 'unprocessable_content',
      traceId: FAKE_TRACE_ID,
      name: 'profile.update',
      fieldErrors: [
        { pointer: '/fields/website', reason: 'invalid_format' },
        { pointer: '/fields/department', reason: 'read_only' },
        { pointer: '/fields/nobody', reason: 'unknown' },
      ],
    });
    expect(realm.changes()).toEqual([]);
  });

  it('is refused when the profile changed since the page read it', async () => {
    const { update, realm } = await signedIn();
    const etag = await firstEtag(realm);
    await update({ etag, fields: { nickname: 'Countess' } });
    expect(await update({ etag, fields: { nickname: 'Lady' } })).toMatchObject({
      kind: 'refused',
      status: 412,
      code: 'precondition_failed',
    });
    expect(realm.profileOf(PERSON_SUBJECT).fields[0]?.value).toBe('Countess');
  });

  it('takes a whole profile of long values, and nothing larger or of another shape', async () => {
    const { update, realm } = await signedIn();
    const names = Array.from({ length: 64 }, (_, at) => `detail${at}`);
    const field = FAKE_PROFILE.fields[1];
    if (field === undefined)
      throw new Error('the fake profile has a second field');
    realm.setProfile(PERSON_SUBJECT, {
      fields: names.map((name) => ({ ...field, name, maxLength: 255 })),
      groups: [],
    });
    const fields = Object.fromEntries(
      names.map((name) => [name, 'ü'.repeat(255)])
    );
    expect(
      await update({ etag: await firstEtag(realm), fields })
    ).toMatchObject({ kind: 'done' });
    for (const input of [
      undefined,
      { fields: { nickname: 'a' } },
      { etag: '"a"', fields: {} },
    ]) {
      expect(await update(input)).toMatchObject({
        kind: 'refused',
        status: 400,
      });
    }
  });
});

describe('the language of the console', () => {
  const LOCALES = ['en', PSEUDO_LOCALE];

  it('is the person’s choice from then on, in each of their sessions, and no cookie holds it', async () => {
    const { page, choose, browser, newBrowser } = await signedIn({
      locales: LOCALES,
    });
    const { html } = await page();
    expect(html).toContain('data-profile-language');
    expect(html).toMatch(/<html[^>]* lang="en"/);
    const cookies = browser.setCookies.length;
    const response = await choose(PSEUDO_LOCALE);
    expect(response.status).toBe(303);
    expect(response.headers.get('location')).toBe('/profile');
    expect(browser.setCookies).toHaveLength(cookies);
    const lang = new RegExp(`<html[^>]* lang="${PSEUDO_LOCALE}"`);
    expect((await page()).html).toMatch(lang);
    // The browser's own language gives way to the choice.
    expect(
      (await page('/', { headers: { 'accept-language': 'en' } })).html
    ).toMatch(lang);
    const other = newBrowser();
    expect(await (await other.fetch('/signed-out')).text()).toMatch(
      /<html[^>]* lang="en"/
    );
    await other.signIn();
    expect(await (await other.fetch('/')).text()).toMatch(lang);
    // And it can be chosen back.
    await choose('en');
    expect((await page()).html).toMatch(/<html[^>]* lang="en"/);
  });

  it('is taken from the console’s own pages alone, with the check value, for an installed one', async () => {
    const { page, choose, browser } = await signedIn({ locales: LOCALES });
    expect(
      (await choose(PSEUDO_LOCALE, { origin: 'https://other.example' })).status
    ).toBe(403);
    expect((await choose(PSEUDO_LOCALE, { csrf: 'another' })).status).toBe(403);
    expect((await choose('de')).status).toBe(400);
    expect((await browser.fetch('/actions/language')).status).toBe(404);
    expect((await page()).html).toMatch(/<html[^>]* lang="en"/);
    browser.cookies.clear();
    const signedOut = await choose(PSEUDO_LOCALE);
    expect(signedOut.headers.get('location')).toBe('/signed-out');
  });

  it('offers no choice while one language is installed', async () => {
    const { choose, page } = await signedIn();
    expect((await choose('en')).status).toBe(404);
    expect((await page()).html).not.toContain(
      en.t('account.profile.language.intro')
    );
  });
});
