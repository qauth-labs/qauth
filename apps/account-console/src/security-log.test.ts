import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  FAKE_LOG_SEEDED,
  LAPTOP_SESSION_ID,
  LAPTOP_SIGN_IN_ENTRY_ID,
  OLDEST_ENTRY_ID,
  OTHER_PERSON_ENTRY_ID,
  OTHER_PERSON_SESSION_ID,
  OTHER_SUBJECT,
  PASSWORD_CHANGED_ENTRY_ID,
  PERSON_SUBJECT,
  PHONE_SESSION_ID,
  PHONE_SIGN_IN_ENTRY_ID,
  REPORTED_SIGN_IN_ENTRY_ID,
} from './testing/fake-account-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import {
  createSignedInApp,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * THE SECURITY LOG (#689, ACC-06), signed in to the fake realm through the
 * console's own sign-in, with the console's own action: the log a page at a
 * time, the newest first, filtered by kind, and "This wasn't me" on a
 * sign-in of another session than the console's. The fake realm
 * answers the account API's log as QAuth does: the person has an entry of
 * every kind, and each new session of the browser the console signs in
 * through is a sign-in of its own.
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
        returnTo: '/security-log',
        ...body,
      }),
    });
    return {
      status: response.status,
      body: (await response.json()) as ActionResult,
    };
  };
  const page = async (path = '/security-log') => {
    const response = await setup.browser.fetch(path);
    return { status: response.status, html: await response.text(), response };
  };
  return { ...setup, post, page };
}

/** The ids of the entries a page lists, in its order. */
const entryIds = (html: string) =>
  [...html.matchAll(/data-security-log-entry="([^"]+)"/g)].map(
    (match) => match[1]
  );

/** The `<li>` of one entry in the page's HTML. */
function entryOf(html: string, entryId: string): string {
  const at = html.indexOf(`data-security-log-entry="${entryId}"`);
  if (at === -1) return '';
  const start = html.lastIndexOf('<li', at);
  return html.slice(start, html.indexOf('</li>', at) + '</li>'.length);
}

describe('the security log page', () => {
  it('lists the newest twenty entries, what each recorded, and a link to older ones', async () => {
    const { page } = await signedIn();
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(html).toContain(
      `<title>${escaped(en.t('account.nav.security-log'))} · Account</title>`
    );
    expect(html).toContain('<a href="/security-log" aria-current="page">');
    expect(html).toContain(escaped(en.t('account.security-log.list.heading')));
    const ids = entryIds(html);
    expect(ids).toHaveLength(20);
    // The newest first: this browser's sign-in, then the seeded log from its newest.
    expect(ids.indexOf(PHONE_SIGN_IN_ENTRY_ID)).toBeLessThan(
      ids.indexOf(LAPTOP_SIGN_IN_ENTRY_ID)
    );
    expect(ids).not.toContain(OLDEST_ENTRY_ID);
    // Never another person's.
    expect(html).not.toContain(OTHER_PERSON_ENTRY_ID);

    const own = entryOf(html, ids[0] ?? '');
    expect(own).toContain(`>${en.t('account.security-log.kind.signed-in')}<`);
    expect(own).toContain('Firefox on Linux');
    // A city that is its own region is named once.
    expect(own).toContain('Berlin, Germany');
    expect(own).toContain('<time dateTime="2026-12-21T08:14:05Z" id="');
    expect(own).toContain('Dec 21, 2026, 8:14 AM UTC');
    // The sign-in of the session the console runs through: the API offers no report of it.
    expect(own).not.toContain(
      escaped(en.t('account.security-log.report.open'))
    );

    const phone = entryOf(html, PHONE_SIGN_IN_ENTRY_ID);
    expect(phone).toContain(en.t('account.security-log.kind.new-device'));
    expect(phone).toContain('Shibuya, Tokyo, Japan');
    // Its button is described by the entry's name and time, for a screen reader.
    expect(phone).toMatch(
      /aria-describedby="([^" ]+) ([^" ]+)"[^>]*>This wasn&#x27;t me</
    );

    // A sign-in reported already, and every entry that is no sign-in, has no button.
    const reported = entryOf(html, REPORTED_SIGN_IN_ENTRY_ID);
    expect(reported).toContain('United States');
    expect(reported).not.toContain(
      escaped(en.t('account.security-log.report.open'))
    );
    expect(entryOf(html, PASSWORD_CHANGED_ENTRY_ID)).not.toContain(
      escaped(en.t('account.security-log.report.open'))
    );
    expect(html.match(/This wasn&#x27;t me</g)).toHaveLength(2);

    // The app an entry concerns, by the name it declared; the credential of a change.
    expect(html).toContain('Example Notes');
    expect(html).toContain(
      `>${en.t('account.security-log.credential.passkey')}<`
    );
    // Who did it, when not the person.
    expect(html).toContain(en.t('account.security-log.by.system'));
    expect(html).toContain(en.t('account.security-log.by.admin'));
    expect(html).toContain(en.t('account.security-log.delegated'));
    // No address of any kind: the API sends none, and the page has no place for one.
    expect(html).not.toMatch(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/);

    // The filter, a form that loads the page again, every kind in the contract's order.
    expect(html).toMatch(
      /<form [^>]*data-security-log-filter="" action="\/security-log" method="get">/
    );
    const options = [...html.matchAll(/<option value="([a-z_]*)"/g)].map(
      (match) => match[1]
    );
    expect(options[0]).toBe('');
    expect(options.slice(1)).toEqual([
      'signed_in',
      'new_device',
      'second_factor_failed',
      'session_ended',
      'password_changed',
      'credential_added',
      'credential_removed',
      'credential_disabled',
      'recovery_code_used',
      'recovery_codes_regenerated',
      'recovery_codes_failed',
      'send_ceiling_reached',
      'identifier_changed',
      'setup_link_issued',
      'account_linked',
      'account_unlinked',
      'consent_granted',
      'consent_revoked',
    ]);
    // The next page, by the cursor the API answered.
    expect(html).toMatch(/href="\/security-log\?cursor=MjA"[^>]*>Show older</);
    // The dialog opens on a press: the server renders none.
    expect(html).not.toContain('role="alertdialog"');
    const code = readPage(html);
    for (const script of code.scripts) expect(script.nonce).toBe(NONCE);
    expect(code.inlineStyles).toEqual([]);
  });

  it('shows the older entries by the cursor, and the way back to the newest', async () => {
    const { page } = await signedIn();
    const { html } = await page('/security-log?cursor=MjA');
    expect(entryIds(html)).toHaveLength(FAKE_LOG_SEEDED + 1 - 20);
    expect(entryIds(html)).toContain(OLDEST_ENTRY_ID);
    // The recovery codes an admin removed.
    expect(html).toContain(
      `>${en.t('account.security-log.credential.recovery-codes')}<`
    );
    expect(html).toContain(escaped(en.t('account.security-log.list.older')));
    expect(html).not.toContain('>Show older<');
    expect(html).toMatch(/href="\/security-log"[^>]*>Back to the newest</);
  });

  it('lists one kind alone when asked, and says when the log has none of it', async () => {
    const { page, realm } = await signedIn();
    const { html } = await page('/security-log?kind=new_device');
    expect(entryIds(html)).toEqual([PHONE_SIGN_IN_ENTRY_ID, OLDEST_ENTRY_ID]);
    expect(html).toContain('<option value="new_device" selected="">');
    expect(html).toContain(
      escaped(
        en.t('account.security-log.list.filtered', {
          kind: en.t('account.security-log.kind.new-device'),
        })
      )
    );
    expect(
      realm.requests.some((request) => request.url.includes('kind=new_device'))
    ).toBe(true);

    // An unknown kind is no filter, and is never sent.
    const unknown = await page('/security-log?kind=everything');
    expect(entryIds(unknown.html)).toHaveLength(20);
    expect(
      realm.requests.some((request) => request.url.includes('kind=everything'))
    ).toBe(false);

    // Another person, whose log has a single sign-in: nothing of this kind.
    const other = await createSignedInApp();
    other.realm.signInAs(OTHER_SUBJECT);
    await other.browser.signIn();
    const none = await (
      await other.browser.fetch('/security-log?kind=password_changed')
    ).text();
    expect(entryIds(none)).toEqual([]);
    expect(none).toContain(
      escaped(
        en.t('account.security-log.none-of-kind', {
          kind: en.t('account.security-log.kind.password-changed'),
        })
      )
    );
  });

  it('starts again from the newest when the API refuses the cursor', async () => {
    const { page } = await signedIn();
    const { status, response } = await page(
      '/security-log?kind=signed_in&cursor=bm9wZQ'
    );
    expect(status).toBe(307);
    expect(response.headers.get('location')).toBe(
      '/security-log?kind=signed_in'
    );
  });

  it('reports a sign-in that was not the person’s: its session ends, and the console stays signed in', async () => {
    const { post, realm, page } = await signedIn();
    // A sign-in of an hour ago: a report needs no recent one.
    realm.ageSignIn(3600);
    const before = realm
      .issuedTokens()
      .filter((token) => token.startsWith('fake-refresh'));
    const run = await post({
      action: 'run',
      name: 'securityLog.report',
      input: { entryId: PHONE_SIGN_IN_ENTRY_ID },
    });
    expect(run.body).toEqual({
      kind: 'done',
      name: 'securityLog.report',
      data: { reported: PHONE_SIGN_IN_ENTRY_ID },
    });
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'POST',
        path: `/security-log/${PHONE_SIGN_IN_ENTRY_ID}/report`,
        body: undefined,
      },
    ]);
    // The phone's session ended; this browser's and the laptop's stay, and the console's token.
    expect(realm.liveSessions(PERSON_SUBJECT)).not.toContain(PHONE_SESSION_ID);
    expect(realm.liveSessions(PERSON_SUBJECT)).toContain(LAPTOP_SESSION_ID);
    expect(before.some((token) => realm.refreshTokenLive(token))).toBe(true);

    // Reported: it has no button any more, and a second report is refused.
    const { status, html } = await page();
    expect(status).toBe(200);
    expect(entryOf(html, PHONE_SIGN_IN_ENTRY_ID)).not.toContain(
      escaped(en.t('account.security-log.report.open'))
    );
    expect(
      (
        await post({
          action: 'run',
          name: 'securityLog.report',
          input: { entryId: PHONE_SIGN_IN_ENTRY_ID },
        })
      ).body
    ).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'conflict',
      name: 'securityLog.report',
    });
    expect(realm.changes()).toHaveLength(1);
  });

  it('cannot report the sign-in of the session the console runs through', async () => {
    const { post, realm, page } = await signedIn();
    const own = realm.browserSession(PERSON_SUBJECT);
    const ownEntry = entryIds((await page()).html)[0];
    expect(
      (
        await post({
          action: 'run',
          name: 'securityLog.report',
          input: { entryId: ownEntry },
        })
      ).body
    ).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'conflict',
      name: 'securityLog.report',
    });
    expect(realm.changes()).toEqual([]);
    expect(realm.liveSessions(PERSON_SUBJECT)).toContain(own);
  });

  it('refuses another person’s entry as not found, an entry that is no sign-in as a conflict, and an id that is not one before any call', async () => {
    const { post, realm } = await signedIn();
    const report = async (input: unknown) =>
      (await post({ action: 'run', name: 'securityLog.report', input })).body;
    expect(await report({ entryId: OTHER_PERSON_ENTRY_ID })).toMatchObject({
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: 'securityLog.report',
    });
    expect(realm.liveSessions(OTHER_SUBJECT)).toEqual([
      OTHER_PERSON_SESSION_ID,
    ]);
    for (const entryId of [
      PASSWORD_CHANGED_ENTRY_ID,
      REPORTED_SIGN_IN_ENTRY_ID,
    ]) {
      expect(await report({ entryId })).toMatchObject({
        kind: 'refused',
        status: 409,
        code: 'conflict',
        name: 'securityLog.report',
      });
    }
    for (const input of [
      { entryId: '../sessions/end-all' },
      { entryId: PHONE_SIGN_IN_ENTRY_ID.toUpperCase() },
      { entryId: PHONE_SIGN_IN_ENTRY_ID, keepCurrent: true },
      {},
    ]) {
      expect(await report(input)).toEqual({
        kind: 'refused',
        status: 400,
        code: 'bad_request',
      });
    }
    expect(realm.changes()).toEqual([]);
    expect(realm.liveSessions(PERSON_SUBJECT)).toContain(PHONE_SESSION_ID);
  });

  it('sends the browser to the signed-out page when the account API no longer takes the token', async () => {
    const { page, realm } = await signedIn();
    realm.failAccountApi({ status: 401 });
    expect((await page()).status).toBe(307);
  });

  it('shows its error state when the account API fails', async () => {
    const { page, realm } = await signedIn();
    realm.failAccountApi({ status: 503 });
    const { html } = await page();
    expect(html).toContain('data-section-state="error"');
    expect(html).toContain(escaped(en.t('account.section.error.title')));
  });
});
