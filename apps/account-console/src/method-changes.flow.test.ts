import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  DEFAULT_SIGN_IN_METHODS,
  type FakeAccountRealm,
  fakeTotpCode,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN } from './testing/render';
import {
  createSignedInApp,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * THE CHANGES OF A SIGN-IN METHOD NO REPLAY COMES TO (graphs/flows/account), by the console's own action route
 * against the fake realm. A replay takes the shortest way to each end of a flow, so it never removes an
 * authenticator app whose recovery codes are still shown, makes a second set of recovery codes over the first,
 * starts a passkey's set-up the account API fails, links an account and not a wallet, and fails to sign out
 * everywhere but here.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const SESSION_COOKIE = '__Host-qauth-session';

async function signedIn(path: string) {
  const { browser, realm } = await createSignedInApp();
  await browser.signIn();
  const post = async (asked: Readonly<Record<string, unknown>>) => {
    const { body } = await flowAnswer(
      await browser.fetch('/actions/account', {
        method: 'POST',
        headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
        body: JSON.stringify({
          ...asked,
          csrf: csrfValue(
            TEST_SESSION_SECRET,
            browser.cookies.get(SESSION_COOKIE) ?? ''
          ),
          returnTo: path,
        }),
      })
    );
    return body as unknown as ActionResult;
  };
  /** Runs an action as the page's script does. */
  const run = (name: string, input?: unknown) =>
    post({ action: 'run', name, input });
  const page = async () =>
    String((await flowAnswer(await browser.fetch(path))).body);
  return { browser, realm, post, run, page };
}

const authenticatorApp = flowWalks('account/console-authenticator-app');

// outside replay: a replay removes an app the account had before, which is the shorter way to the same end
describe(`${authenticatorApp.id}, an app removed while its recovery codes are shown`, () => {
  it('removes the app that was added just before', () =>
    authenticatorApp.walk(
      {
        given: { enabled: false, code: 'digits', firstFactor: true },
        events: ['START', 'VERIFY', 'OPEN_REMOVE', 'CONFIRM'],
        ends: 'appRemoved',
      },
      async () => {
        const { realm, run, page } = await signedIn(
          '/security/authenticator-app'
        );
        await run('totp.enrol');
        const secret = realm.totpEnrolmentOf(PERSON_SUBJECT) ?? '';
        const added = await run('totp.confirm', { code: fakeTotpCode(secret) });
        expect(added).toMatchObject({
          kind: 'done',
          data: { recoveryCodes: { codes: expect.any(Array) } },
        });
        expect(await page()).toContain('data-totp-status="on"');

        const removed = await run('totp.remove');
        expect(await page()).toContain('data-totp-status="off"');
        return { body: { outcome: removed.kind === 'done' || undefined } };
      }
    ));
});

const passkeys = flowWalks('account/console-passkeys');

// outside replay: a replay comes to the same words by a realm that offers no passkeys
describe(`${passkeys.id}, a set-up that cannot start`, () => {
  it('keeps the person on the page when the account API fails', () =>
    passkeys.walk(
      { events: ['ADD', 'FAIL.refused'], ends: 'addRefused' },
      async () => {
        const { realm, run } = await signedIn('/security/passkeys');
        realm.failAccountApi({ status: 503 });
        const answer = await run('passkeys.add');
        expect(realm.changes()).toEqual([]);
        return {
          body: {
            outcome: answer.kind === 'refused' ? answer.code : undefined,
          },
        };
      }
    ));
});

const linkedSignIns = flowWalks('account/console-linked-sign-ins');

// outside replay: a replay comes back with a linked account, which is the same way to the same end
describe(`${linkedSignIns.id}, a wallet linked`, () => {
  it('links the wallet through the realm', () =>
    linkedSignIns.walk(
      {
        given: { wallets: 'linkable', target: 'wallet' },
        events: ['ADD_WALLET', 'BACK'],
        ends: 'linkAdded',
      },
      async () => {
        const { browser, realm, run, page } = await signedIn(
          '/security/linked-sign-ins'
        );
        realm.offerLinks({ providers: [], wallets: true });
        const asked = await run('wallets.add');
        expect(asked.kind).toBe('link');
        expect(realm.walletsOf(PERSON_SUBJECT)).toEqual([]);

        // The realm's own request, which the fake realm's wallet answers.
        await browser.signIn((asked as { readonly url: string }).url);
        const [wallet] = realm.walletsOf(PERSON_SUBJECT);
        const html = await page();
        return {
          body: {
            outcome:
              (wallet !== undefined &&
                html.includes(`data-linked-sign-in="${wallet.id}"`)) ||
              undefined,
          },
        };
      }
    ));
});

const recoveryCodes = flowWalks('account/console-recovery-codes');

// outside replay: a replay makes one new set, which is the shorter way to the same end
describe(`${recoveryCodes.id}, a second set while the first is shown`, () => {
  it('replaces the set that was just made', () =>
    recoveryCodes.walk(
      {
        events: [
          'OPEN_REGENERATE',
          'CONFIRM',
          'DONE',
          'OPEN_REGENERATE',
          'CONFIRM',
          'DONE',
          'LEAVE',
        ],
        ends: 'codesLeft',
      },
      async () => {
        const { realm, run, page } = await signedIn('/security/recovery-codes');
        realm.setSignInMethods(PERSON_SUBJECT, {
          ...DEFAULT_SIGN_IN_METHODS,
          totp: { enabled: true },
          recoveryCodes: { remaining: 2 },
        });
        await run('recoveryCodes.regenerate');
        const first = realm.recoveryCodesOf(PERSON_SUBJECT);
        const answer = await run('recoveryCodes.regenerate');
        const second = realm.recoveryCodesOf(PERSON_SUBJECT);
        expect(answer).toMatchObject({ kind: 'done', data: { codes: second } });
        expect(first).toHaveLength(10);
        expect(second.filter((code) => first.includes(code))).toEqual([]);

        // The page once it is loaded again: the count, and no code.
        const html = await page();
        expect(html).toContain('data-recovery-status=""');
        return {
          body: {
            outcome: second.every((code) => !html.includes(code)) || undefined,
          },
        };
      }
    ));
});

const sessions = flowWalks('account/console-sessions');

// outside replay: a replay comes to the same words by the shorter way, without keeping this browser
describe(`${sessions.id}, signing out everywhere else that does not go through`, () => {
  /** Ends every other session at a realm that is as `before` leaves it, and says what the action answered. */
  async function endOthers(
    before: (realm: FakeAccountRealm, browser: TestBrowser) => unknown
  ) {
    const { browser, realm, post, run } = await signedIn('/sessions');
    const live = realm.liveSessions(PERSON_SUBJECT);
    await before(realm, browser);
    let result = await run('sessions.endOthers');
    if (result.kind === 'renewSignIn') {
      // The console signs in again for a token that names this browser's session, and the page resumes.
      const back = await browser.signIn(
        new URL(result.url, CONSOLE_ORIGIN).href.slice(CONSOLE_ORIGIN.length)
      );
      const id = new URL(
        back.headers.get('location') ?? '',
        CONSOLE_ORIGIN
      ).searchParams.get('resume');
      expect(id).toBeTruthy();
      result = await post({ action: 'resume', id, confirmed: true });
    }
    expect(realm.liveSessions(PERSON_SUBJECT)).toEqual(live);
    return result;
  }
  const FAILURES = [
    {
      event: 'FAIL.notRenewed',
      ends: 'everywhereRefused',
      before: (realm: FakeAccountRealm, browser: TestBrowser) => {
        realm.nameSessionInTokens(false);
        return browser.signIn();
      },
      answers: { kind: 'refused', code: 'sign_in_not_renewed' },
    },
    {
      event: 'FAIL.signedOut',
      ends: 'everywhereSignedOut',
      before: (realm: FakeAccountRealm) =>
        realm.failAccountApi({ status: 401 }),
      answers: { kind: 'signedOut' },
    },
    {
      event: 'FAIL.refused',
      ends: 'everywhereRefused',
      before: (realm: FakeAccountRealm) =>
        realm.failAccountApi({ status: 503 }),
      answers: { kind: 'refused' },
    },
    {
      event: 'FAIL.unanswered',
      ends: 'everywhereUndecided',
      before: (realm: FakeAccountRealm) =>
        realm.failAccountApi({ unreachable: true }),
      answers: { kind: 'refused', code: 'account_api_unavailable' },
    },
  ] as const;
  it.each(FAILURES)('$event', ({ event, ends, before, answers }) =>
    sessions.walk(
      { events: ['OPEN_DIALOG', 'KEEP', 'CONFIRM', event], ends },
      async () => {
        const result = await endOthers(before);
        expect(result).toMatchObject(answers);
        return { body: { outcome: result.kind } };
      }
    )
  );
});
