import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it, vi } from 'vitest';

import type { ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import { fakeTotpCode, PERSON_SUBJECT } from './testing/fake-account-realm';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE CHANGES OF A SIGN-IN METHOD NO REPLAY COMES TO (graphs/flows/account), by the console's own action route
 * against the fake realm. A replay takes the shortest way to each end of a flow, so it never removes an
 * authenticator app whose recovery codes are still shown, starts a passkey's set-up the account API fails, and
 * links an account and not a wallet.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const SESSION_COOKIE = '__Host-qauth-session';

async function signedIn(path: string) {
  const { browser, realm } = await createSignedInApp();
  await browser.signIn();
  /** Runs an action as the page's script does. */
  const run = async (name: string, input?: unknown) => {
    const { body } = await flowAnswer(
      await browser.fetch('/actions/account', {
        method: 'POST',
        headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
        body: JSON.stringify({
          action: 'run',
          name,
          input,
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
  const page = async () =>
    String((await flowAnswer(await browser.fetch(path))).body);
  return { browser, realm, run, page };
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
