import { flowWalks, type WalkPlan } from '@qauth-labs/shared-testing/flow-walk';
import { describe, expect, it, vi } from 'vitest';

import {
  type AccountActions,
  FreshSignInNeeded,
} from './server/account-actions';
import { ACCOUNT_ACTIONS } from './server/actions';
import { csrfValue } from './server/csrf';
import {
  DEFAULT_SIGN_IN_METHODS,
  FAKE_PASSWORD,
  fakeTotpCode,
  NOTES_CONSENT_ID,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN, createTestApp } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * The walks of `account.console-fresh-authentication` (graphs/flows/account/console-fresh-authentication,
 * #687): every answer of `POST /actions/account`, by the console's own handler with the sections' own actions,
 * against the fake realm. The page's side of it, a new sign-in and what the page says after it, is walked by
 * the bindings of the sections and by apps/ui-checks.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const { id: flowId, walk } = flowWalks('account/console-fresh-authentication');
const SESSION_COOKIE = '__Host-qauth-session';
const RETURN_TO = '/security';

/** What each walk starts from unless it says otherwise: an action that changes nothing about the sign-in. */
const PLAIN = {
  asks: true,
  pending: 'kept',
  keptKind: 'action',
  shownOn: 'anyPage',
  mark: 'resume',
  renews: false,
  renewsByAnswer: false,
  answerEnded: false,
  refusesOnChallenge: false,
  setsUp: 'none',
  endsAccount: false,
} as const;

const REMOVE_APP = {
  action: 'run',
  name: 'connectedApps.remove',
  input: { consentId: NOTES_CONSENT_ID },
};
const END_OTHERS = { action: 'run', name: 'sessions.endOthers' };
/** A new password the fake realm takes: long enough and on no list. */
const NEW_PASSWORD = 'quiet lantern under a violet harbour';
const CHANGE_PASSWORD = {
  action: 'run',
  name: 'password.change',
  input: {
    currentPassword: FAKE_PASSWORD,
    newPassword: NEW_PASSWORD,
  },
};
/** A well-formed id under which nothing is kept. */
const NOTHING_KEPT = 'A'.repeat(22);

async function signedIn(actions?: AccountActions) {
  const setup = await createSignedInApp(
    actions === undefined ? {} : { actions }
  );
  const { browser } = setup;
  await browser.signIn();
  const send = (
    body: BodyInit,
    headers: Readonly<Record<string, string>> = {}
  ) =>
    browser.fetch('/actions/account', {
      method: 'POST',
      headers: {
        origin: CONSOLE_ORIGIN,
        'content-type': 'application/json',
        ...headers,
      },
      body,
    });
  const text = (fields: Readonly<Record<string, unknown>>) =>
    JSON.stringify({
      csrf: csrfValue(
        TEST_SESSION_SECRET,
        browser.cookies.get(SESSION_COOKIE) ?? ''
      ),
      returnTo: RETURN_TO,
      ...fields,
    });
  /** Posts as the page does, and reads the answer as the graph writes it. */
  const post = async (fields: Readonly<Record<string, unknown>>) =>
    flowAnswer(await send(text(fields)));
  /** Runs an action that has to wait, and signs in again where its answer says; the id it is kept under. */
  const keep = async (fields: Readonly<Record<string, unknown>>) => {
    const { body } = await post(fields);
    const url = String((body as Record<string, unknown>)['url']);
    await browser.signIn(url);
    const back = new URL(
      new URL(url, CONSOLE_ORIGIN).searchParams.get('returnTo') ?? '',
      CONSOLE_ORIGIN
    ).searchParams;
    return back.get('resume') ?? back.get('renewed') ?? '';
  };
  /** Keeps the removal of the authenticator app, which a stale sign-in may not make. */
  const keepRemoval = async () => {
    setup.realm.setSignInMethods(PERSON_SUBJECT, {
      ...DEFAULT_SIGN_IN_METHODS,
      totp: { enabled: true },
    });
    setup.realm.ageSignIn(600);
    return keep({ action: 'run', name: 'totp.remove' });
  };
  return { ...setup, send, text, post, keep, keepRemoval };
}

const plan = ({ given, ...rest }: WalkPlan): WalkPlan => ({
  ...rest,
  given: { ...PLAIN, ...given },
});

// outside replay: the flow is a post of the console's own script, with the session's check value in it
describe(`${flowId}, what the console refuses before it runs anything`, () => {
  it('has no action route while no sign-in is set up', () =>
    walk(
      plan({
        given: { setUp: false },
        events: ['RUN'],
        ends: 'not_found.not_set_up',
      }),
      async () =>
        flowAnswer(
          await createTestApp().fetch('/actions/account', {
            method: 'POST',
            headers: {
              origin: CONSOLE_ORIGIN,
              'content-type': 'application/json',
            },
            body: JSON.stringify(REMOVE_APP),
          })
        )
    ));

  it('refuses a post from elsewhere', () =>
    walk(
      plan({
        given: { origin: 'foreign' },
        events: ['RUN'],
        ends: 'forbidden.foreign_origin',
      }),
      async () => {
        const { send, text } = await signedIn();
        return flowAnswer(
          await send(text(REMOVE_APP), { origin: 'https://elsewhere.example' })
        );
      }
    ));

  it('refuses a post that is not JSON', () =>
    walk(
      plan({
        given: { contentType: 'other' },
        events: ['RUN'],
        ends: 'unsupported_media_type.not_json',
      }),
      async () => {
        const { send, text } = await signedIn();
        return flowAnswer(
          await send(text(REMOVE_APP), { 'content-type': 'text/plain' })
        );
      }
    ));

  it('refuses a body declared too large', () =>
    walk(
      plan({
        given: { declaredSize: 'over' },
        events: ['RUN'],
        ends: 'payload_too_large.declared',
      }),
      async () => {
        const { send, text } = await signedIn();
        return flowAnswer(
          await send(text(REMOVE_APP), {
            'content-length': String(64 * 1024 + 1),
          })
        );
      }
    ));

  it('refuses a browser that is not signed in', () =>
    walk(
      plan({
        given: { session: 'none' },
        events: ['RUN'],
        ends: 'signed_out.no_session',
      }),
      async () => {
        const { browser, post } = await signedIn();
        browser.cookies.clear();
        return post(REMOVE_APP);
      }
    ));

  it('refuses a body that runs past what it may hold', () =>
    walk(
      plan({
        given: { readSize: 'over' },
        events: ['RUN'],
        ends: 'payload_too_large.read',
      }),
      async () => {
        const { post } = await signedIn();
        return post({ ...REMOVE_APP, padding: 'x'.repeat(64 * 1024) });
      }
    ));

  it('refuses a body that is no object', () =>
    walk(
      plan({
        given: { input: 'notObject' },
        events: ['RUN'],
        ends: 'bad_request.input',
      }),
      async () => {
        const { send } = await signedIn();
        return flowAnswer(await send('[]'));
      }
    ));

  it('refuses a body without the session’s check value', () =>
    walk(
      plan({
        given: { csrf: 'wrong' },
        events: ['RUN'],
        ends: 'forbidden.csrf',
      }),
      async () => {
        const { post } = await signedIn();
        return post({ ...REMOVE_APP, csrf: 'another value' });
      }
    ));

  it('refuses a body that asks for nothing it knows', () =>
    walk(
      plan({
        given: { input: 'invalid' },
        events: ['RUN'],
        ends: 'bad_request.input',
      }),
      async () => {
        const { post } = await signedIn();
        return post({ action: 'undo' });
      }
    ));

  it('refuses an action no section has', () =>
    walk(
      plan({
        given: { registered: 'unknown' },
        events: ['RUN'],
        ends: 'refused.unknown_action',
      }),
      async () => {
        const { post } = await signedIn();
        return post({ action: 'run', name: 'nothing.here' });
      }
    ));

  it('refuses an input too large for any change', () =>
    walk(
      plan({
        given: { actionInput: 'tooLarge' },
        events: ['RUN'],
        ends: 'refused.input_too_large',
      }),
      async () => {
        const { post } = await signedIn();
        return post({
          ...REMOVE_APP,
          input: { consentId: 'x'.repeat(8 * 1024) },
        });
      }
    ));

  it('refuses an input the action does not take', () =>
    walk(
      plan({
        given: { actionInput: 'invalid' },
        events: ['RUN'],
        ends: 'refused.bad_input',
      }),
      async () => {
        const { post } = await signedIn();
        return post({ ...REMOVE_APP, input: {} });
      }
    ));
});

// outside replay: the flow is a post of the console's own script, with the session's check value in it
describe(`${flowId}, what an action answers`, () => {
  it('answers its result', () =>
    walk(plan({ events: ['RUN'], ends: 'done' }), async () => {
      const { post } = await signedIn();
      return post(REMOVE_APP);
    }));

  it('ends the console’s session with the account', () =>
    walk(
      plan({ given: { endsAccount: true }, events: ['RUN'], ends: 'ended' }),
      async () => {
        const { post, browser } = await signedIn();
        const answer = await post({
          action: 'run',
          name: 'account.delete',
          input: { confirmation: 'delete-account' },
        });
        expect(browser.cookies.has(SESSION_COOKIE)).toBe(false);
        return answer;
      }
    ));

  it('sends the person to the realm for a passkey', () =>
    walk(
      plan({
        given: { setsUp: 'passkey' },
        events: ['RUN'],
        ends: 'set_up_passkey',
      }),
      async () => {
        const { post } = await signedIn();
        const answer = await post({ action: 'run', name: 'passkeys.add' });
        expect(answer.body).toMatchObject({
          url: expect.stringContaining('action=setup_passkey'),
        });
        return answer;
      }
    ));

  it('sends the person to the realm for a link', () =>
    walk(
      plan({
        given: { setsUp: 'link' },
        events: ['RUN'],
        ends: 'link_at_realm',
      }),
      async () => {
        const { post, realm } = await signedIn();
        realm.offerLinks({
          providers: [{ provider: 'oidc_work', providerName: 'Example Work' }],
          wallets: false,
        });
        const answer = await post({
          action: 'run',
          name: 'linkedAccounts.add',
          input: { provider: 'oidc_work' },
        });
        expect(answer.body).toMatchObject({
          url: expect.stringContaining('link=oidc_work'),
        });
        return answer;
      }
    ));

  it('renews the sign-in a password change ended', () =>
    walk(
      plan({
        given: { renews: true },
        events: ['RUN'],
        ends: 'renew_sign_in',
      }),
      async () => {
        const { post } = await signedIn();
        const answer = await post(CHANGE_PASSWORD);
        expect(answer.body).toMatchObject({
          url: expect.stringContaining('renewed'),
        });
        return answer;
      }
    ));

  it('keeps an action the account API wants a recent sign-in for', () =>
    walk(
      plan({ events: ['RUN', 'FAIL.freshSignIn'], ends: 'sign_in_again' }),
      async () => {
        const { post, realm } = await signedIn();
        realm.ageSignIn(600);
        const answer = await post(CHANGE_PASSWORD);
        expect(realm.changes()).toEqual([]);
        return answer;
      }
    ));

  it('keeps an action the console wants a recent sign-in for', () =>
    walk(
      plan({
        events: ['RUN', 'FAIL.consoleFreshSignIn'],
        ends: 'sign_in_again',
      }),
      async () => {
        const { post, realm, browser } = await signedIn();
        realm.backdateSignIns(250);
        await browser.signIn();
        const answer = await post({ action: 'run', name: 'totp.enrol' });
        // The account API was not asked: it still takes a sign-in this old.
        expect(realm.totpEnrolmentOf(PERSON_SUBJECT)).toBeUndefined();
        expect(
          realm.requests.some(({ url }) => url.endsWith('/totp/enrollment'))
        ).toBe(false);
        return answer;
      }
    ));

  it('keeps nothing of an action whose input would go stale', () =>
    walk(
      plan({
        given: { refusesOnChallenge: true },
        events: ['RUN', 'FAIL.freshSignIn'],
        ends: 'refused.not_kept',
      }),
      async () => {
        const { post, realm } = await signedIn();
        await post({ action: 'run', name: 'totp.enrol' });
        const secret = realm.totpEnrolmentOf(PERSON_SUBJECT) ?? '';
        realm.ageSignIn(600);
        return post({
          action: 'run',
          name: 'totp.confirm',
          input: { code: fakeTotpCode(secret) },
        });
      }
    ));

  // No section has such an action yet: the one here is the test's own.
  it('keeps nothing of one the console itself wants a recent sign-in for', () =>
    walk(
      plan({
        given: { refusesOnChallenge: true },
        events: ['RUN', 'FAIL.consoleFreshSignIn'],
        ends: 'refused.not_kept',
      }),
      async () => {
        const { post } = await signedIn({
          'test.change': {
            run: async () => {
              throw new FreshSignInNeeded(300);
            },
            refusedOnChallenge: true,
          },
        });
        return post({ action: 'run', name: 'test.change' });
      }
    ));

  it('refuses for a reason of the console’s own', () =>
    walk(
      plan({
        given: { setsUp: 'link' },
        events: ['RUN', 'FAIL.consoleRefused'],
        ends: 'refused.console',
      }),
      async () => {
        const { post } = await signedIn();
        return post({
          action: 'run',
          name: 'linkedAccounts.add',
          input: { provider: 'oidc_work' },
        });
      }
    ));

  it('says that the session ended', () =>
    walk(
      plan({
        events: ['RUN', 'FAIL.session'],
        ends: 'signed_out.session_ended',
      }),
      async () => {
        const { post, realm } = await signedIn();
        realm.failAccountApi({ status: 401 });
        return post(REMOVE_APP);
      }
    ));

  it('passes on the account API’s refusal', () =>
    walk(
      plan({ events: ['RUN', 'FAIL.refused'], ends: 'refused.account_api' }),
      async () => {
        const { post } = await signedIn();
        const answer = await post({
          ...CHANGE_PASSWORD,
          input: { currentPassword: FAKE_PASSWORD, newPassword: 'short' },
        });
        expect(answer.body).toMatchObject({ code: 'weak_password' });
        return answer;
      }
    ));

  it('says that the account API did not answer', () =>
    walk(
      plan({
        events: ['RUN', 'FAIL.unanswered'],
        ends: 'refused.unavailable',
      }),
      async () => {
        const { post, realm } = await signedIn();
        realm.failAccountApi({ unreachable: true });
        return post(REMOVE_APP);
      }
    ));

  it('renews the sign-in before an action that needs its session named', () =>
    walk(
      plan({
        given: { renews: true },
        events: ['RUN', 'FAIL.renewalNeeded'],
        ends: 'renew_sign_in_first',
      }),
      async () => {
        const { post, realm, browser } = await signedIn();
        realm.nameSessionInTokens(false);
        await browser.signIn();
        const answer = await post(END_OTHERS);
        expect(answer.body).toMatchObject({
          url: expect.stringContaining('resume'),
        });
        expect(realm.changes()).toEqual([]);
        return answer;
      }
    ));
});

// outside replay: the flow is a post of the console's own script, with the session's check value in it
describe(`${flowId}, the action a new sign-in comes back to`, () => {
  it('asks the person, and runs it on their word', () =>
    walk(plan({ events: ['RESUME', 'CONFIRM'], ends: 'done' }), async () => {
      const { post, keepRemoval, realm } = await signedIn();
      const id = await keepRemoval();
      const asked = await post({ action: 'resume', id });
      expect(asked).toMatchObject({
        status: 200,
        body: { kind: 'confirm', id, name: 'totp.remove' },
      });
      expect(realm.changes()).toEqual([]);
      return post({ action: 'resume', id, confirmed: true });
    }));

  it('leads to the page that shows its answer once, before it asks', () =>
    walk(
      plan({
        given: { shownOn: 'otherPage' },
        events: ['RESUME'],
        ends: 'open_page',
      }),
      async () => {
        const { post, keep, realm } = await signedIn();
        realm.ageSignIn(600);
        const id = await keep({ action: 'run', name: 'totp.enrol' });
        const answer = await post({ action: 'resume', id });
        expect(answer.body).toEqual({
          kind: 'openPage',
          url: `/security/authenticator-app?resume=${id}`,
        });
        expect(realm.totpEnrolmentOf(PERSON_SUBJECT)).toBeUndefined();
        return answer;
      }
    ));

  it('asks about it on the page that shows its answer, and runs it there', () =>
    walk(
      plan({
        given: { shownOn: 'thisPage' },
        events: ['RESUME', 'CONFIRM'],
        ends: 'done',
      }),
      async () => {
        const { post, keep, realm } = await signedIn();
        realm.ageSignIn(600);
        const id = await keep({ action: 'run', name: 'totp.enrol' });
        const there = {
          action: 'resume',
          id,
          returnTo: '/security/authenticator-app',
        };
        expect((await post(there)).body).toMatchObject({ kind: 'confirm', id });
        expect(realm.totpEnrolmentOf(PERSON_SUBJECT)).toBeUndefined();
        return post({ ...there, confirmed: true });
      }
    ));

  it('drops it when the person says no', () =>
    walk(
      plan({ events: ['RESUME', 'CANCEL'], ends: 'cancelled' }),
      async () => {
        const { post, keepRemoval, realm } = await signedIn();
        const id = await keepRemoval();
        expect((await post({ action: 'resume', id })).body).toMatchObject({
          kind: 'confirm',
        });
        const answer = await post({ action: 'cancel', id });
        expect(realm.changes()).toEqual([]);
        return answer;
      }
    ));

  it('says that nothing is kept', () =>
    walk(
      plan({
        given: { pending: 'gone' },
        events: ['RESUME'],
        ends: 'closed.gone',
      }),
      async () => {
        const { post } = await signedIn();
        return post({ action: 'resume', id: NOTHING_KEPT });
      }
    ));

  it('answers a kept result once, and does not run the action again', () =>
    walk(
      plan({
        given: { keptKind: 'result', mark: 'renewed', asks: false },
        events: ['RESUME'],
        ends: 'done.after_renewal',
      }),
      async () => {
        const { post, keep, realm } = await signedIn();
        await post({
          action: 'run',
          name: 'addressChange.start',
          input: { address: 'new-address@example.com' },
        });
        const id = await keep({
          action: 'run',
          name: 'addressChange.confirm',
          input: { code: realm.addressCodeOf(PERSON_SUBJECT) },
        });
        const answer = await post({ action: 'resume', id });
        const made = realm.changes().length;
        expect((await post({ action: 'resume', id })).body).toEqual({
          kind: 'closed',
        });
        expect(realm.changes()).toHaveLength(made);
        return answer;
      }
    ));

  // The console's own registry never changes while it runs, so the one here is the test's.
  it('refuses a kept action that is no longer there', () =>
    walk(
      plan({
        given: { registered: 'unknown', asks: false },
        events: ['RESUME'],
        ends: 'refused.unknown_action',
      }),
      async () => {
        const actions: Record<string, AccountActions[string]> = {
          ...ACCOUNT_ACTIONS,
        };
        const { post, keep, realm, browser } = await signedIn(actions);
        realm.nameSessionInTokens(false);
        await browser.signIn();
        const id = await keep(END_OTHERS);
        delete actions['sessions.endOthers'];
        return post({ action: 'resume', id, confirmed: true });
      }
    ));

  it('is not sent round again when the new sign-in names no session either', () =>
    walk(
      plan({
        given: { renews: true, asks: false },
        events: ['RESUME', 'FAIL.renewalNeeded'],
        ends: 'refused.not_renewed',
      }),
      async () => {
        const { post, keep, realm, browser } = await signedIn();
        realm.nameSessionInTokens(false);
        await browser.signIn();
        const id = await keep(END_OTHERS);
        return post({ action: 'resume', id, confirmed: true });
      }
    ));
});
