import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { PSEUDO_LOCALE } from '@qauth-labs/ui/i18n';
import { describe, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * The walks of `account.console-language` (graphs/flows/account/console-language, #698): every answer of
 * `POST /actions/language`, by the console's own handler to a browser signed in through its own sign-in.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const { id: flowId, walk } = flowWalks('account/console-language');
const SESSION_COOKIE = '__Host-qauth-session';

interface Post {
  readonly locales?: readonly string[];
  readonly signedIn?: boolean;
  readonly origin?: string;
  readonly csrf?: string;
  readonly locale?: string;
}

/** What the console answers a language's post: the one of a signed-in person's picker, but for what is given. */
async function choose({
  locales = ['en', PSEUDO_LOCALE],
  signedIn = true,
  origin = CONSOLE_ORIGIN,
  csrf,
  locale = PSEUDO_LOCALE,
}: Post = {}) {
  const { browser } = await createSignedInApp({ locales });
  if (signedIn) await browser.signIn();
  const session = browser.cookies.get(SESSION_COOKIE) ?? '';
  return flowAnswer(
    await browser.fetch('/actions/language', {
      method: 'POST',
      headers: {
        origin,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        csrf: csrf ?? csrfValue(TEST_SESSION_SECRET, session),
        locale,
      }).toString(),
    })
  );
}

// outside replay: the console installs one language, so no server a replay starts has a picker to post from
describe(`${flowId}, what the console answers a choice of a language`, () => {
  it('keeps the language and shows the profile again', () =>
    walk({ events: ['CHOOSE'], ends: 'language_kept' }, () => choose()));

  it('has nothing to choose with one language', () =>
    walk(
      { given: { languages: 'one' }, events: ['CHOOSE'], ends: 'not_found' },
      () => choose({ locales: ['en'] })
    ));

  it('refuses a post from elsewhere', () =>
    walk(
      {
        given: { origin: 'foreign' },
        events: ['CHOOSE'],
        ends: 'forbidden.foreign_origin',
      },
      () => choose({ origin: 'https://elsewhere.example' })
    ));

  it('sends a browser with no session to the signed-out page', () =>
    walk(
      { given: { session: 'none' }, events: ['CHOOSE'], ends: 'signed_out' },
      () => choose({ signedIn: false })
    ));

  it('refuses a form without the session’s check value', () =>
    walk(
      { given: { csrf: 'wrong' }, events: ['CHOOSE'], ends: 'forbidden.csrf' },
      () => choose({ csrf: 'another value' })
    ));

  it('refuses a language it does not have', () =>
    walk(
      {
        given: { locale: 'unknown' },
        events: ['CHOOSE'],
        ends: 'unknown_language',
      },
      () => choose({ locale: 'tlh' })
    ));
});
