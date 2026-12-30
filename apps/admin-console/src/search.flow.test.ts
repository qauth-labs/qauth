import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  MAX_SEARCH_BODY_BYTES,
  SEARCH_ACTION_PATH,
} from './server/search-path';
import { SEARCHED_SESSION_ID, SEARCHED_TOKEN_ID } from './testing/fake-search';
import { GRACE_USER_ID } from './testing/fake-users';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN, createTestApp } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE CONSOLE'S SEARCH, ON ITS SERVER (graphs/flows/admin/search): every answer of `POST /actions/search`, and the
 * search page when the admin API refuses or fails the search.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const { walk } = flowWalks('admin/search');
const en = translatorFor('en');

const REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';

/** What the console is asked: the browser's cookies go with `post`, and the body is sent as `text` when it is given. */
interface Post {
  readonly headers?: Record<string, string>;
  readonly fields?: Record<string, unknown>;
  readonly text?: string;
}

/** An admin's browser with a session, or none, and a search it posts from a page of the console. */
async function openConsole({ signedIn = true } = {}) {
  const { app, browser, realm } = await createSignedInApp();
  if (signedIn) await browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    browser.cookies.get('__Host-qauth-session') ?? ''
  );
  const searches = () =>
    realm.requests.filter(({ url }) =>
      new URL(url).pathname.endsWith('/search')
    );
  const post = async ({ headers = {}, fields = {}, text }: Post = {}) =>
    flowAnswer(
      await browser.fetch(SEARCH_ACTION_PATH, {
        method: 'POST',
        headers: {
          origin: CONSOLE_ORIGIN,
          'content-type': 'application/json',
          ...headers,
        },
        body:
          text ??
          JSON.stringify({ csrf, realmId: REALM_ID, q: 'grace', ...fields }),
      })
    );
  return { app, browser, realm, searches, post };
}

// outside replay: a replay of screens sends no post of its own, and the box sends only what the action takes
describe('POST /actions/search', () => {
  it('answers what the admin API found', () =>
    walk({ events: ['POST_SEARCH'], ends: 'search_action.shown' }, async () => {
      const { post, searches } = await openConsole();
      const answer = await post();
      expect(searches()).toHaveLength(1);
      expect(answer.body).toMatchObject({
        result: { users: [{ id: GRACE_USER_ID }], clients: [], tokens: [] },
      });
      return answer;
    }));

  it('is not there in a console with no sign-in', () =>
    walk(
      {
        given: { setUp: false },
        events: ['POST_SEARCH'],
        ends: 'not_found.not_set_up',
      },
      async () =>
        flowAnswer(
          await createTestApp().fetch(SEARCH_ACTION_PATH, {
            method: 'POST',
            headers: {
              origin: CONSOLE_ORIGIN,
              'content-type': 'application/json',
            },
            body: '{}',
          })
        )
    ));

  const tooLong = JSON.stringify({ q: 'a'.repeat(MAX_SEARCH_BODY_BYTES) });

  it.each<{
    why: string;
    given: Record<string, string>;
    ends: string;
    post: Post;
    signedIn?: boolean;
  }>([
    {
      why: 'a post of another site',
      given: { origin: 'foreign' },
      ends: 'forbidden.foreign_origin',
      post: { headers: { origin: 'https://other.example' } },
    },
    {
      why: 'a form',
      given: { contentType: 'other' },
      ends: 'unsupported_media_type.not_json',
      post: {
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
      },
    },
    {
      why: 'a body that says it is too large',
      given: { declaredSize: 'over' },
      ends: 'payload_too_large.declared',
      post: {
        headers: { 'content-length': String(MAX_SEARCH_BODY_BYTES + 1) },
      },
    },
    {
      why: 'a browser that is not signed in',
      given: { session: 'none' },
      ends: 'signed_out.no_session',
      post: {},
      signedIn: false,
    },
    {
      why: 'a body that is too large and does not say so',
      given: { readSize: 'over' },
      ends: 'payload_too_large.read',
      post: { text: tooLong },
    },
    {
      why: 'a body that is no JSON object',
      given: { input: 'notObject' },
      ends: 'bad_request.input',
      post: { text: '["grace"]' },
    },
    {
      why: "a check value that is not the session's",
      given: { csrf: 'wrong' },
      ends: 'forbidden.csrf',
      post: { fields: { csrf: 'another' } },
    },
    {
      why: 'a realm that is no UUID',
      given: { input: 'invalid' },
      ends: 'bad_request.input',
      post: { fields: { realmId: 'operator' } },
    },
  ])(
    'refuses $why, and searches nothing',
    ({ given, ends, post: sent, signedIn }) =>
      walk({ given, events: ['POST_SEARCH'], ends }, async () => {
        const { post, searches } = await openConsole({ signedIn });
        const answer = await post(sent);
        expect(searches()).toEqual([]);
        return answer;
      })
  );

  it.each([
    {
      event: 'FAIL.signedOut',
      status: 401,
      code: 'unauthorized',
      ends: 'signed_out.session_ended',
      logs: 0,
    },
    {
      event: 'FAIL.refused',
      status: 403,
      code: 'forbidden',
      ends: 'refused.admin_api',
      logs: 0,
    },
    {
      event: 'FAIL.failed',
      status: 500,
      code: 'internal_error',
      ends: 'failed.admin_api',
      logs: 1,
    },
  ])(
    'passes on $status of the admin API as $ends',
    ({ event, status, code, ends, logs }) =>
      walk({ events: ['POST_SEARCH', event], ends }, async () => {
        const { app, post, realm, searches } = await openConsole();
        realm.failAdminApi('failed for a walk', {
          route: 'GET search',
          status,
          code,
        });
        const answer = await post();
        expect(searches()).toHaveLength(1);
        expect(
          app.logged.filter(({ message }) => message === 'a search failed')
        ).toHaveLength(logs);
        return answer;
      })
  );
});

// outside replay: the binding gives these two failures to the search box, which names them as the page does
describe('the search page', () => {
  /** The page for a query, when the admin API answers the search with `status`. */
  async function pageWhenSearchAnswers(status: number, code: string) {
    const { browser, realm, searches } = await openConsole();
    realm.failAdminApi('failed for a walk', {
      route: 'GET search',
      status,
      code,
    });
    const answer = await flowAnswer(await browser.fetch('/search?q=grace'));
    expect(searches()).toHaveLength(1);
    return answer;
  }

  it('says the search failed, with the trace id', () =>
    walk(
      {
        given: { consoleQuery: 'words' },
        events: ['OPEN_PAGE', 'FAIL.failed'],
        ends: 'search_page.failed',
      },
      async () => {
        const answer = await pageWhenSearchAnswers(500, 'internal_error');
        expect(answer.body).toContain('role="alert"');
        return answer;
      }
    ));

  it('sends a browser whose session ended to the signed-out page', () =>
    walk(
      {
        given: { consoleQuery: 'words' },
        events: ['OPEN_PAGE', 'FAIL.signedOut'],
        ends: 'sign_in_required.session_ended',
      },
      () => pageWhenSearchAnswers(401, 'unauthorized')
    ));

  // The groups that no query shows beside an account, which the replay leaves out.
  it.each([
    {
      group: 'admin.search.group.sessions' as const,
      id: SEARCHED_SESSION_ID,
      href: `/users/${GRACE_USER_ID}?tab=sessions`,
    },
    {
      group: 'admin.search.group.tokens' as const,
      id: SEARCHED_TOKEN_ID,
      href: `/search?q=${SEARCHED_TOKEN_ID}`,
    },
  ])('lists what a whole ID finds: $group', ({ group, id, href }) =>
    walk(
      {
        given: { consoleQuery: 'words' },
        events: ['OPEN_PAGE'],
        ends: 'search_page.results',
      },
      async () => {
        const { browser } = await openConsole();
        const answer = await flowAnswer(await browser.fetch(`/search?q=${id}`));
        expect(answer.body).toContain(en.t(group));
        expect(answer.body).toContain(`href="${href}"`);
        return answer;
      }
    )
  );
});
