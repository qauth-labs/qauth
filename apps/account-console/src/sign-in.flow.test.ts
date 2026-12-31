import type { FetchLike } from '@qauth-labs/node';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN, createTestApp } from './testing/render';
import {
  createSignedInApp,
  type SignedInApp,
  TEST_ISSUER,
  TEST_SESSION_SECRET,
} from './testing/signed-in';

/**
 * The walks of `account.console-sign-in` and `account.console-texts` (graphs/flows/account): what the
 * console's own handler answers to a sign-in, its callback, a page, a sign-out and the signed-out page,
 * against the fake realm. What the pages show is replayed in a browser (console-sign-in/binding.yaml).
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const { id: flowId, walk } = flowWalks('account/console-sign-in');
const texts = flowWalks('account/console-texts');

const SESSION_COOKIE = '__Host-qauth-session';
const LOGIN_COOKIE = '__Host-qauth-login';
const FAILED = '/signed-out?failed=true';
const DISCOVERY = `${TEST_ISSUER}/.well-known/openid-configuration`;

type Answers = (
  request: Request,
  toRealm: (request: Request) => Promise<Response>
) => Promise<Response | undefined> | Response | undefined;

/** A way to the realm on which `answers` takes the requests it wants. */
const answering =
  (answers: Answers) =>
  (toRealm: FetchLike): FetchLike =>
  async (input, init) => {
    const request = new Request(input, init);
    const onward = async (asked: Request) =>
      toRealm(asked.url, {
        method: asked.method,
        headers: asked.headers,
        ...(asked.body === null ? {} : { body: await asked.text() }),
      });
    return (await answers(request.clone(), onward)) ?? onward(request);
  };

/** The realm, but `path` answers 503. */
const without = (path: string) =>
  answering(({ url }) =>
    new URL(url).pathname.endsWith(path)
      ? new Response(null, { status: 503 })
      : undefined
  );

/** Starts a sign-in, and where the realm sends the browser back. */
async function started({ browser, realm }: SignedInApp, path = '/auth/login') {
  const start = await browser.fetch(path);
  return new URL(realm.authorize(start.headers.get('location') ?? ''));
}

const back = async ({ browser }: SignedInApp, callback: URL) =>
  flowAnswer(await browser.fetch(`${callback.pathname}${callback.search}`));

const open = async ({ browser }: SignedInApp, path: string) =>
  flowAnswer(await browser.fetch(path));

/** An app somebody signed in to. */
async function signedIn(
  options: Parameters<typeof createSignedInApp>[0] = {}
): Promise<SignedInApp> {
  const app = await createSignedInApp(options);
  await app.browser.signIn();
  expect(app.browser.cookies.has(SESSION_COOKIE)).toBe(true);
  return app;
}

/** The sign-out form's post, with the session's check value unless `csrf` is another. */
const signOut = async (
  { browser }: SignedInApp,
  { origin = CONSOLE_ORIGIN, csrf = '' } = {}
) =>
  flowAnswer(
    await browser.fetch('/auth/logout', {
      method: 'POST',
      headers: { origin, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        csrf:
          csrf ||
          csrfValue(
            TEST_SESSION_SECRET,
            browser.cookies.get(SESSION_COOKIE) ?? ''
          ),
      }).toString(),
    })
  );

afterEach(() => {
  vi.useRealTimers();
});

// outside replay: a redirect no browser stops at, and what the realm or a store answers at one moment
describe(`${flowId}, the start of a sign-in`, () => {
  it('has no sign-in route while no sign-in is set up', () =>
    walk(
      {
        given: { setUp: false },
        events: ['SIGN_IN'],
        ends: 'not_found.sign_in_not_set_up',
      },
      async () => flowAnswer(await createTestApp().fetch('/auth/login'))
    ));

  it('refuses a browser that started too many', () =>
    walk(
      {
        given: { starts: 'overLimit' },
        events: ['SIGN_IN'],
        ends: 'too_many_requests.sign_in_starts',
      },
      async () => {
        const app = await createSignedInApp();
        for (let n = 0; n < 20; n += 1) await app.browser.fetch('/auth/login');
        return open(app, '/auth/login');
      }
    ));

  it('leads back to no other site', () =>
    walk(
      {
        given: { returnTo: 'foreign' },
        events: ['SIGN_IN'],
        ends: 'sign_in_failed.return_to',
      },
      async () =>
        open(
          await createSignedInApp(),
          '/auth/login?returnTo=https%3A%2F%2Felsewhere.example%2F'
        )
    ));

  it('fails while the realm cannot be read', () =>
    walk(
      {
        events: ['SIGN_IN', 'FAIL.unavailable'],
        ends: 'sign_in_failed.discovery',
      },
      async () =>
        open(
          await createSignedInApp({
            between: without('/openid-configuration'),
          }),
          '/auth/login'
        )
    ));

  it.each([
    ['as recent as it was asked for', 'whole', '?maxAge=300', '300'],
    ['without an age that is none', 'ignored', '?maxAge=soon', null],
  ])('asks the realm for a sign-in %s', (_what, maxAge, query, sent) =>
    walk(
      { given: { maxAge }, events: ['SIGN_IN'], ends: 'atRealm' },
      async () => {
        const answer = await open(
          await createSignedInApp(),
          `/auth/login${query}`
        );
        const asked = new URL(answer.headers['Location'] ?? '');
        expect(asked.href).toContain(`${TEST_ISSUER}/oauth/authorize?`);
        expect(asked.searchParams.get('max_age')).toBe(sent);
        expect(answer.headers['Set-Cookie']).toContain(`${LOGIN_COOKIE}=`);
        return answer;
      }
    )
  );
});

// outside replay: a redirect no browser stops at, and what the realm or a store answers at one moment
describe(`${flowId}, the realm’s answer`, () => {
  it('signs the person in', () =>
    walk(
      { events: ['SIGN_IN', 'DONE', 'CALLBACK'], ends: 'signed_in' },
      async () => {
        const app = await createSignedInApp();
        const answer = await back(
          app,
          await started(app, '/auth/login?returnTo=%2Fsessions')
        );
        expect(answer.headers['Location']).toBe('/sessions');
        expect(app.browser.cookies.has(SESSION_COOKIE)).toBe(true);
        return answer;
      }
    ));

  it('has no callback route while no sign-in is set up', () =>
    walk(
      {
        given: { setUp: false },
        events: ['CALLBACK'],
        ends: 'not_found.sign_in_not_set_up',
      },
      async () =>
        flowAnswer(await createTestApp().fetch('/auth/callback?code=x&state=y'))
    ));

  it('is taken only so many times a minute', () =>
    walk(
      {
        given: { finishes: 'overLimit' },
        events: ['CALLBACK'],
        ends: 'too_many_requests.sign_in_finishes',
      },
      async () => {
        const app = await createSignedInApp();
        const callback = '/auth/callback?code=x&state=y';
        for (let n = 0; n < 20; n += 1) await app.browser.fetch(callback);
        // With a login cookie, an answer taken would make the console ask the realm.
        app.browser.cookies.set(LOGIN_COOKIE, 'A'.repeat(43));
        const asked = app.realm.requests.length;
        const answer = await open(app, callback);
        expect(app.realm.requests).toHaveLength(asked);
        return answer;
      }
    ));

  it('is of no use to a browser that started nothing', () =>
    walk(
      {
        given: { callback: 'noLoginCookie' },
        events: ['CALLBACK'],
        ends: 'sign_in_failed.no_login_cookie',
      },
      async () =>
        open(await createSignedInApp(), '/auth/callback?code=x&state=y')
    ));

  it('cannot be checked while the realm cannot be read', () =>
    walk(
      {
        events: ['CALLBACK', 'FAIL.unavailable'],
        ends: 'sign_in_failed.callback_discovery',
      },
      async () => {
        const app = await createSignedInApp({
          between: without('/openid-configuration'),
        });
        app.browser.cookies.set(LOGIN_COOKIE, 'A'.repeat(43));
        return open(app, '/auth/callback?code=x&state=y');
      }
    ));

  it('is taken once', () =>
    walk(
      {
        given: { callback: 'noPendingLogin' },
        events: ['CALLBACK'],
        ends: 'sign_in_failed.no_pending_login',
      },
      async () => {
        const app = await createSignedInApp();
        const callback = await started(app);
        const login = app.browser.cookies.get(LOGIN_COOKIE) ?? '';
        await back(app, callback);
        app.browser.cookies.set(LOGIN_COOKIE, login);
        return back(app, callback);
      }
    ));

  it('comes too late after ten minutes', () =>
    walk(
      {
        given: { callback: 'expired' },
        events: ['SIGN_IN', 'DONE', 'CALLBACK'],
        ends: 'sign_in_failed.expired',
      },
      async () => {
        const app = await createSignedInApp();
        // Late in a second: the sign-in expires at a whole one, and the store drops it ten minutes on.
        const start = Math.ceil(Date.now() / 1000) * 1000 + 900;
        vi.useFakeTimers({ toFake: ['Date'], now: start });
        const callback = await started(app);
        vi.setSystemTime(start + 599_500);
        const answer = await back(app, callback);
        expect(app.app.logged.at(-1)?.fields['code']).toBe('login_expired');
        return answer;
      }
    ));

  it.each([
    ['another state', 'forged', 'forged_answer', { state: 'another' }],
    ['another issuer', 'forged', 'forged_answer', { iss: 'https://x.example' }],
    ['an error', 'realmError', 'realm_error', { error: 'access_denied' }],
    ['no code', 'noCode', 'no_code', {}],
  ])('signs nobody in with %s', (_what, callback, ends, changed) =>
    walk(
      {
        given: { callback, leftForSetUp: false },
        events: ['SIGN_IN', 'DONE', 'CALLBACK'],
        ends: `sign_in_failed.${ends}`,
      },
      async () => {
        const app = await createSignedInApp();
        const url = await started(app);
        if (callback !== 'forged') url.searchParams.delete('code');
        for (const [name, value] of Object.entries(changed))
          url.searchParams.set(name, value);
        const answer = await back(app, url);
        expect(app.browser.cookies.has(SESSION_COOKIE)).toBe(false);
        return answer;
      }
    )
  );

  it('goes back to the page a set-up was started on when the person gave it up', () =>
    walk(
      {
        given: {
          callback: 'realmError',
          session: 'live',
          leftForSetUp: true,
        },
        events: ['SIGN_IN', 'DONE', 'CALLBACK'],
        ends: 'set_up_returned.realm_error',
      },
      async () => {
        const app = await signedIn();
        const asked = await app.browser.fetch('/actions/account', {
          method: 'POST',
          headers: {
            origin: CONSOLE_ORIGIN,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            csrf: csrfValue(
              TEST_SESSION_SECRET,
              app.browser.cookies.get(SESSION_COOKIE) ?? ''
            ),
            returnTo: '/security/passkeys',
            action: 'run',
            name: 'passkeys.add',
          }),
        });
        const { url } = (await asked.json()) as { readonly url: string };
        app.realm.cancelSignIns(true);
        const answer = await back(app, await started(app, url));
        expect(answer.headers['Location']).toMatch(
          /^\/security\/passkeys\?renewed=/
        );
        return answer;
      }
    ));

  it('is of no use when the realm refuses the code', () =>
    walk(
      {
        events: ['SIGN_IN', 'DONE', 'CALLBACK', 'DONE', 'FAIL.refused'],
        ends: 'sign_in_failed.code_refused',
      },
      async () => {
        const app = await createSignedInApp({
          between: without('/oauth/token'),
        });
        return back(app, await started(app));
      }
    ));

  it('is of no use when its ID token does not hold', () =>
    walk(
      {
        events: ['SIGN_IN', 'DONE', 'CALLBACK', 'DONE', 'DONE', 'FAIL.invalid'],
        ends: 'sign_in_failed.id_token_invalid',
      },
      async () => {
        const app = await createSignedInApp({
          between: answering(async (request, toRealm) => {
            if (!request.url.endsWith('/oauth/token')) return undefined;
            const answer = await toRealm(request);
            const tokens = (await answer.json()) as { id_token: string };
            const [head, claims] = tokens.id_token.split('.');
            return Response.json({
              ...tokens,
              id_token: `${head}.${claims}.${'A'.repeat(86)}`,
            });
          }),
        });
        const answer = await back(app, await started(app));
        expect(app.browser.cookies.has(SESSION_COOKIE)).toBe(false);
        return answer;
      }
    ));

  it.each([
    ['revokes the session it replaces', [], true],
    ['replaces a session it cannot revoke', ['FAIL.refused'], false],
  ])('%s', (_what, failure, revokes) =>
    walk(
      {
        given: { session: 'live' },
        events: [
          'SIGN_IN',
          'DONE',
          'CALLBACK',
          'DONE',
          'DONE',
          'DONE',
          ...failure,
        ],
        ends: 'signed_in',
      },
      async () => {
        const app = await signedIn(
          revokes ? {} : { between: without('/oauth/revoke') }
        );
        const before = app.browser.cookies.get(SESSION_COOKIE) ?? '';
        const answer = await back(app, await started(app));
        expect(app.browser.cookies.get(SESSION_COOKIE)).not.toBe(before);
        expect(await app.store.get(before)).toBeUndefined();
        expect(app.realm.revokedTokens()).toHaveLength(revokes ? 1 : 0);
        return answer;
      }
    )
  );

  it('starts no session the store cannot keep', () =>
    walk(
      {
        events: [
          'SIGN_IN',
          'DONE',
          'CALLBACK',
          'DONE',
          'DONE',
          'DONE',
          'FAIL.server',
        ],
        ends: 'sign_in_failed.session_store',
      },
      async () => {
        const app = await createSignedInApp();
        const callback = await started(app);
        vi.spyOn(app.store, 'set').mockRejectedValue(new Error('down'));
        const answer = await back(app, callback);
        expect(answer.headers['Location']).toBe(FAILED);
        expect(app.browser.cookies.has(SESSION_COOKIE)).toBe(false);
        return answer;
      }
    ));
});

// outside replay: a console with no sign-in settings, and an account API that fails for one page
describe(`${flowId}, the pages`, () => {
  it.each([
    ['of a console with no sign-in', { setUp: false }, 'not_set_up'],
    ['of somebody not signed in', { session: 'none' }, 'no_session'],
  ])('sends the browser of a page %s to sign in', (_what, given, ends) =>
    walk(
      { given, events: ['OPEN_PAGE'], ends: `sign_in_required.${ends}` },
      async () =>
        'setUp' in given
          ? flowAnswer(await createTestApp().fetch('/'))
          : open(await createSignedInApp(), '/')
    )
  );

  it('shows a section, or that it could not be loaded', async () => {
    const app = await signedIn();
    await walk(
      {
        given: { session: 'live', section: 'shown' },
        events: ['OPEN_PAGE'],
        ends: 'page_shown',
      },
      async () => {
        const answer = await open(app, '/sessions');
        expect(answer.body).toContain('<nav');
        expect(answer.body).not.toContain('data-section-state="error"');
        return answer;
      }
    );
    app.realm.failAccountApi({ status: 503 });
    await walk(
      {
        given: { session: 'live', section: 'failed' },
        events: ['OPEN_PAGE'],
        ends: 'page_shown.error',
      },
      async () => {
        const answer = await open(app, '/sessions');
        expect(answer.body).toContain('<nav');
        expect(answer.body).toContain('data-section-state="error"');
        return answer;
      }
    );
  });

  it('says that nobody can sign in while no sign-in is set up', () =>
    walk(
      {
        given: { setUp: false },
        events: ['OPEN_SIGNED_OUT'],
        ends: 'signed_out_page.not_set_up',
      },
      async () => {
        const answer = await flowAnswer(
          await createTestApp().fetch('/signed-out')
        );
        expect(answer.body).toContain('Sign-in is not set up yet');
        expect(answer.body).not.toContain('action="/auth/login"');
        return answer;
      }
    ));
});

// outside replay: a post from elsewhere, and what the realm or a store answers at one moment
describe(`${flowId}, the sign-out`, () => {
  const LIVE = { session: 'live', origin: 'own', csrf: 'valid' };

  it('has no route while no sign-in is set up', () =>
    walk(
      {
        given: { setUp: false },
        events: ['SIGN_OUT'],
        ends: 'not_found.sign_in_not_set_up',
      },
      async () =>
        flowAnswer(
          await createTestApp().fetch('/auth/logout', {
            method: 'POST',
            headers: { origin: CONSOLE_ORIGIN },
          })
        )
    ));

  it('refuses a post from elsewhere, or without the session’s check value', async () => {
    const app = await signedIn();
    await walk(
      {
        given: { ...LIVE, origin: 'foreign' },
        events: ['SIGN_OUT'],
        ends: 'forbidden.foreign_origin',
      },
      () => signOut(app, { origin: 'https://elsewhere.example' })
    );
    await walk(
      {
        given: { ...LIVE, csrf: 'wrong' },
        events: ['SIGN_OUT'],
        ends: 'forbidden.csrf',
      },
      () => signOut(app, { csrf: 'wrong' })
    );
    expect((await open(app, '/')).status).toBe(200);
  });

  it('ends nothing where there is no session', () =>
    walk(
      {
        given: { ...LIVE, session: 'none' },
        events: ['SIGN_OUT'],
        ends: 'signed_out.no_session',
      },
      async () => signOut(await createSignedInApp())
    ));

  it('ends the session here and at the realm', () =>
    walk(
      { given: LIVE, events: ['SIGN_OUT'], ends: 'signed_out.end_session' },
      async () => {
        const app = await signedIn();
        const answer = await signOut(app);
        expect(answer.headers['Location']).toContain(
          `${TEST_ISSUER}/oauth/end-session?`
        );
        expect(app.realm.revokedTokens()).toHaveLength(1);
        expect(app.browser.cookies.has(SESSION_COOKIE)).toBe(false);
        return answer;
      }
    ));

  it('ends the session here alone when the realm has no end-session endpoint and revokes nothing', () =>
    walk(
      {
        given: LIVE,
        events: ['SIGN_OUT', 'FAIL.unavailable', 'FAIL.refused'],
        ends: 'signed_out.no_end_session',
      },
      async () => {
        const app = await signedIn({
          between: answering(async (request, toRealm) => {
            if (request.url.endsWith('/oauth/revoke'))
              return new Response(null, { status: 503 });
            if (request.url !== DISCOVERY) return undefined;
            const { end_session_endpoint: _none, ...metadata } = (await (
              await toRealm(request)
            ).json()) as Record<string, unknown>;
            return Response.json(metadata);
          }),
        });
        const answer = await signOut(app);
        expect(app.browser.cookies.has(SESSION_COOKIE)).toBe(false);
        expect(app.app.logged.at(-1)?.message).toBe(
          'a sign-out could not revoke its refresh token'
        );
        return answer;
      }
    ));

  it('fails when the store cannot drop the session', () =>
    walk(
      {
        given: LIVE,
        events: ['SIGN_OUT', 'DONE', 'DONE', 'FAIL.server'],
        ends: 'server_error.session_store_sign_out',
      },
      async () => {
        const app = await signedIn();
        vi.spyOn(app.store, 'delete').mockRejectedValue(new Error('down'));
        return signOut(app);
      }
    ));
});

// outside replay: the texts have no screen of their own, and which of them a page shows is the server's to say
describe(`${texts.id}, on a page`, () => {
  const REALM_TEXT = 'Everything about you';
  const QAUTH_TEXT = '>Your account</h1>';

  const page = async (
    heading: string | undefined,
    before: (app: SignedInApp) => void = () => undefined
  ) => {
    const app = await signedIn();
    if (heading !== undefined)
      app.realm.setTextOverrides({
        en: { 'account.overview.heading': heading },
      });
    before(app);
    const answer = await open(app, '/');
    return { answer, logged: app.app.logged };
  };

  it('shows the realm’s words', () =>
    texts.walk({ events: ['OPEN_PAGE'], ends: 'page.realm_text' }, async () => {
      const { answer } = await page(REALM_TEXT);
      expect(answer.body).toContain(`>${REALM_TEXT}</h1>`);
      return answer;
    }));

  it.each([
    ['the realm wrote none', 'none', undefined],
    ['the page cannot format the realm’s', 'unformattable', 'About {you'],
  ])('shows QAuth’s words when %s', (_what, text, heading) =>
    texts.walk(
      { given: { text }, events: ['OPEN_PAGE'], ends: 'page.qauth_text' },
      async () => {
        const { answer } = await page(heading);
        expect(answer.body).toContain(QAUTH_TEXT);
        expect(answer.body).not.toContain('>About');
        return answer;
      }
    )
  );

  it.each([
    ['the session ended', 'FAIL.ended', 401, 0],
    ['they cannot be read', 'FAIL.failed', 503, 1],
  ])('shows QAuth’s words when %s', (_what, event, status, warnings) =>
    texts.walk(
      { events: ['OPEN_PAGE', event], ends: 'page.qauth_text' },
      async () => {
        const { answer, logged } = await page(REALM_TEXT, ({ realm }) =>
          realm.failAccountApi({ status })
        );
        expect(answer.body).toContain(QAUTH_TEXT);
        expect(answer.body).not.toContain(REALM_TEXT);
        expect(logged).toHaveLength(warnings);
        return answer;
      }
    )
  );

  it('shows QAuth’s words with nobody signed in, and asks for no others', () =>
    texts.walk(
      {
        given: { session: 'none' },
        events: ['OPEN_PAGE'],
        ends: 'page.qauth_text',
      },
      async () => {
        const app = await createSignedInApp();
        app.realm.setTextOverrides({
          en: { 'account.signed-out.heading': REALM_TEXT },
        });
        const answer = await open(app, '/signed-out');
        expect(answer.body).toContain('You are signed out');
        expect(app.realm.requests).toEqual([]);
        return answer;
      }
    ));
});
