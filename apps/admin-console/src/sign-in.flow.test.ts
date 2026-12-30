import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { answering, without } from './testing/between';
import {
  ADMIN_NAME,
  type AdminFailureOptions,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import { flowAnswer } from './testing/flow-answer';
import { CONSOLE_ORIGIN, createTestApp } from './testing/render';
import {
  createSignedInApp,
  type SignedInApp,
  TEST_ADMIN_API_URL,
  TEST_ISSUER,
  TEST_SESSION_SECRET,
} from './testing/signed-in';

/**
 * The walks of `admin.console-sign-in` (graphs/flows/admin): what the console's own handler answers to a
 * sign-in, its callback, a signed-in page, a sign-out and the signed-out page, against the fake operator
 * realm. What the pages show is replayed in a browser (console-sign-in/binding.yaml).
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const { id: flowId, walk } = flowWalks('admin/console-sign-in');

const SESSION_COOKIE = '__Host-qauth-session';
const LOGIN_COOKIE = '__Host-qauth-login';
const DISCOVERY = `${TEST_ISSUER}/.well-known/openid-configuration`;

/** Starts a sign-in, and where the realm sends the browser back. */
async function started({ browser, realm }: SignedInApp, path = '/auth/login') {
  const start = await browser.fetch(path);
  return new URL(realm.authorize(start.headers.get('location') ?? ''));
}

const open = async ({ browser }: SignedInApp, path: string, site?: string) =>
  flowAnswer(
    await browser.fetch(
      path,
      site === undefined ? {} : { headers: { 'sec-fetch-site': site } }
    )
  );

const back = (app: SignedInApp, callback: URL) =>
  open(app, `${callback.pathname}${callback.search}`);

/** A console an admin signed in to, whose browser opened its first page. */
async function signedIn(
  options: Parameters<typeof createSignedInApp>[0] = {}
): Promise<SignedInApp> {
  const app = await createSignedInApp(options);
  await app.browser.signIn();
  expect(app.browser.cookies.has(SESSION_COOKIE)).toBe(true);
  return app;
}

/** What the console asked of the admin API. */
const adminCalls = ({ realm }: SignedInApp) =>
  realm.requests.filter(({ url }) => url.startsWith(TEST_ADMIN_API_URL)).length;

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

  it('leads a browser with a session on to it when another site started it', () =>
    walk(
      {
        given: { arrival: 'otherSite', session: 'live' },
        events: ['SIGN_IN'],
        ends: 'arrival_shown',
      },
      async () => {
        const answer = await open(
          await signedIn(),
          '/auth/login?returnTo=/users',
          'cross-site'
        );
        expect(answer.body).toContain(
          `href="${CONSOLE_ORIGIN}/auth/login?returnTo=%2Fusers&amp;opened-by=another-site"`
        );
        return answer;
      }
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
        for (let n = 0; n < 20; n += 1)
          expect((await app.browser.fetch('/auth/login')).status).toBe(302);
        const answer = await open(app, '/auth/login');
        expect(answer.body).toBe('Too many sign-ins. Try again in a minute.');
        expect(Number(answer.headers['Retry-After'])).toBeGreaterThan(0);
        return answer;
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
    ['', null],
    ['?fresh', '0'],
  ])('sends the browser to the realm: /auth/login%s', (query, maxAge) =>
    walk({ events: ['SIGN_IN'], ends: 'atRealm' }, async () => {
      const answer = await open(
        await createSignedInApp(),
        `/auth/login${query}`
      );
      const asked = new URL(answer.headers['Location'] ?? '');
      expect(`${asked.origin}${asked.pathname}`).toBe(
        `${TEST_ISSUER}/oauth/authorize`
      );
      expect(Object.fromEntries(asked.searchParams)).toMatchObject({
        response_type: 'code',
        client_id: 'admin-console',
        redirect_uri: `${CONSOLE_ORIGIN}/auth/callback`,
        code_challenge_method: 'S256',
        resource: 'urn:qauth:aud:admin:v1-rc.0',
      });
      expect(asked.searchParams.get('max_age')).toBe(maxAge);
      expect(answer.headers['Set-Cookie']).toContain(`${LOGIN_COOKIE}=`);
      return answer;
    })
  );
});

// outside replay: a redirect no browser stops at, and what the realm or a store answers at one moment
describe(`${flowId}, the realm’s answer`, () => {
  it('signs the admin in', () =>
    walk(
      { events: ['SIGN_IN', 'DONE', 'CALLBACK'], ends: 'signed_in' },
      async () => {
        const app = await createSignedInApp();
        const answer = await back(
          app,
          await started(app, '/auth/login?returnTo=%2Fserver-info')
        );
        expect(answer.headers['Location']).toBe('/server-info');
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
        const answer = await open(app, '/auth/callback?code=x&state=y');
        expect(app.app.logged.at(-1)?.fields['code']).toBe('discovery_failed');
        return answer;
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
        given: { callback },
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
        expect(app.browser.cookies.has(SESSION_COOKIE)).toBe(false);
        expect(app.app.logged.at(-1)?.fields['code']).toBe('store_unavailable');
        return answer;
      }
    ));
});

const OPERATOR = {
  session: 'live',
  realm: 'operatorRealm',
  arrival: 'direct',
};

// outside replay: a console with no sign-in settings, a session no browser can bring, and an admin API that fails
describe(`${flowId}, a signed-in page`, () => {
  it('sends the browser of a console with no sign-in to the signed-out page', () =>
    walk(
      {
        given: { setUp: false },
        events: ['OPEN_PAGE'],
        ends: 'sign_in_required.not_set_up',
      },
      async () => flowAnswer(await createTestApp().fetch('/'))
    ));

  it('sends the browser of somebody not signed in there', () =>
    walk(
      {
        given: { session: 'none' },
        events: ['OPEN_PAGE'],
        ends: 'sign_in_required.no_session',
      },
      async () => open(await createSignedInApp(), '/')
    ));

  it('takes no session that holds no key of its tokens', () =>
    walk(
      {
        given: { session: 'unbound' },
        events: ['OPEN_PAGE'],
        ends: 'sign_in_required.unbound_session',
      },
      async () => {
        const app = await signedIn();
        const id = app.browser.cookies.get(SESSION_COOKIE) ?? '';
        const { dpop, ...unbound } = (await app.store.get(id)) ?? {};
        expect(dpop).toBeDefined();
        await app.store.set(id, unbound as never, 3600);
        const answer = await open(app, '/');
        expect(adminCalls(app)).toBe(0);
        return answer;
      }
    ));

  it('leads on to the page another site opened, and calls no API before', () =>
    walk(
      {
        given: { ...OPERATOR, arrival: 'otherSite' },
        events: ['OPEN_PAGE'],
        ends: 'arrival_shown',
      },
      async () => {
        const app = await signedIn();
        await open(app, '/');
        const calls = adminCalls(app);
        const answer = await open(app, '/users', 'cross-site');
        expect(answer.body).toContain(
          `href="${CONSOLE_ORIGIN}/users?opened-by=another-site"`
        );
        expect(adminCalls(app)).toBe(calls);
        return answer;
      }
    ));

  it('opens at once when the realm sends the browser back', () =>
    walk(
      {
        given: { ...OPERATOR, arrival: 'afterSignIn' },
        events: ['OPEN_PAGE'],
        ends: 'page_shown',
      },
      async () => {
        const answer = await open(await signedIn(), '/', 'cross-site');
        expect(answer.body).toContain(ADMIN_NAME);
        return answer;
      }
    ));

  it('shows a realm-local admin their realm alone', () =>
    walk(
      {
        given: { ...OPERATOR, realm: 'tenant' },
        events: ['OPEN_PAGE'],
        ends: 'page_shown',
      },
      async () => {
        const app = await signedIn({ operator: false });
        const answer = await open(app, '/');
        expect(answer.body).toContain('Acme');
        expect(answer.body).not.toContain('name="realm"');
        return answer;
      }
    ));

  it('is shown when the admin may not read the console’s realm', () =>
    walk(
      {
        given: OPERATOR,
        events: ['OPEN_PAGE', 'FAIL.refused', 'FAIL.forbidden'],
        ends: 'page_shown',
      },
      async () => {
        const answer = await open(
          await signedIn({ tenantGrantOnly: true }),
          '/'
        );
        expect(answer.body).toContain(new URL(TEST_ISSUER).host);
        expect(answer.body).not.toContain(`<option value="${TENANT_REALM_ID}"`);
        return answer;
      }
    ));

  const ENDED: AdminFailureOptions = { status: 401, code: 'invalid_token' };
  it.each([
    [
      'the session ended',
      'GET ',
      ENDED,
      ['FAIL.signedOut'],
      'sign_in_required.session_ended',
    ],
    ['the read fails', 'GET ', {}, ['FAIL.server'], 'server_error.realm_read'],
    [
      'the session ended before the list',
      'GET realms',
      ENDED,
      ['DONE', 'FAIL.signedOut'],
      'sign_in_required.session_ended',
    ],
    [
      'the list fails',
      'GET realms',
      {},
      ['DONE', 'FAIL.server'],
      'server_error.realm_read',
    ],
  ] as const)('is not shown when %s', (_what, route, failure, events, ends) =>
    walk(
      { given: OPERATOR, events: ['OPEN_PAGE', ...events], ends },
      async () => {
        const app = await signedIn();
        app.realm.failAdminApi('the cause no page names', {
          route,
          ...failure,
        });
        const answer = await open(app, '/');
        expect(answer.body).not.toContain('the cause no page names');
        return answer;
      }
    )
  );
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
        const end = new URL(answer.headers['Location'] ?? '');
        expect(`${end.origin}${end.pathname}`).toBe(
          `${TEST_ISSUER}/oauth/end-session`
        );
        expect(end.searchParams.get('post_logout_redirect_uri')).toBe(
          `${CONSOLE_ORIGIN}/signed-out`
        );
        expect(
          app.realm.requests.some(({ url }) => url.endsWith('/oauth/revoke'))
        ).toBe(true);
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

// outside replay: a console with no sign-in settings, which no check server runs
describe(`${flowId}, the signed-out page`, () => {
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
