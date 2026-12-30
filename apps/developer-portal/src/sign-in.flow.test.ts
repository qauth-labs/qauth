import { createMemorySessionStore } from '@qauth-labs/node';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  type Between,
  createPortalApp,
  flowAnswer,
  ISSUER,
  PORTAL,
  type PortalApp,
  type PortalAppOptions,
} from './testing/portal-app';

/**
 * The walks of `developer.portal-sign-in` and `developer.portal-dashboard` (graphs/flows/developer): what the
 * portal's server answers to a sign-in, a sign-up, the realm's callback, a page, the sign-in page and a
 * sign-out, against the fake realm. What the pages show is replayed in a browser (their binding.yaml).
 */

vi.mock('@tanstack/react-start', async (original) => ({
  ...(await original<object>()),
  createServerFn: (await import('./testing/portal-app')).createServerFn,
}));
vi.mock('./server/portal-auth', async (original) => ({
  ...(await original<object>()),
  portalAuth: (await import('./testing/portal-app')).portalAuth,
}));

// Each app loads the portal's modules again, and the first load of a run compiles them.
vi.setConfig({ testTimeout: 30_000 });

const { id: flowId, walk } = flowWalks('developer/portal-sign-in');
const dashboard = flowWalks('developer/portal-dashboard');

const SESSION_COOKIE = '__Host-qauth_portal_session';
const LOGIN_COOKIE = '__Host-qauth-login';

/** The realm and the API, but `path` answers 503. */
const without =
  (path: string): Between =>
  ({ url }) =>
    new URL(url).pathname.endsWith(path)
      ? new Response(null, { status: 503 })
      : undefined;

const NO_DISCOVERY = without('/openid-configuration');

/** A portal somebody signed in to; `after` starts once they have. */
async function signedIn(
  options: PortalAppOptions = {},
  after?: Between
): Promise<PortalApp> {
  let done = false;
  const app = await createPortalApp({
    ...options,
    between: (request, onward) =>
      done ? after?.(request, onward) : options.between?.(request, onward),
  });
  await app.signIn();
  expect(app.cookies.has(SESSION_COOKIE)).toBe(true);
  done = true;
  return app;
}

/** Starts a sign-in, and where the realm sends the browser back. */
async function started(app: PortalApp, path = '/auth/login') {
  const start = await app.open(path);
  return new URL(app.realm.authorize(start.headers.get('location') ?? ''));
}

const back = async (app: PortalApp, callback: URL) =>
  flowAnswer(await app.open(`${callback.pathname}${callback.search}`));

const open = async (app: PortalApp, path: string) =>
  flowAnswer(await app.open(path));

const signOut = async (app: PortalApp, origin = PORTAL) =>
  flowAnswer(
    await app.open('/auth/logout', { method: 'POST', headers: { origin } })
  );

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

// outside replay: a redirect no browser stops at, and what the realm answers at one moment
describe(`${flowId}, the start of a sign-in`, () => {
  it('has no sign-in route while no sign-in is set up', () =>
    walk(
      {
        given: { setUp: false },
        events: ['SIGN_IN'],
        ends: 'not_found.sign_in_not_set_up',
      },
      async () => open(await createPortalApp({ setUp: false }), '/auth/login')
    ));

  it('refuses a browser that started too many', () =>
    walk(
      {
        given: { starts: 'overLimit' },
        events: ['SIGN_IN'],
        ends: 'too_many_requests.sign_in_starts',
      },
      async () => {
        const app = await createPortalApp();
        for (let n = 0; n < 20; n += 1) await app.open('/auth/login');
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
          await createPortalApp(),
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
        open(await createPortalApp({ between: NO_DISCOVERY }), '/auth/login')
    ));
});

// outside replay: a redirect no browser stops at, and what the realm answers at one moment
describe(`${flowId}, the start of a sign-up`, () => {
  it('asks the realm for its own sign-up', () =>
    walk(
      { given: { signUp: 'offered' }, events: ['SIGN_UP'], ends: 'atRealm' },
      async () => {
        const answer = await open(
          await createPortalApp({ realm: { signUp: true } }),
          '/register'
        );
        const asked = new URL(answer.headers['Location'] ?? '');
        expect(asked.href).toContain(`${ISSUER}/oauth/authorize?`);
        expect(asked.searchParams.get('prompt')).toBe('create');
        return answer;
      }
    ));

  it.each([
    [{ setUp: false }, [], 'sign_up_unavailable.not_set_up', { setUp: false }],
    [{ signUp: 'closed' }, [], 'sign_up_unavailable.closed', {}],
    [
      {},
      ['FAIL.unavailable'],
      'sign_up_unavailable.closed',
      { between: NO_DISCOVERY },
    ],
  ])('leads to the sign-in page: %j %j', (given, failure, ends, options) =>
    walk({ given, events: ['SIGN_UP', ...failure], ends }, async () =>
      open(await createPortalApp(options), '/register')
    )
  );

  it('leads a signed-in developer to the dashboard', () =>
    walk(
      {
        given: { session: 'live' },
        events: ['SIGN_UP'],
        ends: 'already_signed_in.sign_up',
      },
      async () => open(await signedIn(), '/register')
    ));
});

// outside replay: a redirect no browser stops at, and what the realm or a store answers at one moment
describe(`${flowId}, the realm’s answer`, () => {
  it('signs the developer in', () =>
    walk(
      { events: ['SIGN_IN', 'DONE', 'CALLBACK'], ends: 'signed_in' },
      async () => {
        const app = await createPortalApp();
        const answer = await back(
          app,
          await started(app, '/auth/login?returnTo=%2Fclients')
        );
        expect(answer.headers['Location']).toBe('/clients');
        expect(app.cookies.has(SESSION_COOKIE)).toBe(true);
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
        open(
          await createPortalApp({ setUp: false }),
          '/auth/callback?code=x&state=y'
        )
    ));

  it('is taken only so many times a minute', () =>
    walk(
      {
        given: { finishes: 'overLimit' },
        events: ['CALLBACK'],
        ends: 'too_many_requests.sign_in_finishes',
      },
      async () => {
        const app = await createPortalApp();
        const callback = '/auth/callback?code=x&state=y';
        for (let n = 0; n < 20; n += 1) await app.open(callback);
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
      async () => open(await createPortalApp(), '/auth/callback?code=x&state=y')
    ));

  it('cannot be checked while the realm cannot be read', () =>
    walk(
      {
        events: ['CALLBACK', 'FAIL.unavailable'],
        ends: 'sign_in_failed.callback_discovery',
      },
      async () => {
        const app = await createPortalApp({ between: NO_DISCOVERY });
        app.cookies.set(LOGIN_COOKIE, 'A'.repeat(43));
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
        const app = await createPortalApp();
        const callback = await started(app);
        const login = app.cookies.get(LOGIN_COOKIE) ?? '';
        await back(app, callback);
        app.cookies.set(LOGIN_COOKIE, login);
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
        const app = await createPortalApp();
        // Late in a second: the sign-in expires at a whole one, and the store drops it ten minutes on.
        const start = Math.ceil(Date.now() / 1000) * 1000 + 900;
        vi.useFakeTimers({ toFake: ['Date'], now: start });
        const callback = await started(app);
        vi.setSystemTime(start + 599_500);
        const answer = await back(app, callback);
        expect(app.logged.at(-1)?.fields).toMatchObject({
          code: 'login_expired',
        });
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
        const app = await createPortalApp();
        const url = await started(app);
        if (callback !== 'forged') url.searchParams.delete('code');
        for (const [name, value] of Object.entries(changed))
          url.searchParams.set(name, value);
        const answer = await back(app, url);
        expect(app.cookies.has(SESSION_COOKIE)).toBe(false);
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
        const app = await createPortalApp({ between: without('/oauth/token') });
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
        const app = await createPortalApp({
          between: async ({ url }, onward) => {
            if (!url.endsWith('/oauth/token')) return undefined;
            const tokens = (await (await onward()).json()) as {
              id_token: string;
            };
            const [head, claims] = tokens.id_token.split('.');
            return Response.json({
              ...tokens,
              id_token: `${head}.${claims}.${'A'.repeat(86)}`,
            });
          },
        });
        const answer = await back(app, await started(app));
        expect(app.cookies.has(SESSION_COOKIE)).toBe(false);
        return answer;
      }
    ));

  it.each([
    ['revokes the session it replaces', [], 1],
    ['replaces a session it cannot revoke', ['FAIL.refused'], 0],
  ])('%s', (_what, failure, revoked) =>
    walk(
      {
        given: { session: 'live' },
        events: [
          ...['SIGN_IN', 'DONE', 'CALLBACK', 'DONE', 'DONE', 'DONE'],
          ...failure,
        ],
        ends: 'signed_in',
      },
      async () => {
        const store = createMemorySessionStore();
        const app = await signedIn(
          { store },
          revoked === 1 ? undefined : without('/oauth/revoke')
        );
        const before = app.cookies.get(SESSION_COOKIE) ?? '';
        const answer = await back(app, await started(app));
        expect(app.cookies.get(SESSION_COOKIE)).not.toBe(before);
        expect(await store.get(before)).toBeUndefined();
        expect(app.realm.revokedTokens()).toHaveLength(revoked);
        return answer;
      }
    )
  );

  it('starts no session the store cannot keep', () =>
    walk(
      {
        events: [
          ...['SIGN_IN', 'DONE', 'CALLBACK', 'DONE', 'DONE', 'DONE'],
          'FAIL.server',
        ],
        ends: 'sign_in_failed.session_store',
      },
      async () => {
        const app = await createPortalApp({
          store: {
            ...createMemorySessionStore(),
            set: async () => {
              throw new Error('the store is down');
            },
          },
        });
        const answer = await back(app, await started(app));
        expect(app.cookies.has(SESSION_COOKIE)).toBe(false);
        return answer;
      }
    ));
});

/** The pages behind the gate, and what the realm's userinfo does to each. */
const NO_USERINFO = without('/oauth/userinfo');

// outside replay: what the server answers a page no browser may see, and a userinfo that fails at one moment
describe(`${flowId}, a page and the sign-in page`, () => {
  it.each([
    [{ setUp: false }, [], 'sign_in_required.not_set_up'],
    [{ session: 'none' }, [], 'sign_in_required.no_session'],
    [{ session: 'live' }, [], 'page_shown'],
    [
      { session: 'live' },
      ['FAIL.refused'],
      'sign_in_required.userinfo_refused',
    ],
  ])('gates a page: %j %j', (given, failure, ends) =>
    walk({ given, events: ['OPEN_PAGE', ...failure], ends }, async () => {
      const app =
        'session' in given && given.session === 'live'
          ? await signedIn({}, failure.length > 0 ? NO_USERINFO : undefined)
          : await createPortalApp({ setUp: !('setUp' in given) });
      const answer = await open(app, '/dashboard');
      expect(String(answer.body).includes('Log out')).toBe(
        ends === 'page_shown'
      );
      return answer;
    })
  );

  it.each([
    [{ setUp: false }, [], 'login_page.not_set_up', 'Sign-in is not set up'],
    [
      { session: 'none', failedQuery: false },
      [],
      'login_page',
      'You sign in on your QAuth sign-in page',
    ],
    [
      { session: 'none', failedQuery: true },
      [],
      'login_page.failed',
      'The sign-in did not finish. Try again.',
    ],
    [
      { session: 'live', failedQuery: false },
      ['FAIL.refused'],
      'login_page',
      'You sign in on your QAuth sign-in page',
    ],
    [{ session: 'live' }, [], 'already_signed_in', ''],
  ])('answers /login: %j %j', (given, failure, ends, shows) =>
    walk(
      { given, events: ['OPEN_SIGN_IN_PAGE', ...failure], ends },
      async () => {
        const app =
          'session' in given && given.session === 'live'
            ? await signedIn({}, failure.length > 0 ? NO_USERINFO : undefined)
            : await createPortalApp({ setUp: !('setUp' in given) });
        const answer = await open(
          app,
          'failedQuery' in given && given.failedQuery
            ? '/login?failed=true'
            : '/login'
        );
        expect(answer.body).toContain(shows);
        return answer;
      }
    )
  );
});

// outside replay: a post from another site, and what the realm or a store answers at one moment
describe(`${flowId}, the sign-out`, () => {
  it('has no sign-out route while no sign-in is set up', () =>
    walk(
      {
        given: { setUp: false },
        events: ['SIGN_OUT'],
        ends: 'not_found.sign_in_not_set_up',
      },
      async () => signOut(await createPortalApp({ setUp: false }))
    ));

  it('is not taken from another site', () =>
    walk(
      {
        given: { session: 'live', origin: 'foreign' },
        events: ['SIGN_OUT'],
        ends: 'forbidden.foreign_origin',
      },
      async () => {
        const app = await signedIn();
        const answer = await signOut(app, 'https://elsewhere.example');
        expect(app.cookies.has(SESSION_COOKIE)).toBe(true);
        return answer;
      }
    ));

  it.each([
    [[], 'signed_out.no_session'],
    [['FAIL.unavailable'], 'signed_out.no_session_no_end_session'],
  ])('ends the realm’s sign-in without a session here: %j', (failure, ends) =>
    walk(
      {
        given: { session: 'none', origin: 'own' },
        events: ['SIGN_OUT', ...failure],
        ends,
      },
      async () => {
        const app = await createPortalApp(
          failure.length > 0 ? { between: NO_DISCOVERY } : {}
        );
        const answer = await signOut(app);
        expect(answer.headers['Location']).not.toContain('id_token_hint');
        return answer;
      }
    )
  );

  it.each([
    ['at the realm too', [], 'signed_out.end_session', 1],
    [
      'here alone where the realm has no end-session endpoint',
      ['FAIL.unavailable'],
      'signed_out.no_end_session',
      1,
    ],
    [
      'though the refresh token could not be revoked',
      ['DONE', 'FAIL.refused'],
      'signed_out.end_session',
      0,
    ],
  ])('ends the session %s', (_what, steps, ends, revoked) =>
    walk(
      {
        given: { session: 'live', origin: 'own' },
        events: ['SIGN_OUT', ...steps],
        ends,
      },
      async () => {
        const store = createMemorySessionStore();
        const app = await signedIn(
          {
            store,
            realm:
              ends === 'signed_out.no_end_session'
                ? { withoutMetadata: ['end_session_endpoint'] }
                : {},
          },
          revoked === 1 ? undefined : without('/oauth/revoke')
        );
        const session = app.cookies.get(SESSION_COOKIE) ?? '';
        const answer = await signOut(app);
        expect(await store.get(session)).toBeUndefined();
        expect(app.realm.revokedTokens()).toHaveLength(revoked);
        expect(app.cookies.has(SESSION_COOKIE)).toBe(false);
        return answer;
      }
    )
  );

  it('fails when the store cannot drop the session', () =>
    walk(
      {
        given: { session: 'live', origin: 'own' },
        events: ['SIGN_OUT', 'DONE', 'DONE', 'FAIL.server'],
        ends: 'server_error.session_store_sign_out',
      },
      async () => {
        vi.spyOn(console, 'error').mockImplementation(() => undefined);
        const app = await signedIn({
          store: {
            ...createMemorySessionStore(),
            delete: async () => {
              throw new Error('the store is down');
            },
          },
        });
        const answer = await signOut(app);
        expect(app.cookies.has(SESSION_COOKIE)).toBe(true);
        return answer;
      }
    ));
});

// outside replay: the redirects of the portal's address, which no browser stops at
describe(`${dashboard.id}, by the portal’s server`, () => {
  it('leads a signed-in developer from / to the dashboard', () =>
    dashboard.walk(
      { events: ['OPEN_ROOT', 'DONE', 'FOLLOW'], ends: 'dashboard_shown' },
      async () => {
        const app = await signedIn();
        const root = await open(app, '/');
        expect(root).toMatchObject({
          status: 307,
          headers: { Location: '/dashboard' },
        });
        const answer = await open(app, root.headers['Location'] ?? '');
        expect(answer.body).toContain('Token Inspector');
        return answer;
      }
    ));

  it.each([
    ['OPEN_ROOT', '/', 'live', 'sign_in_required.userinfo_refused'],
    [
      'OPEN_DASHBOARD',
      '/dashboard',
      'live',
      'sign_in_required.userinfo_refused',
    ],
    ['OPEN_ROOT', '/', 'none', 'sign_in_required.no_session'],
    ['OPEN_DASHBOARD', '/dashboard', 'none', 'sign_in_required.no_session'],
  ])('sends %s to the sign-in page: %s, %s', (event, path, session, ends) =>
    dashboard.walk(
      {
        given: { session },
        events: [event, ...(session === 'live' ? ['FAIL.refused'] : [])],
        ends,
      },
      async () =>
        open(
          session === 'live'
            ? await signedIn({}, NO_USERINFO)
            : await createPortalApp(),
          path
        )
    )
  );
});
