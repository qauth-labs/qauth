import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import type { AccountActions, ActionResult } from './server/account-actions';
import { csrfValue } from './server/csrf';
import {
  ACCOUNT_PREFIX,
  FAKE_TRACE_ID,
  OTHER_SUBJECT,
  PERSON_NAME,
  PERSON_SUBJECT,
} from './testing/fake-account-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE, TRACE_ID } from './testing/render';
import {
  createSignedInApp,
  TEST_ISSUER,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * THE CONSOLE, SIGNED IN (#684): its sign-in through the realm's
 * `/oauth/authorize`, its sessions, its pages, its actions and the
 * fresh-authentication challenge, run through the console's own request
 * handler against a fake realm (`testing/fake-account-realm.ts`), with the
 * node SDK as it ships. The realm signs the person in at once: the sign-in
 * ceremony is the realm's, and its own suites test it.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

/** The session cookie's name: `__Host-` on an https origin. */
const SESSION_COOKIE = '__Host-qauth-session';

/** Every section's page, as the navigation lists them. */
const SECTION_PATHS = [
  '/profile',
  '/security',
  '/sessions',
  '/security-log',
  '/connected-apps',
] as const;

/** A change the tests register as a section would: it needs a recent sign-in at the account API. */
const TEST_ACTIONS: AccountActions = {
  'test.change': {
    input: (value) =>
      typeof value === 'object' &&
      value !== null &&
      typeof (value as { note?: unknown }).note === 'string'
        ? value
        : undefined,
    run: async (api, input) =>
      (await api.call('PUT', '/profile/note', input)).data,
  },
  'test.read': { run: async (api) => (await api.call('GET', '/profile')).data },
};

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

async function signedIn(options: { readonly actions?: AccountActions } = {}) {
  const setup = await createSignedInApp({ actions: TEST_ACTIONS, ...options });
  await setup.browser.signIn();
  const csrfOf = (browser: TestBrowser) =>
    csrfValue(TEST_SESSION_SECRET, browser.cookies.get(SESSION_COOKIE) ?? '');
  /** Post `body` to the action route from `browser`, as the console's page does. */
  const post = async (
    body: Record<string, unknown>,
    { browser = setup.browser, origin = CONSOLE_ORIGIN } = {}
  ) => {
    const response = await browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf: csrfOf(browser), ...body }),
    });
    return {
      status: response.status,
      body: (await response.json()) as ActionResult,
    };
  };
  return { ...setup, csrf: csrfOf(setup.browser), csrfOf, post };
}

describe('signing in', () => {
  it('goes through the realm’s authorization endpoint as a private_key_jwt client, and leaves the browser a session id alone', async () => {
    const { browser, realm } = await createSignedInApp();
    const start = await browser.fetch('/auth/login');
    expect(start.status).toBe(302);
    const authorization = new URL(start.headers.get('location') ?? '');
    expect(`${authorization.origin}${authorization.pathname}`).toBe(
      `${TEST_ISSUER}/oauth/authorize`
    );
    const query = authorization.searchParams;
    expect(query.get('response_type')).toBe('code');
    expect(query.get('client_id')).toBe('account-console');
    expect(query.get('redirect_uri')).toBe(`${CONSOLE_ORIGIN}/auth/callback`);
    expect(query.get('code_challenge_method')).toBe('S256');
    expect(query.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(query.get('state')).toBeTruthy();
    expect(query.get('nonce')).toBeTruthy();
    expect(query.get('resource')).toBe('urn:qauth:aud:account:v1-rc.1');
    expect(query.get('scope')?.split(' ').sort()).toEqual(
      ['openid', 'qauth:account:read', 'qauth:account:write'].sort()
    );
    expect(query.has('max_age')).toBe(false);

    const callback = new URL(
      realm.authorize(start.headers.get('location') ?? '')
    );
    const done = await browser.fetch(`${callback.pathname}${callback.search}`);
    expect(done.status).toBe(303);
    expect(done.headers.get('location')).toBe('/');
    const session = browser.setCookies.find((cookie) =>
      cookie.startsWith(`${SESSION_COOKIE}=`)
    );
    expect(session).toMatch(/; HttpOnly/i);
    expect(session).toMatch(/; Secure/i);
    expect(session).toMatch(/; SameSite=Lax/i);
    expect([...browser.cookies.keys()]).toEqual([SESSION_COOKIE]);

    // The token request authenticated the console with its key: a client assertion, no secret.
    const tokenRequest = realm.requests.find(
      (request) => request.url === `${TEST_ISSUER}/oauth/token`
    );
    const form = new URLSearchParams(tokenRequest?.body);
    expect(form.get('client_assertion_type')).toBe(
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
    );
    expect(form.has('client_secret')).toBe(false);
    expect(form.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
  });

  it('asks the realm for a sign-in as recent as the query says, and ignores a value that is no number of seconds', async () => {
    const { browser } = await createSignedInApp();
    for (const [maxAge, sent] of [
      ['0', '0'],
      ['300', '300'],
      ['abc', null],
      ['-1', null],
      ['1e3', null],
      ['999999999', null],
    ] as const) {
      const start = await browser.fetch(`/auth/login?maxAge=${maxAge}`);
      const query = new URL(start.headers.get('location') ?? '').searchParams;
      expect(query.get('max_age'), maxAge).toBe(sent);
    }
  });

  it('comes back to the page it was asked from, and to no other site', async () => {
    const { browser } = await createSignedInApp();
    const back = await browser.signIn('/auth/login?returnTo=%2Fsessions');
    expect(back.headers.get('location')).toBe('/sessions');

    const elsewhere = await (
      await createSignedInApp()
    ).browser.fetch('/auth/login?returnTo=https%3A%2F%2Fattacker.example%2F');
    expect(elsewhere.status).toBe(303);
    expect(elsewhere.headers.get('location')).toBe('/signed-out?failed=true');
  });

  it('refuses a browser that finishes too many, before it asks the realm again', async () => {
    const { newBrowser, realm } = await createSignedInApp();
    const busy = newBrowser('203.0.113.7');
    for (let n = 0; n < 20; n += 1) {
      expect((await busy.fetch('/auth/callback?code=x&state=y')).status).toBe(
        303
      );
    }
    const asked = realm.requests.length;
    const refused = await busy.fetch('/auth/callback?code=x&state=y');
    expect(refused.status).toBe(429);
    expect(Number(refused.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(realm.requests).toHaveLength(asked);
    expect((await newBrowser('198.51.100.4').signIn()).status).toBe(303);
  });

  it('tells the realm which visitor each token request is for', async () => {
    const { newBrowser, realm } = await createSignedInApp();
    await newBrowser('203.0.113.7').signIn();
    // An IPv4 address in IPv6 form is sent as IPv4, and what the visitor claims is not sent.
    const second = newBrowser('::ffff:198.51.100.4');
    const start = await second.fetch('/auth/login');
    const callback = new URL(
      realm.authorize(start.headers.get('location') ?? '')
    );
    await second.fetch(`${callback.pathname}${callback.search}`, {
      headers: { 'x-forwarded-for': '192.0.2.99' },
    });
    const sent = realm.requests
      .filter(
        ({ method, url }) => method === 'POST' && url.endsWith('/oauth/token')
      )
      .map(({ headers }) => headers.get('x-forwarded-for'));
    expect(sent).toEqual(['203.0.113.7', '198.51.100.4']);
  });

  it('refuses a browser that starts too many, without keeping their pending logins', async () => {
    const { browser } = await createSignedInApp();
    for (let start = 0; start < 20; start += 1) {
      expect((await browser.fetch('/auth/login')).status).toBe(302);
    }
    const refused = await browser.fetch('/auth/login');
    expect(refused.status).toBe(429);
    expect(Number(refused.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(refused.headers.get('location')).toBeNull();
  });

  it('that fails lands on the signed-out page, which says so', async () => {
    const { browser, realm } = await createSignedInApp();
    const start = await browser.fetch('/auth/login');
    const callback = new URL(
      realm.authorize(start.headers.get('location') ?? '')
    );
    callback.searchParams.set('state', 'not-the-state');
    const failed = await browser.fetch(
      `${callback.pathname}${callback.search}`
    );
    expect(failed.status).toBe(303);
    expect(failed.headers.get('location')).toBe('/signed-out?failed=true');
    expect(browser.cookies.has(SESSION_COOKIE)).toBe(false);
    const page = await (await browser.fetch('/signed-out?failed=true')).text();
    expect(page).toContain(escaped(en.t('account.signed-out.failed')));
  });
});

describe('the signed-out page', () => {
  it('starts the sign-in with a form, and leads nowhere else', async () => {
    const { browser } = await createSignedInApp();
    const html = await (await browser.fetch('/signed-out')).text();
    expect(html).toContain('<form action="/auth/login" method="get">');
    expect(html).toContain(en.t('account.signed-out.sign-in'));
    expect(html).not.toContain(escaped(en.t('account.signed-out.failed')));
    expect(html).not.toContain('<nav');
  });

  it('is where a signed-in page sends a browser with no session', async () => {
    const { browser } = await createSignedInApp();
    for (const path of ['/', ...SECTION_PATHS]) {
      const response = await browser.fetch(path);
      expect(response.status, path).toBe(307);
      expect(response.headers.get('location'), path).toBe('/signed-out');
    }
  });
});

describe('the signed-in shell', () => {
  it('names the person, offers the sign-out, and lists every section, the current one marked', async () => {
    const { browser, csrf } = await signedIn();
    for (const path of ['/', ...SECTION_PATHS]) {
      const response = await browser.fetch(path);
      expect(response.status, path).toBe(200);
      const html = await response.text();
      expect(html, path).toContain('data-layout="phone-first"');
      expect(html, path).toContain(
        escaped(en.t('account.shell.signed-in-as', { person: PERSON_NAME }))
      );
      expect(html, path).toContain(
        `<input type="hidden" name="csrf" value="${csrf}"/>`
      );
      expect(html, path).toMatch(
        /<form [^>]*action="\/auth\/logout" method="post">/
      );
      for (const [href, key] of [
        ['/', 'account.nav.overview'],
        ['/profile', 'account.nav.profile'],
        ['/security', 'account.nav.security'],
        ['/sessions', 'account.nav.sessions'],
        ['/security-log', 'account.nav.security-log'],
        ['/connected-apps', 'account.nav.connected-apps'],
      ] as const) {
        const current = href === path ? ' aria-current="page"' : '';
        expect(html, `${path} → ${href}`).toContain(
          `<a href="${href}"${current}>${escaped(en.t(key))}</a>`
        );
      }
      expect(html.match(/aria-current="page"/g), path).toHaveLength(1);
      // The dark mode switch: drawn invisible in its place, for the page's script to show.
      const toggle =
        html.match(/<button[^>]*data-theme-toggle=""[^>]*>/)?.[0] ?? '';
      expect(toggle, path).toMatch(/class="[^"]*\binvisible\b/);
      expect(toggle, path).toContain('aria-pressed="false"');
      expect(toggle, path).not.toMatch(/\shidden(?:=""|\s|>)/);
      // The Authority Tree section has its slot, which nothing fills before its beta.
      expect(html, path).not.toContain('data-slot="authority-tree"');
    }
  });

  it('shows no state preview outside the checks’ build', async () => {
    const { browser } = await signedIn();
    const html = await (await browser.fetch('/profile?state=error')).text();
    expect(html).toContain('data-profile-email="sign-in"');
    expect(html).not.toContain('data-section-state="error"');
    // Nor another account's addresses: the person's own are shown.
    const passkeyOnly = await (
      await browser.fetch('/profile?state=passkey-only')
    ).text();
    expect(passkeyOnly).toContain('data-profile-email="sign-in"');
    const address = await (
      await browser.fetch('/profile/address?state=changed')
    ).text();
    expect(address).not.toContain('data-address-outcome');
    expect(address).toContain('data-address-form');
    const deletion = await (
      await browser.fetch('/security/delete-account?state=blocked')
    ).text();
    expect(deletion).toContain('data-deletion-form');
    expect(deletion).not.toContain('data-deletion-blocked');
    // Nor a section's own: the sessions shown are the account's.
    const sessions = await (
      await browser.fetch('/sessions?state=only-this')
    ).text();
    expect(sessions).toContain(
      'data-session="7c1e5a2b-4d3f-4b6a-9e8d-2f1a0b9c8d7e"'
    );
    expect(sessions).not.toContain('data-section-state="error"');
    const log = await (await browser.fetch('/security-log?state=empty')).text();
    expect(log).toContain('data-security-log-entry=');
    expect(log).not.toContain(en.t('account.security-log.none'));
    const apps = await (
      await browser.fetch('/connected-apps?state=empty')
    ).text();
    expect(apps).toContain('data-connected-app=');
    expect(apps).not.toContain(en.t('account.connected-apps.none'));
  });

  it('lets its forms lead on to the realm, whose answers they are redirected to', async () => {
    const { browser } = await signedIn();
    for (const path of ['/', '/sessions', '/signed-out']) {
      const policy =
        (await browser.fetch(path)).headers.get('content-security-policy') ??
        '';
      expect(policy, path).toContain(`form-action 'self' ${TEST_ISSUER};`);
    }
  });

  it('runs only scripts the answer’s nonce allows, the theme script among them', async () => {
    const { browser } = await signedIn();
    for (const path of ['/', ...SECTION_PATHS, '/signed-out']) {
      const page = readPage(await (await browser.fetch(path)).text());
      for (const script of page.scripts) expect(script.nonce, path).toBe(NONCE);
      // The theme script, from the console's own origin (`/assets/` once built).
      expect(
        page.scripts.some(
          (script) => script.src?.endsWith('/theme.js') === true
        )
      ).toBe(true);
      expect(page.scriptAttributes).toEqual([]);
      expect(page.inlineStyles).toEqual([]);
    }
  });
});

describe('the tokens', () => {
  it('appear in no page, no script of a page, no cookie and no answer of an action', async () => {
    const { browser, realm, post, clientKeyD } = await signedIn();
    const pages = await Promise.all(
      ['/', ...SECTION_PATHS, '/signed-out'].map(async (path) =>
        (await browser.fetch(path)).text()
      )
    );
    const answers = [
      JSON.stringify((await post({ action: 'run', name: 'test.read' })).body),
      JSON.stringify(
        (
          await post({
            action: 'run',
            name: 'test.change',
            input: { note: 'a' },
          })
        ).body
      ),
    ];
    const tokens = realm.issuedTokens();
    expect(tokens.length).toBeGreaterThanOrEqual(3);
    for (const token of tokens) {
      for (const html of pages) {
        expect(html).not.toContain(token);
        for (const script of readPage(html).scripts)
          expect(script.snippet).not.toContain(token);
      }
      for (const cookie of browser.setCookies)
        expect(cookie).not.toContain(token);
      for (const answer of answers) expect(answer).not.toContain(token);
    }
    // Nor the console's client key: no private JWK member at all.
    for (const html of pages) {
      expect(html).not.toContain(clientKeyD);
      expect(html).not.toMatch(/"d"\s*:/);
    }
    // The session cookie is an opaque id: no dot, so no JWT.
    expect(browser.cookies.get(SESSION_COOKIE)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('go to the account API as a Bearer token, from the server alone', async () => {
    const { post, realm } = await signedIn();
    await post({ action: 'run', name: 'test.read' });
    const calls = realm.requests.filter((request) =>
      request.url.startsWith(`${TEST_ISSUER}${ACCOUNT_PREFIX}`)
    );
    expect(calls).toHaveLength(1);
    expect(calls[0]?.headers.get('authorization')).toMatch(
      /^Bearer fake-access-token-/
    );
    expect(calls[0]?.headers.get('cookie')).toBeNull();
  });
});

describe('signing out', () => {
  const form = (csrf: string, origin = CONSOLE_ORIGIN): RequestInit => ({
    method: 'POST',
    headers: { origin, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ csrf }).toString(),
  });

  it('revokes the refresh token, ends the session and sends the browser to the realm’s end-session endpoint', async () => {
    const { browser, csrf, realm } = await signedIn();
    const refreshToken = realm
      .issuedTokens()
      .find((token) => token.startsWith('fake-refresh-'));
    const out = await browser.fetch('/auth/logout', form(csrf));
    expect(out.status).toBe(303);
    const location = new URL(out.headers.get('location') ?? '');
    expect(`${location.origin}${location.pathname}`).toBe(
      `${TEST_ISSUER}/oauth/end-session`
    );
    expect(location.searchParams.get('post_logout_redirect_uri')).toBe(
      `${CONSOLE_ORIGIN}/signed-out`
    );
    expect(location.searchParams.get('id_token_hint')).toBeTruthy();
    expect(realm.revokedTokens()).toEqual([refreshToken]);
    expect(browser.cookies.has(SESSION_COOKIE)).toBe(false);
    // The realm's end-session endpoint sends the browser back to the signed-out page.
    const back = await realm.fetch(location.href);
    expect(back.headers.get('location')).toBe(`${CONSOLE_ORIGIN}/signed-out`);
    expect((await browser.fetch('/')).status).toBe(307);
  });

  it('refuses a post without the check value, or from another site', async () => {
    const { browser, csrf } = await signedIn();
    expect((await browser.fetch('/auth/logout', form('wrong'))).status).toBe(
      403
    );
    expect(
      (
        await browser.fetch(
          '/auth/logout',
          form(csrf, 'https://attacker.example')
        )
      ).status
    ).toBe(403);
    const noOrigin = await browser.fetch('/auth/logout', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ csrf }).toString(),
    });
    expect(noOrigin.status).toBe(403);
    // A browser's own word on where the post came from decides: another
    // site's form carries the console's Origin in vain.
    const crossSite = await browser.fetch('/auth/logout', {
      method: 'POST',
      headers: {
        origin: CONSOLE_ORIGIN,
        'sec-fetch-site': 'cross-site',
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf }).toString(),
    });
    expect(crossSite.status).toBe(403);
    expect((await browser.fetch('/')).status).toBe(200);
  });

  it('takes the form post a browser sends from the console’s page, whose Origin is null', async () => {
    const { browser, csrf } = await signedIn();
    const out = await browser.fetch('/auth/logout', {
      method: 'POST',
      headers: {
        origin: 'null',
        'sec-fetch-site': 'same-origin',
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf }).toString(),
    });
    expect(out.status).toBe(303);
    expect(out.headers.get('location')).toMatch(
      /^https:\/\/id\.example\/oauth\/end-session\?/
    );
  });
});

describe('an action', () => {
  it('runs on the server and answers the page JSON', async () => {
    const { post, realm } = await signedIn();
    const answer = await post({
      action: 'run',
      name: 'test.change',
      input: { note: 'hello' },
    });
    expect(answer).toEqual({
      status: 200,
      body: {
        kind: 'done',
        name: 'test.change',
        data: { changed: '/profile/note' },
      },
    });
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'PUT',
        path: '/profile/note',
        body: { note: 'hello' },
      },
    ]);
  });

  it('refuses a post from another site, without the check value, or that is no JSON', async () => {
    const { post, browser, csrf, realm } = await signedIn();
    const run = { action: 'run', name: 'test.change', input: { note: 'x' } };
    expect(
      (await post(run, { origin: 'https://attacker.example' })).status
    ).toBe(403);
    expect((await post({ ...run, csrf: 'wrong' })).status).toBe(403);
    const asForm = await browser.fetch('/actions/account', {
      method: 'POST',
      headers: {
        origin: CONSOLE_ORIGIN,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf }).toString(),
    });
    expect(asForm.status).toBe(415);
    for (const body of ['[]', '"run"', 'null', 'not json']) {
      const response = await browser.fetch('/actions/account', {
        method: 'POST',
        headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
        body,
      });
      expect(response.status, body).toBe(400);
    }
    expect(
      (await post({ action: 'run', name: 'Not A Name' })).body
    ).toMatchObject({
      kind: 'refused',
      code: 'bad_request',
    });
    expect(
      (await post({ action: 'run', name: 'test.change', input: 'no note' }))
        .body
    ).toEqual({
      kind: 'refused',
      status: 400,
      code: 'bad_request',
    });
    expect(realm.changes()).toEqual([]);
  });

  it('runs the sections’ actions alone: no name the console does not register, nor an object’s own keys', async () => {
    const { post } = await signedIn();
    for (const name of [
      'nothing.here',
      'constructor',
      'toString',
      'hasOwnProperty',
    ]) {
      expect((await post({ action: 'run', name })).body, name).toEqual({
        kind: 'refused',
        status: 404,
        code: 'unknown_action',
      });
    }
    // The console's own actions are its sections': the tests' are not among them.
    const shipped = await signedIn({ actions: undefined });
    expect(
      (await shipped.post({ action: 'run', name: 'test.read' })).body
    ).toMatchObject({
      code: 'unknown_action',
    });
  });

  it('answers a browser that is not signed in with signedOut', async () => {
    const { browser, csrf } = await signedIn();
    browser.cookies.clear();
    const response = await browser.fetch('/actions/account', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, action: 'run', name: 'test.read' }),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ kind: 'signedOut' });
  });

  it('passes the account API’s refusal on with its trace id, and logs a failure by name', async () => {
    const { post, realm, app } = await signedIn();
    realm.failAccountApi({ status: 503 });
    expect((await post({ action: 'run', name: 'test.read' })).body).toEqual({
      kind: 'refused',
      status: 503,
      code: 'service_unavailable',
      traceId: FAKE_TRACE_ID,
      name: 'test.read',
    });
    realm.failAccountApi({ unreachable: true });
    expect((await post({ action: 'run', name: 'test.read' })).body).toEqual({
      kind: 'refused',
      status: 502,
      code: 'account_api_unavailable',
      traceId: TRACE_ID,
    });
    expect(app.logged).toContainEqual(
      expect.objectContaining({
        message: 'an account action could not reach the account API',
        fields: expect.objectContaining({ error: 'TypeError' }),
      })
    );
  });
});

describe('the fresh-authentication challenge (ACC-02)', () => {
  /** A signed-in person whose sign-in is older than the account API's five minutes. */
  async function staleSignIn() {
    const setup = await signedIn();
    setup.realm.ageSignIn(600);
    return setup;
  }

  it('sends the person to sign in again with the max_age asked for, then finishes the action once', async () => {
    const { post, browser, realm, csrfOf } = await staleSignIn();
    const firstRefresh = realm
      .issuedTokens()
      .find((token) => token.startsWith('fake-refresh-'));
    const run = await post({
      action: 'run',
      name: 'test.change',
      input: { note: 'after a new sign-in' },
      returnTo: '/security?tab=password',
    });
    expect(run.body.kind).toBe('signInAgain');
    // Nothing changed yet.
    expect(realm.changes()).toEqual([]);
    const url = new URL((run.body as { url: string }).url, CONSOLE_ORIGIN);
    expect(url.pathname).toBe('/auth/login');
    expect(url.searchParams.get('maxAge')).toBe('300');
    const returnTo = new URL(
      url.searchParams.get('returnTo') ?? '',
      CONSOLE_ORIGIN
    );
    expect(returnTo.pathname).toBe('/security');
    expect(returnTo.searchParams.get('tab')).toBe('password');
    const id = returnTo.searchParams.get('resume') ?? '';
    expect(id).toMatch(/^[A-Za-z0-9_-]{22}$/);

    // The console's sign-in asks the realm for a sign-in that recent.
    const start = await browser.fetch(`${url.pathname}${url.search}`);
    expect(
      new URL(start.headers.get('location') ?? '').searchParams.get('max_age')
    ).toBe('300');
    const oldSession = browser.cookies.get('__Host-qauth-session');
    const callback = new URL(
      realm.authorize(start.headers.get('location') ?? '')
    );
    const back = await browser.fetch(`${callback.pathname}${callback.search}`);
    expect(back.status).toBe(303);
    expect(back.headers.get('location')).toBe(
      `${returnTo.pathname}${returnTo.search}`
    );
    // A new session, and the one it replaced revoked at the realm.
    expect(browser.cookies.get('__Host-qauth-session')).not.toBe(oldSession);
    expect(realm.revokedTokens()).toContain(firstRefresh);
    // The page it comes back to is the shell, signed in to the new session:
    // its check value is the one the resume is posted with.
    const page = await browser.fetch(`${returnTo.pathname}${returnTo.search}`);
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('<nav');
    expect(html).toContain(
      `<input type="hidden" name="csrf" value="${csrfOf(browser)}"/>`
    );

    // Back on the page, the shell asks for the kept action, which the sign-in alone does not run.
    expect((await post({ action: 'resume', id })).body).toEqual({
      kind: 'confirm',
      id,
      name: 'test.change',
    });
    expect(realm.changes()).toEqual([]);
    // The person confirms: it runs once.
    const resumed = await post({
      action: 'resume',
      id,
      confirmed: true,
      returnTo: '/security?tab=password',
    });
    expect(resumed.body).toEqual({
      kind: 'done',
      name: 'test.change',
      data: { changed: '/profile/note' },
    });
    expect(realm.changes()).toEqual([
      {
        subject: PERSON_SUBJECT,
        method: 'PUT',
        path: '/profile/note',
        body: { note: 'after a new sign-in' },
      },
    ]);
    expect(
      (await post({ action: 'resume', id, confirmed: true })).body
    ).toEqual({
      kind: 'closed',
    });
    expect(realm.changes()).toHaveLength(1);
  });

  it('keeps the action for its person alone, and never past its lifetime', async () => {
    const { post, realm, newBrowser } = await staleSignIn();
    const run = await post({
      action: 'run',
      name: 'test.change',
      input: { note: 'mine' },
    });
    const url = new URL((run.body as { url: string }).url, CONSOLE_ORIGIN);
    const id =
      new URL(
        url.searchParams.get('returnTo') ?? '',
        CONSOLE_ORIGIN
      ).searchParams.get('resume') ?? '';
    // Another person, signed in on another browser, cannot finish it.
    realm.signInAs(OTHER_SUBJECT);
    const other = newBrowser();
    await other.signIn();
    expect((await other.fetch('/')).status).toBe(200);
    expect(
      (
        await post(
          { action: 'resume', id, confirmed: true },
          { browser: other }
        )
      ).body
    ).toEqual({
      kind: 'closed',
    });
    expect(realm.changes()).toEqual([]);
    // An id the console never gave reads the same.
    expect(
      (await post({ action: 'resume', id: 'A'.repeat(22), confirmed: true }))
        .body
    ).toEqual({
      kind: 'closed',
    });
    expect((await post({ action: 'resume', id: 'short' })).status).toBe(400);
  });

  it('asks again when the new sign-in is still not recent enough, rather than looping', async () => {
    const { post, browser, realm } = await staleSignIn();
    const run = await post({
      action: 'run',
      name: 'test.change',
      input: { note: 'x' },
    });
    const url = new URL((run.body as { url: string }).url, CONSOLE_ORIGIN);
    const id =
      new URL(
        url.searchParams.get('returnTo') ?? '',
        CONSOLE_ORIGIN
      ).searchParams.get('resume') ?? '';
    await browser.signIn(`${url.pathname}${url.search}`);
    // The realm's new sign-in is old again by the time the page resumes.
    realm.ageSignIn(600);
    const resumed = await post({ action: 'resume', id, confirmed: true });
    expect(resumed.body.kind).toBe('signInAgain');
    expect(realm.changes()).toEqual([]);
  });
});
