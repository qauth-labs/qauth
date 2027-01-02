import { translatorFor } from '@qauth-labs/ui/i18n';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  ADMIN_NAME,
  OPERATOR_REALM_ID,
  type RecordedRequest,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import {
  createSignedInApp,
  TEST_ADMIN_API_URL,
  TEST_ISSUER,
  TEST_SESSION_SECRET,
  type TestBrowser,
} from './testing/signed-in';

/**
 * THE CONSOLE, SIGNED IN (#677): its sign-in through the realm's
 * `/oauth/authorize`, its sessions, its pages and its step-up function, run
 * through the console's own request handler against a fake operator realm
 * (`testing/fake-operator-realm.ts`), with both SDKs as they ship. The realm
 * signs the admin in at once: the passkey ceremony is the realm's, and its
 * own suites test it.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

/** The session cookie's name: `__Host-` on an https origin. */
const SESSION_COOKIE = '__Host-qauth-session';

afterEach(() => {
  vi.useRealTimers();
});

/** The admin API requests the realm saw. */
const adminRequests = (requests: readonly RecordedRequest[]) =>
  requests.filter((request) =>
    request.url.startsWith(`${TEST_ADMIN_API_URL}/admin/`)
  );

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

describe('signing in', () => {
  it('goes through the realm’s authorization endpoint and leaves the browser a session id alone', async () => {
    const { browser, realm } = await createSignedInApp();
    const start = await browser.fetch('/auth/login');
    expect(start.status).toBe(302);
    const authorization = new URL(start.headers.get('location') ?? '');
    expect(`${authorization.origin}${authorization.pathname}`).toBe(
      `${TEST_ISSUER}/oauth/authorize`
    );
    const query = authorization.searchParams;
    expect(query.get('client_id')).toBe('admin-console');
    expect(query.get('redirect_uri')).toBe(`${CONSOLE_ORIGIN}/auth/callback`);
    expect(query.get('code_challenge_method')).toBe('S256');
    expect(query.get('resource')).toBe('urn:qauth:aud:admin:v1-rc.0');
    expect(query.get('scope')?.split(' ').sort()).toEqual(
      [
        'openid',
        'qauth:admin:read',
        'qauth:admin:security',
        'qauth:admin:write',
      ].sort()
    );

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
    // The other cookie says only that a sign-in just finished (`server/arrival.ts`).
    expect(Object.fromEntries(browser.cookies)).toEqual({
      [SESSION_COOKIE]: expect.any(String),
      '__Host-qauth-arrival': '1',
    });

    // The token request authenticated the console with its key and bound the tokens to a DPoP key.
    const tokenRequest = realm.requests.find(
      (request) => request.url === `${TEST_ISSUER}/oauth/token`
    );
    expect(
      new URLSearchParams(tokenRequest?.body).get('client_assertion_type')
    ).toBe('urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
    expect(tokenRequest?.headers.get('dpop')).toBeTruthy();
  });

  it('asks the realm for a new sign-in when told to', async () => {
    const { browser } = await createSignedInApp();
    const start = await browser.fetch(
      '/auth/login?fresh&returnTo=%2Fserver-info'
    );
    const query = new URL(start.headers.get('location') ?? '').searchParams;
    expect(query.get('max_age')).toBe('0');
  });

  it('comes back to the page it was asked from, and to no other site', async () => {
    const { browser } = await createSignedInApp();
    const back = await browser.signIn('/auth/login?returnTo=%2Fserver-info');
    expect(back.headers.get('location')).toBe('/server-info');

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
    expect(page).toContain(en.t('admin.signed-out.failed'));
  });
});

describe('the signed-out page', () => {
  it('starts the sign-in with a form, and leads nowhere else', async () => {
    const { browser } = await createSignedInApp();
    const html = await (await browser.fetch('/signed-out')).text();
    expect(html).toContain('<form action="/auth/login" method="get">');
    expect(html).toContain(en.t('admin.signed-out.sign-in'));
    expect(html).not.toContain(en.t('admin.signed-out.failed'));
    expect(html).not.toContain('<nav');
  });
});

describe('a signed-in operator-realm admin', () => {
  it('reaches the server info, with the shell around it', async () => {
    const { browser } = await createSignedInApp();
    await browser.signIn();
    const response = await browser.fetch('/server-info');
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();
    expect(html).toContain('<title>Server info · Admin console</title>');
    // The version, the switches and the Bearer resources (read-only), and the experimental features.
    expect(html).toContain('0.4.0-rc.1');
    expect(html).toContain('ADMIN_API_ENABLED');
    expect(html).toContain('WALLET_FEDERATION_ENABLED');
    expect(html).toContain('https://mcp.example.com/notes');
    expect(html).toContain('Plugin API');
    expect(html).toContain(
      'https://docs.qauth.dev/reference/experimental-features/#plugin-api'
    );
    expect(html).not.toMatch(/<input(?![^>]*type="hidden")/);
    // The plugins and role health: an empty state each, with the next step and its code.
    expect(html).toContain(en.t('admin.server-info.plugins.heading'));
    expect(html).toContain('admin.plugins.list');
    expect(html).toContain(en.t('admin.server-info.roles.heading'));
    expect(html).toContain('/ready');
    // The shell: navigation by section, the current one marked; the realm selector; who is signed in.
    expect(html).toMatch(
      /<a href="\/server-info" aria-current="page">Server info<\/a>/
    );
    expect(html).toMatch(/<a href="\/">Overview<\/a>/);
    expect(html).toContain('name="realm"');
    expect(html).toContain(
      `>${en.t('admin.shell.signed-in-as', { admin: ADMIN_NAME })}<`
    );
    expect(html).toContain('data-slot="environment-switch"');
  });

  it('sees its realm and every realm in the selector, and picks one by its id', async () => {
    const { browser } = await createSignedInApp();
    await browser.signIn();
    const html = await (await browser.fetch('/')).text();
    expect(html).toContain(en.t('admin.overview.operator'));
    expect(html).toContain(`<option value="${OPERATOR_REALM_ID}"`);
    expect(html).toContain(`<option value="${TENANT_REALM_ID}"`);

    const picked = await (
      await browser.fetch(`/?realm=${TENANT_REALM_ID}`)
    ).text();
    expect(picked).toContain(TENANT_REALM_ID);
    expect(picked).toContain('Acme');
    // Another realm of the deployment: not one its admin manages alone.
    expect(picked).toContain(escaped(en.t('admin.overview.tenant')));
    expect(picked).not.toContain(escaped(en.t('admin.overview.local')));
    expect(picked).toContain(`href="/server-info?realm=${TENANT_REALM_ID}"`);

    const unknown = await (
      await browser.fetch('/?realm=00000000-0000-4000-8000-000000000000')
    ).text();
    expect(unknown).toContain(
      `<dd class="text-foreground font-mono break-all">${OPERATOR_REALM_ID}</dd>`
    );
  });
});

describe('a signed-in operator-realm admin whose role does not allow the server info', () => {
  it('is told so, not that the server info is the operator realm’s', async () => {
    const { browser, realm } = await createSignedInApp();
    await browser.signIn();
    realm.failAdminApi('the role lacks serverInfo.read', {
      route: 'GET server-info',
      status: 403,
      code: 'forbidden',
    });
    const response = await browser.fetch('/server-info');
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain(escaped(en.t('admin.server-info.refused')));
    expect(html).not.toContain(
      escaped(en.t('admin.server-info.operator-only'))
    );
    expect(html).not.toContain('ADMIN_API_ENABLED');
  });
});

describe('a signed-in operator-realm admin whose grants name another realm alone', () => {
  it('gets the console, not an error, and reaches that realm by its id', async () => {
    const { browser } = await createSignedInApp({ tenantGrantOnly: true });
    await browser.signIn();
    const home = await browser.fetch('/');
    expect(home.status).toBe(200);
    expect(await home.text()).toContain(OPERATOR_REALM_ID);
    const picked = await (
      await browser.fetch(`/?realm=${TENANT_REALM_ID}`)
    ).text();
    expect(picked).toContain('Acme');
    expect(picked).toContain(`<option value="${TENANT_REALM_ID}"`);
    const info = await browser.fetch('/server-info');
    expect(info.status).toBe(200);
    expect(await info.text()).toContain(
      escaped(en.t('admin.server-info.refused'))
    );
  });
});

describe('a signed-in realm-local admin', () => {
  it('sees their own realm alone: no realm selector, no server info in the navigation', async () => {
    const { browser } = await createSignedInApp({ operator: false });
    await browser.signIn();
    const html = await (await browser.fetch('/')).text();
    expect(html).toContain('Acme');
    expect(html).toContain(en.t('admin.overview.local'));
    expect(html).not.toContain('name="realm"');
    expect(html).not.toContain('href="/server-info"');
  });

  it('is told the server info is the operator realm’s, and the console does not ask for it', async () => {
    const { browser, realm } = await createSignedInApp({ operator: false });
    await browser.signIn();
    const html = await (await browser.fetch('/server-info')).text();
    expect(html).toContain(en.t('admin.server-info.operator-only'));
    expect(html).not.toContain('ADMIN_API_ENABLED');
    expect(
      realm.requests.some((request) => request.url.endsWith('/server-info'))
    ).toBe(false);
  });
});

describe('the tokens', () => {
  it('appear in no page, no script of a page and no cookie', async () => {
    const { browser, realm } = await createSignedInApp();
    const signedIn = await browser.signIn();
    const pages = [
      await (await browser.fetch('/')).text(),
      await (await browser.fetch('/server-info')).text(),
      await (await browser.fetch('/signed-out')).text(),
    ];
    const tokens = realm.issuedTokens();
    expect(tokens.length).toBeGreaterThanOrEqual(3);
    const cookies = [...browser.setCookies, ...signedIn.headers.getSetCookie()];
    for (const token of tokens) {
      for (const html of pages) {
        expect(html).not.toContain(token);
        for (const script of readPage(html).scripts)
          expect(script.snippet).not.toContain(token);
      }
      for (const cookie of cookies) expect(cookie).not.toContain(token);
    }
    // Nor the DPoP key, nor the console's client key: no private JWK member at all.
    for (const html of pages) expect(html).not.toMatch(/"d"\s*:/);
    // The session cookie is an opaque id: no dot, so no JWT.
    expect(browser.cookies.get(SESSION_COOKIE)).not.toContain('.');
  });
});

describe('a call to the admin API', () => {
  it('always carries the DPoP-bound token and a proof of its key', async () => {
    const { browser, realm } = await createSignedInApp();
    await browser.signIn();
    await browser.fetch('/');
    await browser.fetch('/server-info');
    const calls = adminRequests(realm.requests);
    expect(calls.length).toBeGreaterThanOrEqual(3);
    for (const call of calls) {
      expect(call.headers.get('authorization'), call.url).toMatch(
        /^DPoP fake-access-token-/
      );
      expect(call.headers.get('dpop'), call.url).toMatch(/^eyJ/);
    }
  });

  it('is never sent for a session that holds no DPoP key: it reads as signed out', async () => {
    const { browser, realm, store } = await createSignedInApp();
    await browser.signIn();
    const id = browser.cookies.get(SESSION_COOKIE) ?? '';
    const record = await store.get(id);
    expect(record?.dpop).toBeDefined();
    const unbound = { ...(record as NonNullable<typeof record>) };
    delete (unbound as { dpop?: unknown }).dpop;
    await store.set(id, unbound, 3600);
    const before = adminRequests(realm.requests).length;
    const response = await browser.fetch('/');
    expect(response.status).toBe(307);
    expect(response.headers.get('location')).toBe('/signed-out');
    expect(adminRequests(realm.requests).length).toBe(before);
  });
});

describe('a page another site opened', () => {
  const crossSite: RequestInit = {
    headers: { 'sec-fetch-site': 'cross-site' },
  };

  it('calls no admin API before the admin goes on from a page of the console', async () => {
    const { browser, realm } = await createSignedInApp();
    await browser.signIn();
    await browser.fetch('/');
    const before = adminRequests(realm.requests).length;

    const answer = await browser.fetch('/users?realm=x&q="><b>', crossSite);

    expect(answer.status).toBe(200);
    expect(answer.headers.get('cache-control')).toBe('no-store');
    const html = await answer.text();
    expect(html).toContain(en.t('admin.arrival.title'));
    expect(html).toContain(`href="${CONSOLE_ORIGIN}/users?realm=x&amp;q=`);
    expect(html).not.toContain('"><b>');
    // An address that starts with two slashes stays on the console.
    expect(
      await (
        await browser.fetch(`${CONSOLE_ORIGIN}//other.example/x`, crossSite)
      ).text()
    ).toContain(
      `href="${CONSOLE_ORIGIN}//other.example/x?opened-by=another-site"`
    );
    expect(adminRequests(realm.requests)).toHaveLength(before);

    const own = await browser.fetch('/', {
      headers: { 'sec-fetch-site': 'same-origin' },
    });
    expect(await own.text()).toContain(ADMIN_NAME);
    expect(adminRequests(realm.requests).length).toBeGreaterThan(before);
  });

  it('opens at once when the realm sends the browser back from a sign-in, and only then', async () => {
    const { browser } = await createSignedInApp();
    await browser.signIn();

    const returned = await browser.fetch('/', crossSite);
    expect(await returned.text()).toContain(ADMIN_NAME);

    expect(await (await browser.fetch('/', crossSite)).text()).toContain(
      en.t('admin.arrival.title')
    );
  });

  it('starts no sign-in for a browser with a session, and takes a sibling host for another site', async () => {
    const { browser, realm } = await createSignedInApp();
    await browser.signIn();
    await browser.fetch('/');
    const before = adminRequests(realm.requests).length;

    const login = await browser.fetch('/auth/login?returnTo=/users', crossSite);
    expect(login.status).toBe(200);
    expect(await login.text()).toContain(
      `href="${CONSOLE_ORIGIN}/auth/login?returnTo=%2Fusers&amp;opened-by=another-site"`
    );
    const sibling = await browser.fetch('/', {
      headers: { 'sec-fetch-site': 'same-site' },
    });
    expect(await sibling.text()).toContain(en.t('admin.arrival.title'));
    expect(adminRequests(realm.requests)).toHaveLength(before);
  });

  it('leads a browser with no session to the signed-out page, as any page does', async () => {
    const { browser } = await createSignedInApp();
    expect((await browser.fetch('/', crossSite)).status).toBe(307);
    expect((await browser.fetch('/signed-out', crossSite)).status).toBe(200);
  });
});

describe('signing out', () => {
  async function signedIn() {
    const setup = await createSignedInApp();
    await setup.browser.signIn();
    const id = setup.browser.cookies.get(SESSION_COOKIE) ?? '';
    return { ...setup, csrf: csrfValue(TEST_SESSION_SECRET, id) };
  }

  const form = (csrf: string, origin = CONSOLE_ORIGIN): RequestInit => ({
    method: 'POST',
    headers: { origin, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ csrf }).toString(),
  });

  it('ends the session and sends the browser to the realm’s end-session endpoint', async () => {
    const { browser, csrf, realm } = await signedIn();
    const page = await (await browser.fetch('/')).text();
    expect(page).toContain(
      `<input type="hidden" name="csrf" value="${csrf}"/>`
    );
    const out = await browser.fetch('/auth/logout', form(csrf));
    expect(out.status).toBe(303);
    const location = new URL(out.headers.get('location') ?? '');
    expect(`${location.origin}${location.pathname}`).toBe(
      `${TEST_ISSUER}/oauth/end-session`
    );
    expect(location.searchParams.get('post_logout_redirect_uri')).toBe(
      `${CONSOLE_ORIGIN}/signed-out`
    );
    expect(browser.cookies.has(SESSION_COOKIE)).toBe(false);
    expect(
      realm.requests.some(
        (request) => request.url === `${TEST_ISSUER}/oauth/revoke`
      )
    ).toBe(true);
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
    const location = new URL(out.headers.get('location') ?? '');
    expect(`${location.origin}${location.pathname}`).toBe(
      `${TEST_ISSUER}/oauth/end-session`
    );
  });

  /** The realm's server posting `token`: no cookie, no Origin, no Sec-Fetch-Site. */
  const logoutPost = (token: string): RequestInit => ({
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ logout_token: token }).toString(),
  });

  it('ends the session the realm’s logout token names, and no other', async () => {
    const { app, browser, newBrowser, realm } = await signedIn();
    const other = newBrowser();
    await other.signIn();

    const answer = await app.fetch(
      '/auth/backchannel-logout',
      logoutPost(await realm.logoutToken())
    );

    expect(answer.status).toBe(200);
    expect(answer.headers.get('cache-control')).toContain('no-store');
    const page = await other.fetch('/');
    expect(page.status).toBe(307);
    expect(page.headers.get('location')).toContain('/signed-out');
    expect((await browser.fetch('/')).status).toBe(200);
  });

  it.each([
    ['for another client', { aud: 'another-client' }],
    ['with no session', { sid: undefined, sub: 'an-admin' }],
    ['past its time', { exp: 1 }],
  ])('ends nothing for a logout token %s', async (_name, claims) => {
    const { app, browser, realm } = await signedIn();
    const token = await realm.logoutToken(claims);
    expect(
      (await app.fetch('/auth/backchannel-logout', logoutPost(token))).status
    ).toBe(400);
    expect((await browser.fetch('/')).status).toBe(200);
  });

  it('lets its forms lead on to the realm, whose answers they are redirected to', async () => {
    const { browser } = await signedIn();
    for (const path of ['/', '/signed-out']) {
      const policy =
        (await browser.fetch(path)).headers.get('content-security-policy') ??
        '';
      expect(policy, path).toContain(`form-action 'self' ${TEST_ISSUER};`);
    }
  });
});

describe('the step-up function', () => {
  async function signedIn(
    options: Parameters<typeof createSignedInApp>[0] = {}
  ) {
    const setup = await createSignedInApp(options);
    await setup.browser.signIn();
    const csrfOf = (browser: TestBrowser) =>
      csrfValue(TEST_SESSION_SECRET, browser.cookies.get(SESSION_COOKIE) ?? '');
    const csrf = csrfOf(setup.browser);
    /** A post from `browser`, with the check value of the session it holds now. */
    const postAs = async (
      browser: TestBrowser,
      body: Record<string, unknown>,
      headers: Record<string, string> = {}
    ) => {
      const response = await browser.fetch('/actions/step-up', {
        method: 'POST',
        headers: {
          origin: CONSOLE_ORIGIN,
          'content-type': 'application/json',
          ...headers,
        },
        body: JSON.stringify({
          csrf: csrfOf(browser),
          returnTo: '/server-info',
          ...body,
        }),
      });
      return {
        status: response.status,
        body: (await response.json()) as Record<string, unknown>,
      };
    };
    const post = (
      body: Record<string, unknown>,
      headers: Record<string, string> = {}
    ) => postAs(setup.browser, body, headers);
    return { ...setup, csrf, post, postAs };
  }

  const createClient = (realmId = OPERATOR_REALM_ID) => ({
    action: 'start',
    operation: 'clients.create',
    request: {
      path: { realmId },
      body: { name: 'Billing', type: 'confidential' },
    },
  });

  it('files the approval on approval_required, waits for the decision and retries with it', async () => {
    const { post, realm } = await signedIn();
    const started = await post(createClient());
    expect(started.status).toBe(200);
    expect(started.body['kind']).toBe('approval');
    const approval = started.body['approval'] as Record<string, unknown>;
    const approvalId = approval['approvalId'] as string;
    expect(approval['approvalUrl']).toBe(
      `${TEST_ISSUER}/approvals/${OPERATOR_REALM_ID}/${approvalId}`
    );
    expect(approval['twoAdmin']).toBe('recommended');
    expect(approval['eligibleApprovers']).toBe(1);
    expect(approval['title']).toBe('Create a client');
    expect(realm.createdClients()).toEqual([]);

    // Still pending: the function waits, then says so again.
    const waiting = await post({ action: 'continue', approvalId });
    expect(waiting.body['kind']).toBe('approval');

    // The admin approves on the approval page; the retry carries the approval.
    realm.decide(approvalId, 'approved');
    const done = await post({ action: 'continue', approvalId });
    expect(done.body).toMatchObject({ kind: 'done', status: 201 });
    expect(realm.createdClients()).toHaveLength(1);
    const retry = adminRequests(realm.requests).filter(
      (request) => request.headers.get('qauth-approval') === approvalId
    );
    expect(retry).toHaveLength(1);
    expect(realm.approvals()).toEqual([{ id: approvalId, status: 'consumed' }]);

    // Used: the approval runs nothing twice.
    const again = await post({ action: 'continue', approvalId });
    expect(again.body).toEqual({ kind: 'closed', reason: 'unknown' });
  });

  it('says when a second admin is mandatory, and when no other admin can approve', async () => {
    const { post } = await signedIn({
      twoAdmin: 'mandatory',
      eligibleApprovers: 0,
    });
    const started = await post(createClient());
    expect(started.body['approval']).toMatchObject({
      twoAdmin: 'mandatory',
      approvalsRequired: 2,
      eligibleApprovers: 0,
    });
  });

  it('runs nothing when the approval is declined', async () => {
    const { post, realm } = await signedIn();
    const started = await post(createClient());
    const approvalId = (started.body['approval'] as Record<string, unknown>)[
      'approvalId'
    ] as string;
    realm.decide(approvalId, 'denied');
    const closed = await post({ action: 'continue', approvalId });
    expect(closed.body).toEqual({ kind: 'closed', reason: 'denied' });
    expect(realm.createdClients()).toEqual([]);
  });

  it('asks for a fresh sign-in when the admin API wants one', async () => {
    const { post, realm } = await signedIn();
    realm.ageSignIn(600);
    const refused = await post(createClient());
    expect(refused.body).toEqual({
      kind: 'signInAgain',
      url: '/auth/login?fresh&returnTo=%2Fserver-info',
    });
  });

  it('reads another admin’s approval as unknown', async () => {
    const { post, postAs, realm, newBrowser } = await signedIn();
    const started = await post(createClient());
    const approvalId = (started.body['approval'] as Record<string, unknown>)[
      'approvalId'
    ] as string;
    realm.decide(approvalId, 'approved');
    const other = newBrowser();
    realm.signInAs('9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f');
    await other.signIn();
    expect(
      (await postAs(other, { action: 'continue', approvalId })).body
    ).toEqual({
      kind: 'closed',
      reason: 'unknown',
    });
    expect(realm.createdClients()).toEqual([]);
  });

  it('keeps an approved request through the fresh sign-in its retry asks for', async () => {
    const { post, browser, realm } = await signedIn();
    const started = await post(createClient());
    const approvalId = (started.body['approval'] as Record<string, unknown>)[
      'approvalId'
    ] as string;
    realm.decide(approvalId, 'approved');
    realm.ageSignIn(600);
    expect((await post({ action: 'continue', approvalId })).body).toEqual({
      kind: 'signInAgain',
      url: '/auth/login?fresh&returnTo=%2Fserver-info',
      approvalId,
    });
    expect(realm.createdClients()).toEqual([]);
    // A new session of the same admin continues it, and it runs once.
    await browser.signIn('/auth/login?fresh&returnTo=%2Fserver-info');
    expect((await post({ action: 'continue', approvalId })).body).toMatchObject(
      {
        kind: 'done',
        status: 201,
      }
    );
    expect(realm.createdClients()).toHaveLength(1);
    expect((await post({ action: 'continue', approvalId })).body).toEqual({
      kind: 'closed',
      reason: 'unknown',
    });
  });

  it('refuses a post from another site, without the check value, or that is no JSON', async () => {
    const { post, browser, csrf } = await signedIn();
    expect(
      (await post(createClient(), { origin: 'https://attacker.example' }))
        .status
    ).toBe(403);
    expect((await post({ ...createClient(), csrf: 'wrong' })).status).toBe(403);
    const form = await browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: {
        origin: CONSOLE_ORIGIN,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ csrf }).toString(),
    });
    expect(form.status).toBe(415);
    expect((await post({ action: 'start', operation: 'no.such' })).status).toBe(
      400
    );
    for (const body of ['[]', '"start"', 'null', 'not json']) {
      const response = await browser.fetch('/actions/step-up', {
        method: 'POST',
        headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
        body,
      });
      expect(response.status, body).toBe(400);
      expect(await response.json(), body).toEqual({
        kind: 'refused',
        status: 400,
        code: 'bad_request',
      });
    }
    expect(
      (await post({ ...createClient(), operation: 'nothing.here' })).body
    ).toMatchObject({
      kind: 'refused',
      code: 'not_a_security_operation',
    });
  });

  it('runs security operations alone: it is no proxy to the rest of the admin API', async () => {
    const { post, realm } = await signedIn();
    const sent = realm.requests.length;
    for (const operation of ['realms.get', 'serverInfo.get']) {
      expect(
        (
          await post({
            action: 'start',
            operation,
            request: { path: { realmId: OPERATOR_REALM_ID } },
          })
        ).body,
        operation
      ).toEqual({
        kind: 'refused',
        status: 400,
        code: 'not_a_security_operation',
      });
    }
    expect(realm.requests.length).toBe(sent);
  });

  it('keeps a few requests of one admin waiting, and refuses more without dropping another’s', async () => {
    const mine = await signedIn({ maxWaitingPerAdmin: 2 });
    expect((await mine.post(createClient())).body['kind']).toBe('approval');
    expect((await mine.post(createClient())).body['kind']).toBe('approval');
    const filed = mine.realm.approvals().length;
    expect((await mine.post(createClient())).body).toEqual({
      kind: 'refused',
      status: 429,
      code: 'too_many_waiting',
    });
    // Nothing was filed for the refused start.
    expect(mine.realm.approvals().length).toBe(filed);
  });

  it('refuses a request the admin SDK cannot build, and sends nothing', async () => {
    const { post, realm } = await signedIn();
    const sent = realm.requests.length;
    expect((await post(createClient('not-a-realm-id'))).body).toEqual({
      kind: 'refused',
      status: 400,
      code: 'bad_request',
    });
    expect(realm.requests.length).toBe(sent);
  });

  it('reads a token the admin API no longer takes as signed out, as the pages do', async () => {
    const { post, realm } = await signedIn();
    realm.failAdminApi('the token was revoked', {
      route: 'POST clients',
      status: 401,
      code: 'invalid_token',
    });
    expect((await post(createClient())).body).toEqual({ kind: 'signedOut' });
  });

  it('answers JSON when the admin API cannot be reached, and logs it by name', async () => {
    const { post, realm, app } = await signedIn();
    realm.failAdminApi('down', { route: 'POST clients', unreachable: true });
    const answer = await post(createClient());
    expect(answer.status).toBe(200);
    expect(answer.body).toEqual({
      kind: 'refused',
      status: 502,
      code: 'admin_api_unavailable',
    });
    expect(app.logged).toContainEqual(
      expect.objectContaining({
        message: 'a security operation could not reach the admin API',
        fields: expect.objectContaining({ error: 'TypeError' }),
      })
    );
  });

  it('answers a browser that is not signed in with signedOut', async () => {
    const { browser, csrf } = await signedIn();
    browser.cookies.clear();
    const response = await browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, ...createClient() }),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ kind: 'signedOut' });
  });
});

describe('the signed-in pages', () => {
  it('run only scripts the answer’s nonce allows', async () => {
    const { browser } = await createSignedInApp();
    await browser.signIn();
    for (const path of ['/', '/server-info']) {
      const page = readPage(await (await browser.fetch(path)).text());
      for (const script of page.scripts) expect(script.nonce, path).toBe(NONCE);
      expect(page.scriptAttributes).toEqual([]);
      expect(page.inlineStyles).toEqual([]);
    }
  });
});
