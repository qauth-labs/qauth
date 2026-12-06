import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  extractCsrfToken,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { SESSION_COOKIE, sessionCookieParts } from '../testing/session-cookie-value';

/**
 * Several accounts on one browser (#548; ADR-019 Decision 3), against real
 * Postgres and Redis: the session cookie lists up to five sessions of the
 * realm, one per account, and `/oauth/authorize` decides which of them a
 * request is for. The sign-ins go through the real `/ui/login` form, one
 * browser (cookie jar) for all of them.
 */

const CLIENT_ID = 'browser-accounts-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const STATE = 'browser-accounts-state';
const PREFIX = '/test-only/browser-accounts';

/** Test-only routes over the session layer's sign-outs (#548), on the browser surface. */
async function signOutRoutes(app: FastifyInstance): Promise<void> {
  // Imported here, after the boot reset the module registry, so this is the
  // instance the app loaded.
  const { listBrowserAccounts, signOutAllBrowserAccounts, signOutBrowserAccount } =
    await import('./helpers/browser-session');
  const config = { surface: 'browser' as const };
  app.post(`${PREFIX}/sign-out-account`, { config }, async (request, reply) => {
    const { sid } = request.body as { sid: string };
    const accounts = await listBrowserAccounts(app, request, reply);
    const session = accounts.sessions.find((candidate) => candidate.sid === sid);
    if (session === undefined) return reply.code(404).send({ outcome: 'not_listed' });
    return { outcome: await signOutBrowserAccount(app, request, reply, session) };
  });
  app.post(`${PREFIX}/sign-out-all`, { config }, async (request, reply) => ({
    ended: await signOutAllBrowserAccounts(app, request, reply),
  }));
}

describe('several accounts on one browser (#548, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  let clientRowId = '';
  let accounts = 0;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        // Six accounts register and sign in from one address in one test.
        REGISTRATION_RATE_LIMIT: '1000',
        VERIFICATION_RATE_LIMIT: '1000',
        LOGIN_RATE_LIMIT: '1000',
        AUTHORIZE_RATE_LIMIT: '1000',
      },
      { routes: signOutRoutes }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    const app = booted.app;
    await resetE2eState(app);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
    const client = await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Browser accounts app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      // A seeded client: its redirect URI receives authorization errors.
      provisionedByOperator: true,
    });
    clientRowId = client.id;
  }, 120_000);

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /** A new verified password account, consenting to the client's `openid email`. */
  async function account(): Promise<{ email: string; userId: string }> {
    accounts += 1;
    const email = `browser-accounts-${accounts}-${Date.now()}@example.test`;
    const userId = await registerPasswordAccount(server(), email);
    await server().repositories.oauthConsents.upsertGrant(realmId, userId, clientRowId, [
      'openid',
      'email',
    ]);
    return { email, userId };
  }

  /** Sign `email` in through the real `/ui/login` form, in the browser holding `jar`. */
  async function signIn(jar: CookieJar, email: string): Promise<void> {
    const page = await server().inject({
      method: 'GET',
      url: '/ui/login',
      headers: jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(page.headers['set-cookie']);
    const login = await server().inject({
      method: 'POST',
      url: '/ui/login',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: jar.header() ?? '',
      },
      payload: new URLSearchParams({
        email,
        password: E2E_PASSWORD,
        csrf_token: extractCsrfToken(page.body),
      }).toString(),
    });
    expect(login.statusCode, login.body).toBe(302);
    jar.absorb(login.headers['set-cookie']);
  }

  /** What the browser's session cookie lists: its sessions, most recent first, and the active one. */
  function cookieOf(jar: CookieJar): { sessionIds: readonly string[]; sid: string } {
    const value = jar.get(SESSION_COOKIE);
    if (value === undefined) throw new Error('the browser holds no session cookie');
    return sessionCookieParts(value);
  }

  /** `/oauth/authorize` for the client, from the browser holding `jar`. */
  async function authorize(
    jar: CookieJar,
    extra: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const response = await server().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: 'openid email',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        state: STATE,
        ...extra,
      }).toString()}`,
      headers: jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** The redirect to the client: its query. */
  function callback(response: LightMyRequestResponse): URLSearchParams {
    expect(response.statusCode, response.body).toBe(302);
    const location = new URL(String(response.headers['location']));
    expect(location.origin + location.pathname).toBe(REDIRECT_URI);
    return location.searchParams;
  }

  /** The user and session of each of the client's codes. */
  async function codes(): Promise<{ user_id: string; session_id: string | null }[]> {
    const { rows } = await server().dbPool.query<{ user_id: string; session_id: string | null }>(
      'SELECT user_id, session_id FROM authorization_codes WHERE oauth_client_id = $1',
      [clientRowId]
    );
    return rows;
  }

  /** The stored end of a session: when it was revoked, and why. */
  async function ending(sid: string): Promise<string | null> {
    const { rows } = await server().dbPool.query<{ revoked_reason: string | null }>(
      'SELECT revoked_reason FROM sessions WHERE id = $1',
      [sid]
    );
    expect(rows, sid).toHaveLength(1);
    return rows[0]?.revoked_reason ?? null;
  }

  /** A browser signed in to two accounts, the second last. */
  async function twoAccounts() {
    const first = await account();
    const second = await account();
    const jar = new CookieJar();
    await signIn(jar, first.email);
    const firstSid = cookieOf(jar).sid;
    await signIn(jar, second.email);
    const secondSid = cookieOf(jar).sid;
    return { jar, first, second, firstSid, secondSid };
  }

  it('keeps both accounts signed in, each with a session of its own', async () => {
    const { jar, firstSid, secondSid } = await twoAccounts();

    expect(secondSid).not.toBe(firstSid);
    expect(cookieOf(jar)).toMatchObject({ sessionIds: [secondSid, firstSid], sid: secondSid });
    expect(await ending(firstSid)).toBeNull();
    expect(await ending(secondSid)).toBeNull();
  });

  it('answers prompt=none with two accounts and no hint account_selection_required, with iss and state', async () => {
    const { jar } = await twoAccounts();

    const query = callback(await authorize(jar, { prompt: 'none' }));

    expect(query.get('error')).toBe('account_selection_required');
    expect(query.get('state')).toBe(STATE);
    expect(query.get('iss')).toBeTruthy();
    expect(query.has('code')).toBe(false);
    expect(await codes()).toEqual([]);
  });

  it('issues prompt=none with the login_hint of the second account a code for that account', async () => {
    const { jar, first, firstSid } = await twoAccounts();

    // The first account is not the active one: the hint picks it.
    const query = callback(await authorize(jar, { prompt: 'none', login_hint: first.email }));

    expect(query.get('code')).toBeTruthy();
    expect(query.get('state')).toBe(STATE);
    expect(await codes()).toEqual([{ user_id: first.userId, session_id: firstSid }]);
    // It is the account the browser acts as now.
    expect(cookieOf(jar).sid).toBe(firstSid);
  });

  it('issues no silent code for prompt=select_account with one account', async () => {
    const only = await account();
    const jar = new CookieJar();
    await signIn(jar, only.email);

    const response = await authorize(jar, { prompt: 'select_account' });

    expect(response.statusCode).toBe(302);
    expect(String(response.headers['location'])).toMatch(/^\/ui\/login\?return_to=/);
    expect(await codes()).toEqual([]);
  });

  it('keeps one session for an account signed in twice: the older is revoked', async () => {
    const { jar, second, firstSid, secondSid } = await twoAccounts();

    await signIn(jar, second.email);

    const again = cookieOf(jar).sid;
    expect(again).not.toBe(secondSid);
    expect(cookieOf(jar).sessionIds).toEqual([again, firstSid]);
    expect(await ending(secondSid)).toBe('reset');
    expect(await ending(firstSid)).toBeNull();
  });

  it('pushes out the least recently used session at a sixth sign-in, revoked and dropped from the cookie', async () => {
    const jar = new CookieJar();
    const sids: string[] = [];
    for (let i = 0; i < 5; i += 1) {
      await signIn(jar, (await account()).email);
      sids.push(cookieOf(jar).sid);
    }
    // No session was used since its sign-in: the first is the least recently used.
    await signIn(jar, (await account()).email);

    const listed = cookieOf(jar).sessionIds;
    expect(listed).toHaveLength(5);
    expect(listed).not.toContain(sids[0]);
    for (const sid of sids.slice(1)) expect(listed).toContain(sid);
    expect(await ending(sids[0] as string)).toBe('browser_limit');
  });

  it('signs one account out, keeping the other, and every account out at once', async () => {
    const { jar, firstSid, secondSid } = await twoAccounts();

    const one = await server().inject({
      method: 'POST',
      url: `${PREFIX}/sign-out-account`,
      headers: { cookie: jar.header() ?? '' },
      payload: { sid: firstSid },
    });
    expect(one.statusCode, one.body).toBe(200);
    jar.absorb(one.headers['set-cookie']);

    expect(await ending(firstSid)).toBe('sign_out');
    expect(await ending(secondSid)).toBeNull();
    expect(cookieOf(jar)).toMatchObject({ sessionIds: [secondSid], sid: secondSid });

    const third = await account();
    await signIn(jar, third.email);
    const thirdSid = cookieOf(jar).sid;

    const all = await server().inject({
      method: 'POST',
      url: `${PREFIX}/sign-out-all`,
      headers: { cookie: jar.header() ?? '' },
    });
    expect(all.statusCode, all.body).toBe(200);
    jar.absorb(all.headers['set-cookie']);

    expect(await ending(secondSid)).toBe('sign_out');
    expect(await ending(thirdSid)).toBe('sign_out');
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
  });
});
