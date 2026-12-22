import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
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
import { leavePageTarget } from '../testing/leave-page';
import { SESSION_COOKIE, sessionCookieParts } from '../testing/session-cookie-value';

/**
 * THE ACCOUNT CHOOSER (#657, ADR-019 Decision 3, ADR-020 §3), end to end
 * against real Postgres and Redis, with INTERACTION_UI_ENABLED on.
 *
 * - `prompt=select_account` shows the chooser, the `select_account` step, for
 *   a browser signed in to one account and to several, and issues no code
 *   until the person chooses.
 * - The list is personal data: only the flow cookie's holder reads it, and it
 *   holds each account's sign-in identifier and an opaque reference, never a
 *   session id or a token.
 * - A choice uses the account's session: the code is for that account and
 *   that session, no password is asked, nobody signs in, and the browser acts
 *   as the account chosen.
 * - "Sign out of this account" (#658) ends that account's session in this
 *   browser and keeps the others: the list is shown again without it.
 * - "Use another account" reaches the identifier step, and ends no session.
 * - Discovery lists `select_account`.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const CLIENT_ID = 'account-chooser-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const STATE = 'chooser-state';
const SELECT_ACCOUNT = stepUrn('select_account');
const IDENTIFIER = stepUrn('identifier');
const FLOW_COOKIE = '__Host-qauth_flow';
const SIGNED_IN = 'urn:qauth:event:user.signed_in:v1-rc.0';
const SIGNED_OUT = 'urn:qauth:event:user.signed_out:v1-rc.0';
/** A post from a page of the realm origin, as the ceremony page sends it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** An interaction id, and an account reference: 43 base64url characters. */
const OPAQUE = /^[A-Za-z0-9_-]{43}$/;

interface ListedAccount {
  readonly account: string;
  readonly identifier: string;
  readonly current: boolean;
}

describe('prompt=select_account shows the account chooser (#657, real containers)', () => {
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
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      INTERACTION_UI_ENABLED: 'true',
    });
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
      name: 'Account chooser app',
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
    const email = `account-chooser-${accounts}-${Date.now()}@example.test`;
    const userId = await registerPasswordAccount(server(), email);
    await server().repositories.oauthConsents.upsertGrant(realmId, userId, clientRowId, [
      'openid',
      'email',
    ]);
    return { email, userId };
  }

  /** Sign `email` in through the `/ui/login` form, in the browser holding `jar`. */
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
      headers: { ...FORM, cookie: jar.header() ?? '' },
      payload: new URLSearchParams({
        email,
        password: E2E_PASSWORD,
        csrf_token: extractCsrfToken(page.body),
      }).toString(),
    });
    expect(login.statusCode, login.body).toBe(302);
    jar.absorb(login.headers['set-cookie']);
  }

  /** What the browser's session cookie lists: its sessions and the active one. */
  function cookieOf(jar: CookieJar): { sessionIds: readonly string[]; sid: string } {
    const value = jar.get(SESSION_COOKIE);
    if (value === undefined) throw new Error('the browser holds no session cookie');
    return sessionCookieParts(value);
  }

  /** `/oauth/authorize` with `prompt=select_account`, from the browser holding `jar`. */
  async function chooser(jar: CookieJar): Promise<LightMyRequestResponse> {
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
        prompt: 'select_account',
      }).toString()}`,
      headers: jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** The interaction id of a redirect to a ceremony page. */
  function interactionIdOf(response: LightMyRequestResponse): string {
    expect([302, 303], response.body).toContain(response.statusCode);
    const location = String(response.headers['location']);
    const path = location.startsWith(`${ORIGIN}/`) ? location.slice(ORIGIN.length) : location;
    expect(path.startsWith(CEREMONY_PAGE_PREFIX), location).toBe(true);
    const id = path.slice(CEREMONY_PAGE_PREFIX.length);
    expect(id).toMatch(OPAQUE);
    return id;
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  async function read(id: string): Promise<{ step: string; csrf: string; alternatives: string[] }> {
    const response = await server().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json() as { step: string; csrf: string; alternatives: string[] };
  }

  /** The personal-data read, from a page of the realm origin, with `cookie`. */
  async function personal(id: string, cookie: string | undefined): Promise<LightMyRequestResponse> {
    return server().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}/personal`,
      headers: { ...SAME_ORIGIN, ...(cookie === undefined ? {} : { cookie }) },
    });
  }

  /** The chooser's list, read with the browser's cookies. */
  async function listOf(jar: CookieJar, id: string): Promise<ListedAccount[]> {
    const response = await personal(id, jar.header());
    expect(response.statusCode, response.body).toBe(200);
    const body = response.json() as {
      step: string;
      data: Record<string, { accounts: ListedAccount[] }>;
    };
    expect(body.step).toBe(SELECT_ACCOUNT);
    return body.data[SELECT_ACCOUNT]?.accounts ?? [];
  }

  /** A form post to the answer endpoint from the ceremony page. */
  async function answer(
    jar: CookieJar,
    id: string,
    fields: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    const response = await server().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/answer`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: jar.header() ?? '' },
      payload: new URLSearchParams(fields).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  async function count(sql: string, params: unknown[] = []): Promise<number> {
    const { rows } = await server().dbPool.query<{ count: string }>(sql, params);
    return Number(rows[0]?.count ?? 0);
  }

  function codes(): Promise<number> {
    return count('SELECT count(*) AS count FROM authorization_codes WHERE oauth_client_id = $1', [
      clientRowId,
    ]);
  }

  it('shows the chooser for a browser signed in to one account, and issues no code', async () => {
    const alice = await account();
    const jar = new CookieJar();
    await signIn(jar, alice.email);

    const id = interactionIdOf(await chooser(jar));

    const step = await read(id);
    expect(step.step).toBe(SELECT_ACCOUNT);
    // "Use another account".
    expect(step.alternatives).toEqual([IDENTIFIER]);
    expect(await listOf(jar, id)).toEqual([
      { account: expect.stringMatching(OPAQUE), identifier: alice.email, current: true },
    ]);
    expect(await codes()).toBe(0);
  });

  it('shows every account for a browser signed in to several, the one it acts as first', async () => {
    const alice = await account();
    const bob = await account();
    const jar = new CookieJar();
    await signIn(jar, alice.email);
    await signIn(jar, bob.email);

    const id = interactionIdOf(await chooser(jar));

    const list = await listOf(jar, id);
    expect(list.map(({ identifier, current }) => ({ identifier, current }))).toEqual([
      { identifier: bob.email, current: true },
      { identifier: alice.email, current: false },
    ]);
    expect(await codes()).toBe(0);
  });

  it('needs the flow cookie to read the list, which holds no session id and no token', async () => {
    const alice = await account();
    const bob = await account();
    const jar = new CookieJar();
    await signIn(jar, alice.email);
    await signIn(jar, bob.email);
    const id = interactionIdOf(await chooser(jar));

    // With the flow cookie: display data and opaque references only.
    const allowed = await personal(id, jar.header());
    expect(allowed.statusCode, allowed.body).toBe(200);
    for (const sid of cookieOf(jar).sessionIds) expect(allowed.body).not.toContain(sid);
    for (const name of [SESSION_COOKIE, FLOW_COOKIE]) {
      const value = jar.get(name);
      if (value === undefined) throw new Error(`the browser holds no ${name}`);
      expect(allowed.body).not.toContain(value);
    }
    for (const entry of await listOf(jar, id)) {
      expect(Object.keys(entry).sort()).toEqual(['account', 'current', 'identifier']);
    }

    // Without it: no cookie, or the session cookie alone.
    const sessionOnly = `${SESSION_COOKIE}=${jar.get(SESSION_COOKIE)}`;
    for (const cookie of [undefined, sessionOnly]) {
      const refused = await personal(id, cookie);
      expect(refused.statusCode).not.toBe(200);
      expect(refused.body).not.toContain(alice.email);
      expect(refused.body).not.toContain(bob.email);
    }
    // The step read, which the id alone opens, names no account.
    const step = await server().inject({ method: 'GET', url: `${INTERACTION_API_PREFIX}/${id}` });
    expect(step.body).not.toContain(alice.email);
    expect(step.body).not.toContain(bob.email);
  });

  it("uses the chosen account's session with no password asked, and the browser acts as it", async () => {
    const alice = await account();
    const bob = await account();
    const jar = new CookieJar();
    await signIn(jar, alice.email);
    await signIn(jar, bob.email);
    const [bobSid, aliceSid] = cookieOf(jar).sessionIds;
    const signInsBefore = await count('SELECT count(*) AS count FROM events WHERE type = $1', [
      SIGNED_IN,
    ]);
    const sessionsBefore = await count('SELECT count(*) AS count FROM sessions');
    const id = interactionIdOf(await chooser(jar));
    const chosen = (await listOf(jar, id)).find((entry) => entry.identifier === alice.email);
    if (chosen === undefined) throw new Error('the chooser does not list the account');

    const finished = await answer(jar, id, {
      type: SELECT_ACCOUNT,
      csrf: (await read(id)).csrf,
      account: chosen.account,
    });

    const callback = new URL(leavePageTarget(finished));
    expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT_URI);
    expect(callback.searchParams.get('state')).toBe(STATE);
    expect(callback.searchParams.get('iss')).toBe(ORIGIN);
    const code = callback.searchParams.get('code');
    expect(code).toMatch(/.+/);
    // The code is for the account chosen, under its session, as signed in before.
    const { rows } = await server().dbPool.query<{ user_id: string; session_id: string }>(
      'SELECT user_id, session_id FROM authorization_codes WHERE code = $1',
      [code]
    );
    expect(rows).toEqual([{ user_id: alice.userId, session_id: aliceSid }]);
    // Nobody signed in: no sign-in event, no new session.
    expect(await count('SELECT count(*) AS count FROM events WHERE type = $1', [SIGNED_IN])).toBe(
      signInsBefore
    );
    expect(await count('SELECT count(*) AS count FROM sessions')).toBe(sessionsBefore);
    // The browser acts as the account chosen, and keeps the other.
    expect(cookieOf(jar)).toMatchObject({
      sid: aliceSid,
      sessionIds: expect.arrayContaining([aliceSid, bobSid]),
    });
    expect(jar.get(FLOW_COOKIE)).toBeUndefined();
  });

  it('refuses a choice the list never held, and shows the chooser again', async () => {
    const alice = await account();
    const jar = new CookieJar();
    await signIn(jar, alice.email);
    const id = interactionIdOf(await chooser(jar));
    const [sid] = cookieOf(jar).sessionIds;

    const refused = await answer(jar, id, {
      type: SELECT_ACCOUNT,
      csrf: (await read(id)).csrf,
      // The session id itself names nothing.
      account: String(sid),
    });

    expect([200, 303], refused.body).toContain(refused.statusCode);
    expect((await read(id)).step).toBe(SELECT_ACCOUNT);
    expect(await codes()).toBe(0);
  });

  it('signs out of one account, which leaves the list, and keeps the other signed in (#658)', async () => {
    const alice = await account();
    const bob = await account();
    const jar = new CookieJar();
    await signIn(jar, alice.email);
    await signIn(jar, bob.email);
    const [bobSid, aliceSid] = cookieOf(jar).sessionIds;
    const id = interactionIdOf(await chooser(jar));
    const listed = (await listOf(jar, id)).find((entry) => entry.identifier === bob.email);
    if (listed === undefined) throw new Error('the chooser does not list the account');

    const signedOut = await answer(jar, id, {
      type: SELECT_ACCOUNT,
      csrf: (await read(id)).csrf,
      account: listed.account,
      decision: 'sign_out',
    });

    // The same page again, with the account left, which the browser acts as.
    expect(interactionIdOf(signedOut)).toBe(id);
    const left = await listOf(jar, id);
    expect(left.map(({ identifier, current }) => ({ identifier, current }))).toEqual([
      { identifier: alice.email, current: true },
    ]);
    expect(cookieOf(jar)).toMatchObject({ sid: aliceSid, sessionIds: [aliceSid] });
    const { rows } = await server().dbPool.query<{ id: string }>(
      'SELECT id FROM sessions WHERE id = ANY($1) AND revoked_at IS NULL',
      [[aliceSid, bobSid]]
    );
    expect(rows).toEqual([{ id: aliceSid }]);
    expect(
      await count('SELECT count(*) AS count FROM events WHERE type = $1 AND subject_id = $2', [
        SIGNED_OUT,
        bob.userId,
      ])
    ).toBe(1);
    expect(await codes()).toBe(0);

    // The account left still goes on with the request, with no password.
    const chosen = await answer(jar, id, {
      type: SELECT_ACCOUNT,
      csrf: (await read(id)).csrf,
      account: String(left[0]?.account),
    });
    expect(new URL(leavePageTarget(chosen)).searchParams.get('code')).toMatch(/.+/);
  });

  it('goes on to the sign-in after signing out of the last account (#658)', async () => {
    const alice = await account();
    const jar = new CookieJar();
    await signIn(jar, alice.email);
    const id = interactionIdOf(await chooser(jar));
    const [listed] = await listOf(jar, id);

    const signedOut = await answer(jar, id, {
      type: SELECT_ACCOUNT,
      csrf: (await read(id)).csrf,
      account: String(listed?.account),
      decision: 'sign_out',
    });

    expect(interactionIdOf(signedOut)).toBe(id);
    expect((await read(id)).step).toBe(IDENTIFIER);
    expect(jar.get(SESSION_COOKIE)).toBeUndefined();
    expect(await codes()).toBe(0);
  });

  it('reaches the identifier step on "Use another account", and ends no session', async () => {
    const alice = await account();
    const bob = await account();
    const jar = new CookieJar();
    await signIn(jar, alice.email);
    await signIn(jar, bob.email);
    const before = cookieOf(jar).sessionIds;
    const id = interactionIdOf(await chooser(jar));

    const switched = await answer(jar, id, { type: IDENTIFIER, csrf: (await read(id)).csrf });

    expect(switched.statusCode, switched.body).toBe(303);
    const next = interactionIdOf(switched);
    expect(next).not.toBe(id);
    expect((await read(next)).step).toBe(IDENTIFIER);
    const live = await count(
      'SELECT count(*) AS count FROM sessions WHERE id = ANY($1) AND revoked_at IS NULL',
      [[...before]]
    );
    expect(live).toBe(before.length);
    expect(cookieOf(jar).sessionIds).toEqual(before);
    expect(await codes()).toBe(0);
  });

  it('starts at the sign-in for a browser with no account', async () => {
    const id = interactionIdOf(await chooser(new CookieJar()));

    expect((await read(id)).step).toBe(IDENTIFIER);
  });

  it('lists select_account in discovery', async () => {
    const response = await server().inject({
      method: 'GET',
      url: '/.well-known/openid-configuration',
    });

    expect(response.json()).toMatchObject({
      prompt_values_supported: expect.arrayContaining(['select_account']),
    });
  });
});
