import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import {
  afterAll,
  afterEach,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  answerInteractionStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type InteractionAnswerResult,
  interactionIdOf,
  leadsToCeremonyPage,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * ADMINISTRATIVE CONSENT FOR OPERATOR-FLAGGED FIRST-PARTY CLIENTS, AND A
 * FRESH LOGIN FOR NATIVE PROFILES (ADR-017 Decision 9, issue #633), end to end
 * against real Postgres and Redis.
 *
 * - A `web_redirect` client (the portal's profile) asking for scopes none of
 *   which is dangerous gets a code with no consent screen, no `oauth_consents`
 *   row, and one `consent.administrative` event.
 * - A dangerous scope and `prompt=consent` still show the consent screen.
 * - A `native_backend` client's request is `prompt=login` whatever it says:
 *   with a live session and no `prompt` it meets the sign-in, and with
 *   `prompt=none` it gets `login_required`.
 * - The same request from a client without a profile still shows the screen.
 * - A code the waiver let through starts a refresh family while the profile
 *   stands and the browser session behind it is live, and the family ends
 *   once either has gone; a dangerous scope never starts one without a
 *   stored consent (#958).
 *
 * The profiles are written as an operator writes them, past the repository,
 * which never stores one (#631); the database CHECKs hold either way.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const MINUTE = 60_000;
const EMAIL = 'first-party-user@example.test';
const PORTAL_ID = 'portal';
const NATIVE_ID = 'notes-backend';
const PLAIN_ID = 'notes-app';
const PORTAL_CALLBACK = 'https://portal.example.com/auth/callback';
const NATIVE_CALLBACK = 'https://notes.example.com/app/callback';
const PLAIN_CALLBACK = 'https://client.example.com/callback';
const ADMINISTRATIVE = 'urn:qauth:event:consent.administrative:v1-rc.0';
const TOKEN_REQUEST_FAILED = 'urn:qauth:event:token.request_failed:v1-rc.0';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

/** The key the `private_key_jwt` clients authenticate with at the token endpoint (#958). */
let clientKey: { privateKey: CryptoKey; jwk: JWK } | undefined;

describe('administrative consent and the native fresh login (#633, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    clientKey = {
      privateKey,
      jwk: { ...(await exportJWK(publicKey)), kid: 'first-party-1' },
    };
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      // One test signs the same account in twice from one address.
      LOGIN_RATE_LIMIT: '100',
    });
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    delete process.env['LOGIN_RATE_LIMIT'];
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /**
   * A signed-in user and three operator-provisioned clients with the same
   * scopes, one of them dangerous: the portal (`web_redirect`), a native
   * app's backend (`native_backend`) and a client with no profile.
   *
   * @returns the user's id and the browser session's cookie
   */
  async function signedInUser(
    app: FastifyInstance
  ): Promise<{ userId: string; cookie: string }> {
    const userId = await registerPasswordAccount(app, EMAIL);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    if (clientKey === undefined)
      throw new Error('the client key is made before the tests');
    for (const [clientId, name, redirectUri, authMethod] of [
      [PORTAL_ID, 'Developer Portal', PORTAL_CALLBACK, 'private_key_jwt'],
      [NATIVE_ID, 'Notes', NATIVE_CALLBACK, 'private_key_jwt'],
      [PLAIN_ID, 'Notes App', PLAIN_CALLBACK, 'none'],
    ] as const) {
      await app.repositories.oauthClients.create({
        realmId: realm.id,
        clientId,
        clientSecretHash: 'unused',
        tokenEndpointAuthMethod: authMethod,
        ...(authMethod === 'private_key_jwt'
          ? { jwks: { keys: [clientKey.jwk as Record<string, unknown>] } }
          : {}),
        name,
        redirectUris: [redirectUri],
        scopes: ['openid', 'email', 'write:notes'],
        grantTypes: ['authorization_code', 'refresh_token'],
        enabled: true,
        requirePkce: true,
        // A seeded client: its redirect URI receives authorization errors.
        provisionedByOperator: true,
      });
    }
    // The operator flags two of them (ADR-017 Decision 2), as the seed
    // manifest does: the repository never writes a profile.
    await app.dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'web_redirect', first_party_reason = 'The developer portal.'
        WHERE client_id = $1`,
      [PORTAL_ID]
    );
    await app.dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'native_backend', first_party_reason = 'The notes app.',
              first_party_policy = '{"flows":["login"],"email_code_after_password":false,"pkce_required":true}'
        WHERE client_id = $1`,
      [NATIVE_ID]
    );
    const jar = await signInWithPassword(app, EMAIL);
    return { userId, cookie: jar.header() as string };
  }

  const CALLBACKS: Record<string, string> = {
    [PORTAL_ID]: PORTAL_CALLBACK,
    [NATIVE_ID]: NATIVE_CALLBACK,
    [PLAIN_ID]: PLAIN_CALLBACK,
  };

  /** `/oauth/authorize` for `clientId` with the browser session's cookie. */
  function authorize(
    app: FastifyInstance,
    cookie: string,
    clientId: string,
    extra: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: defined(CALLBACKS[clientId]),
        scope: 'openid email',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        state: 'fp-state',
        ...extra,
      }).toString()}`,
      headers: { cookie },
    });
  }

  function location(response: LightMyRequestResponse): string {
    expect(response.statusCode).toBe(302);
    return response.headers['location'] as string;
  }

  async function administrativeEvents(
    app: FastifyInstance
  ): Promise<{ data: unknown; client_id: string; subject_id: string }[]> {
    const { rows } = await app.dbPool.query<{
      data: unknown;
      client_id: string;
      subject_id: string;
    }>(
      'SELECT data, client_id, subject_id FROM events WHERE type = $1 ORDER BY seq',
      [ADMINISTRATIVE]
    );
    return rows;
  }

  async function count(
    app: FastifyInstance,
    sql: string,
    params: unknown[]
  ): Promise<number> {
    const { rows } = await app.dbPool.query<{ count: string }>(sql, params);
    return Number(defined(rows[0]).count);
  }

  function codesOf(app: FastifyInstance, clientId: string): Promise<number> {
    return count(
      app,
      `SELECT count(*) AS count FROM authorization_codes c
         JOIN oauth_clients o ON o.id = c.oauth_client_id WHERE o.client_id = $1`,
      [clientId]
    );
  }

  /** Follow a redirect to the interaction it started, which is at the consent step. */
  async function expectConsentScreen(
    app: FastifyInstance,
    response: LightMyRequestResponse
  ): Promise<void> {
    const { step } = await readInteractionStep(
      app,
      interactionIdOf(response, '/oauth/authorize')
    );
    expect(step).toBe(stepUrn('consent'));
  }

  it('gives a web_redirect client a code with no consent screen, no consent row and one administrative event', async () => {
    const app = server();
    const { userId, cookie } = await signedInUser(app);

    const target = new URL(location(await authorize(app, cookie, PORTAL_ID)));
    expect(`${target.origin}${target.pathname}`).toBe(PORTAL_CALLBACK);
    expect(target.searchParams.get('code')).toMatch(/.+/);
    expect(target.searchParams.get('state')).toBe('fp-state');
    expect(target.searchParams.get('error')).toBeNull();
    expect(await codesOf(app, PORTAL_ID)).toBe(1);

    expect(await administrativeEvents(app)).toEqual([
      {
        data: {
          basis: 'web_redirect',
          scopes: ['openid', 'email'],
          path: '/oauth/authorize',
        },
        client_id: PORTAL_ID,
        subject_id: userId,
      },
    ]);
    // No stored consent: the waiver writes no oauth_consents row.
    expect(
      await count(
        app,
        'SELECT count(*) AS count FROM oauth_consents WHERE user_id = $1',
        [userId]
      )
    ).toBe(0);
  });

  it('audits every waiver: a second request is a second event, and still no consent row', async () => {
    const app = server();
    const { userId, cookie } = await signedInUser(app);
    for (let i = 0; i < 2; i++) {
      expect(
        new URL(
          location(await authorize(app, cookie, PORTAL_ID))
        ).searchParams.has('code')
      ).toBe(true);
    }
    expect(await administrativeEvents(app)).toHaveLength(2);
    expect(
      await count(
        app,
        'SELECT count(*) AS count FROM oauth_consents WHERE user_id = $1',
        [userId]
      )
    ).toBe(0);
  });

  it('shows the consent screen for a dangerous scope', async () => {
    const app = server();
    const { cookie } = await signedInUser(app);

    // The session is seconds old, so the dangerous scope's fresh login is met
    // and the request goes on to the screen.
    await expectConsentScreen(
      app,
      await authorize(app, cookie, PORTAL_ID, { scope: 'openid write:notes' })
    );
    expect(await codesOf(app, PORTAL_ID)).toBe(0);
    expect(await administrativeEvents(app)).toEqual([]);
  });

  it('shows the consent screen under prompt=consent', async () => {
    const app = server();
    const { cookie } = await signedInUser(app);

    await expectConsentScreen(
      app,
      await authorize(app, cookie, PORTAL_ID, { prompt: 'consent' })
    );
    expect(await codesOf(app, PORTAL_ID)).toBe(0);
    expect(await administrativeEvents(app)).toEqual([]);
  });

  it('sends a native_backend client with a live session and no prompt to a sign-in', async () => {
    const app = server();
    const { cookie } = await signedInUser(app);
    // The session stays live, but its sign-in is older than the fresh-login
    // window: what a native app's browser leg meets when the browser already
    // holds a QAuth session.
    vi.setSystemTime(Date.now() + 3 * MINUTE);

    const toSignIn = await authorize(app, cookie, NATIVE_ID);
    const { step } = await readInteractionStep(
      app,
      interactionIdOf(toSignIn, '/oauth/authorize')
    );
    expect(step).toBe(stepUrn('identifier'));
    expect(await codesOf(app, NATIVE_ID)).toBe(0);

    // The same request from the portal is served from the same session: the
    // fresh login is the native profile's alone.
    expect(
      new URL(
        location(await authorize(app, cookie, PORTAL_ID))
      ).searchParams.has('code')
    ).toBe(true);

    // A visible login, and the native leg completes under the waiver.
    const fresh = (await signInWithPassword(app, EMAIL)).header() as string;
    const done = new URL(location(await authorize(app, fresh, NATIVE_ID)));
    expect(`${done.origin}${done.pathname}`).toBe(NATIVE_CALLBACK);
    expect(done.searchParams.get('code')).toMatch(/.+/);
    expect(await codesOf(app, NATIVE_ID)).toBe(1);
    expect((await administrativeEvents(app)).map(({ data }) => data)).toEqual([
      {
        basis: 'web_redirect',
        scopes: ['openid', 'email'],
        path: '/oauth/authorize',
      },
      {
        basis: 'native_backend',
        scopes: ['openid', 'email'],
        path: '/oauth/authorize',
      },
    ]);
  });

  it('shows a native_backend client the consent screen under prompt=consent, on a fresh sign-in', async () => {
    const app = server();
    const { cookie } = await signedInUser(app);

    // The sign-in is seconds old, so the forced login is met; prompt=consent
    // is the request's own and still asks for the screen.
    await expectConsentScreen(
      app,
      await authorize(app, cookie, NATIVE_ID, { prompt: 'consent' })
    );
    expect(await codesOf(app, NATIVE_ID)).toBe(0);
    expect(await administrativeEvents(app)).toEqual([]);
  });

  it('answers a native_backend client with login_required under prompt=none, however fresh the session', async () => {
    const app = server();
    const { cookie } = await signedInUser(app);

    // The session is seconds old: a client without the profile would get a
    // code here.
    const target = new URL(
      location(await authorize(app, cookie, NATIVE_ID, { prompt: 'none' }))
    );
    expect(`${target.origin}${target.pathname}`).toBe(NATIVE_CALLBACK);
    expect(target.searchParams.get('error')).toBe('login_required');
    expect(target.searchParams.get('state')).toBe('fp-state');
    expect(target.searchParams.get('iss')).toMatch(/^https?:\/\//);
    expect(target.searchParams.get('code')).toBeNull();
    expect(await codesOf(app, NATIVE_ID)).toBe(0);
    expect(await administrativeEvents(app)).toEqual([]);
  });

  it('leaves a client without a profile to the stored consent: the screen, then the skip once remembered', async () => {
    const app = server();
    const { userId, cookie } = await signedInUser(app);

    await expectConsentScreen(app, await authorize(app, cookie, PLAIN_ID));
    expect(await codesOf(app, PLAIN_ID)).toBe(0);

    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    const client = await app.repositories.oauthClients.findByClientId(
      realm.id,
      PLAIN_ID
    );
    if (!client) throw new Error('client missing');
    await app.repositories.oauthConsents.upsertGrant(
      realm.id,
      userId,
      client.id,
      ['openid', 'email']
    );
    expect(
      new URL(
        location(await authorize(app, cookie, PLAIN_ID))
      ).searchParams.has('code')
    ).toBe(true);
    expect(await administrativeEvents(app)).toEqual([]);
  });

  // #958 (ADR-017 Decision 9): a code the waiver let through starts a refresh
  // family under the administrative consent's own rule, read at the token
  // endpoint: the profile still resolves, no scope is dangerous, the browser
  // session behind the code is live. No consent row stands for the family, so
  // the profile and that session are what end it.
  describe('a refresh family for a code under administrative consent (#958)', () => {
    async function realmOf(
      app: FastifyInstance
    ): Promise<{ id: string; issuer: string }> {
      const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
      if (!realm?.issuer) throw new Error('default realm missing');
      return { id: realm.id, issuer: realm.issuer };
    }

    /** The portal's client authentication: a `private_key_jwt` assertion for the realm's issuer. */
    async function portalCredentials(
      app: FastifyInstance
    ): Promise<Record<string, string>> {
      if (clientKey === undefined)
        throw new Error('the client key is made before the tests');
      const now = Math.floor(Date.now() / 1000);
      const assertion = await new SignJWT({})
        .setProtectedHeader({ alg: 'ES256', kid: 'first-party-1' })
        .setIssuer(PORTAL_ID)
        .setSubject(PORTAL_ID)
        .setAudience((await realmOf(app)).issuer)
        .setJti(crypto.randomUUID())
        .setIssuedAt(now)
        .setExpirationTime(now + 60)
        .sign(clientKey.privateKey);
      return {
        client_id: PORTAL_ID,
        client_assertion_type:
          'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: assertion,
      };
    }

    function tokenRequest(
      app: FastifyInstance,
      form: Record<string, string>
    ): Promise<LightMyRequestResponse> {
      return app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: FORM,
        payload: new URLSearchParams(form).toString(),
      });
    }

    /** Allow the consent step `asked` leads to, once: where the browser goes with the code. */
    async function approveOnce(
      app: FastifyInstance,
      cookie: string,
      asked: LightMyRequestResponse
    ): Promise<string> {
      const jar = new CookieJar();
      jar.absorb(cookie.split('; '));
      jar.absorb(asked.headers['set-cookie']);
      const allowed = await answerInteractionStep(
        app,
        { jar, interactionId: interactionIdOf(asked, '/oauth/authorize') },
        { type: stepUrn('consent'), decision: 'allow' }
      );
      expect(allowed.statusCode, allowed.body).toBe(200);
      const answer = allowed.json<InteractionAnswerResult>();
      if (answer.result !== 'redirect')
        throw new Error(`no code: ${allowed.body}`);
      return answer.location;
    }

    /**
     * A code for the portal from the browser session, and its PKCE verifier.
     * A request the waiver does not cover meets the consent screen, which the
     * user approves once, without "Remember this decision".
     */
    async function portalCode(
      app: FastifyInstance,
      cookie: string,
      scope = 'openid email'
    ): Promise<{ code: string; verifier: string }> {
      const pkce = pkcePair();
      const asked = await app.inject({
        method: 'GET',
        url: `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: PORTAL_ID,
          redirect_uri: PORTAL_CALLBACK,
          scope,
          code_challenge: pkce.challenge,
          code_challenge_method: 'S256',
          state: 'fp-state',
        }).toString()}`,
        headers: { cookie },
      });
      const target = leadsToCeremonyPage(asked)
        ? await approveOnce(app, cookie, asked)
        : location(asked);
      const code = new URL(target).searchParams.get('code');
      if (code === null) throw new Error(`no code in ${target}`);
      return { code, verifier: pkce.verifier };
    }

    async function exchange(
      app: FastifyInstance,
      { code, verifier }: { code: string; verifier: string }
    ): Promise<LightMyRequestResponse> {
      return tokenRequest(app, {
        grant_type: 'authorization_code',
        code,
        redirect_uri: PORTAL_CALLBACK,
        code_verifier: verifier,
        ...(await portalCredentials(app)),
      });
    }

    async function refresh(
      app: FastifyInstance,
      refreshToken: string
    ): Promise<LightMyRequestResponse> {
      return tokenRequest(app, {
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
        ...(await portalCredentials(app)),
      });
    }

    interface FamilyRow {
      family_id: string;
      consent_basis: string;
      family_session_expires_at: string | null;
      expires_at: string;
      revoked: boolean;
      revoked_reason: string | null;
    }

    /** The portal's refresh tokens, oldest first. */
    async function portalRefreshTokens(
      app: FastifyInstance
    ): Promise<FamilyRow[]> {
      const { rows } = await app.dbPool.query<FamilyRow>(
        `SELECT r.family_id, r.consent_basis, r.family_session_expires_at, r.expires_at,
                r.revoked, r.revoked_reason
           FROM refresh_tokens r JOIN oauth_clients o ON o.id = r.oauth_client_id
          WHERE o.client_id = $1 ORDER BY r.created_at, r.id`,
        [PORTAL_ID]
      );
      return rows;
    }

    /** What the portal's codes record as their basis, oldest first. */
    async function portalCodeBases(app: FastifyInstance): Promise<string[]> {
      const { rows } = await app.dbPool.query<{ consent_basis: string }>(
        `SELECT c.consent_basis FROM authorization_codes c
           JOIN oauth_clients o ON o.id = c.oauth_client_id
          WHERE o.client_id = $1 ORDER BY c.created_at, c.id`,
        [PORTAL_ID]
      );
      return rows.map((row) => row.consent_basis);
    }

    async function tokenFailureReasons(
      app: FastifyInstance
    ): Promise<unknown[]> {
      const { rows } = await app.dbPool.query<{ data: { reason?: string } }>(
        'SELECT data FROM events WHERE type = $1 ORDER BY seq',
        [TOKEN_REQUEST_FAILED]
      );
      return rows.map((row) => row.data.reason);
    }

    /** The operator takes the portal's profile away past the admin API, which would revoke its tokens (#631). */
    async function removeProfile(app: FastifyInstance): Promise<void> {
      await app.dbPool.query(
        `UPDATE oauth_clients SET first_party_profile = NULL, first_party_reason = NULL
          WHERE client_id = $1`,
        [PORTAL_ID]
      );
    }

    /** A family the waiver started: its refresh token and the session it is bound to. */
    async function administrativeFamily(
      app: FastifyInstance,
      cookie: string
    ): Promise<{ refreshToken: string; familyId: string; sid: string }> {
      const issued = await exchange(app, await portalCode(app, cookie));
      expect(issued.statusCode, issued.body).toBe(200);
      const refreshToken = issued.json<{ refresh_token?: string }>()
        .refresh_token;
      if (refreshToken === undefined)
        throw new Error('the exchange issued no refresh token');
      const [row] = await portalRefreshTokens(app);
      assert.isDefined(row);
      const {
        rows: [link],
      } = await app.dbPool.query<{ session_id: string }>(
        'SELECT session_id FROM session_refresh_families WHERE family_id = $1',
        [row.family_id]
      );
      if (link === undefined)
        throw new Error('the family is linked to no session');
      return { refreshToken, familyId: row.family_id, sid: link.session_id };
    }

    it('gives a waived code a refresh token while the profile stands, bound to the browser session', async () => {
      const app = server();
      const { userId, cookie } = await signedInUser(app);

      const issued = await exchange(app, await portalCode(app, cookie));

      expect(issued.statusCode, issued.body).toBe(200);
      const body = issued.json<{
        access_token?: string;
        refresh_token?: string;
      }>();
      expect(body.access_token).toMatch(/.+/);
      expect(body.refresh_token).toMatch(/.+/);
      expect(await portalCodeBases(app)).toEqual(['administrative']);
      const [row] = await portalRefreshTokens(app);
      assert.isDefined(row);
      expect(row).toMatchObject({
        consent_basis: 'administrative',
        revoked: false,
      });
      // The family is linked to the session behind the code, and capped at its
      // end, though the realm sets no sso_max_lifespan.
      const {
        rows: [session],
      } = await app.dbPool.query<{ id: string; expires_at: string }>(
        `SELECT s.id, s.expires_at FROM session_refresh_families l
           JOIN sessions s ON s.id = l.session_id WHERE l.family_id = $1`,
        [row.family_id]
      );
      expect(session).toBeDefined();
      expect(Number(row.family_session_expires_at)).toBe(
        Number(defined(session).expires_at)
      );
      expect(Number(row.expires_at)).toBeLessThanOrEqual(
        Number(defined(session).expires_at)
      );
      // Still no stored consent: the family stands on the waiver alone.
      expect(
        await count(
          app,
          'SELECT count(*) AS count FROM oauth_consents WHERE user_id = $1',
          [userId]
        )
      ).toBe(0);

      // A rotation keeps the basis.
      const rotated = await refresh(app, body.refresh_token as string);
      expect(rotated.statusCode, rotated.body).toBe(200);
      expect(rotated.json<{ refresh_token?: string }>().refresh_token).toMatch(
        /.+/
      );
      expect(
        (await portalRefreshTokens(app)).map((token) => token.consent_basis)
      ).toEqual(['administrative', 'administrative']);
    });

    it('gives none when the profile is removed between authorize and token', async () => {
      const app = server();
      const { cookie } = await signedInUser(app);
      const code = await portalCode(app, cookie);
      await removeProfile(app);

      const issued = await exchange(app, code);

      expect(issued.statusCode, issued.body).toBe(200);
      expect(issued.json<{ access_token?: string }>().access_token).toMatch(
        /.+/
      );
      expect(issued.json()).not.toHaveProperty('refresh_token');
      expect(await portalRefreshTokens(app)).toEqual([]);
    });

    it('never gives one for a dangerous scope without a stored consent', async () => {
      const app = server();
      const { userId, cookie } = await signedInUser(app);

      // The waiver never covers a dangerous scope: the user approves it on the
      // consent screen without remembering it, and the code says so.
      const approved = await exchange(
        app,
        await portalCode(app, cookie, 'openid write:notes')
      );
      expect(approved.statusCode, approved.body).toBe(200);
      expect(approved.json()).not.toHaveProperty('refresh_token');
      expect(await portalCodeBases(app)).toEqual(['user']);

      // A code recorded as the waiver's with a dangerous scope gets none either.
      const forged = await portalCode(app, cookie, 'openid write:notes');
      await app.dbPool.query(
        `UPDATE authorization_codes SET consent_basis = 'administrative'
          WHERE used = false
            AND oauth_client_id = (SELECT id FROM oauth_clients WHERE client_id = $1)`,
        [PORTAL_ID]
      );
      const issued = await exchange(app, forged);
      expect(issued.statusCode, issued.body).toBe(200);
      expect(issued.json()).not.toHaveProperty('refresh_token');

      expect(await portalRefreshTokens(app)).toEqual([]);
      expect(
        await count(
          app,
          'SELECT count(*) AS count FROM oauth_consents WHERE user_id = $1',
          [userId]
        )
      ).toBe(0);
    });

    it('refuses the family and revokes it whole once the browser session behind it has ended', async () => {
      const app = server();
      const { userId, cookie } = await signedInUser(app);
      const { refreshToken, sid } = await administrativeFamily(app, cookie);

      // The session ends: a sign-out, the session's expiry, or an operator.
      await app.sessionService.revoke({
        realmId: (await realmOf(app)).id,
        sid,
        userId,
        reason: 'sign_out',
        actor: { type: 'user', id: userId },
      });
      const refused = await refresh(app, refreshToken);

      expect(refused.statusCode).toBe(400);
      expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
      expect(await portalRefreshTokens(app)).toEqual([
        expect.objectContaining({
          revoked: true,
          revoked_reason: 'session_ended',
        }),
      ]);
      expect(await tokenFailureReasons(app)).toEqual([
        'refresh_family_session_ended',
      ]);
    });

    it('refuses the family and revokes it whole once the profile is removed', async () => {
      const app = server();
      const { cookie } = await signedInUser(app);
      const { refreshToken } = await administrativeFamily(app, cookie);

      await removeProfile(app);
      const refused = await refresh(app, refreshToken);

      expect(refused.statusCode).toBe(400);
      expect(refused.json()).toMatchObject({ error: 'invalid_grant' });
      expect(await portalRefreshTokens(app)).toEqual([
        expect.objectContaining({
          revoked: true,
          revoked_reason: 'administrative_consent_lapsed',
        }),
      ]);
      expect(await tokenFailureReasons(app)).toEqual([
        'administrative_consent_lapsed',
      ]);
    });
  });
});
