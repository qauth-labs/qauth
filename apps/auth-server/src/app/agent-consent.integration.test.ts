import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  afterEach,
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
  type InteractionStepView,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE CONSENT STEP NAMES AN AGENT CLIENT AS AN AI AGENT, AND AN AGENT NEVER
 * SKIPS IT (ADR-014 §11, ADR-015 Decision 11, issue #845), end to end against
 * real Postgres and Redis.
 *
 * For a client with `is_agent`, the consent step carries the `agent` member,
 * from which the ceremony app says in QAuth's words that the client is an AI
 * agent and how long it may keep working: until the person revokes it, or,
 * when the realm sets `sso_max_lifespan` (the member's `max_lifespan`), until
 * that long after the sign-in at the latest, which is where #552 ends the
 * agent's refresh-token family. A stored consent never skips the step for an
 * agent, and `prompt=none`, which may start no interaction, answers
 * `consent_required`. A client that is not an agent has no such member and
 * keeps the skip.
 *
 * #916: the answer's `remember` decides whether an agent's code is
 * remembered; a code allowed without it gets no refresh token, whatever
 * consent is stored.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const MINUTE = 60_000;
const CONSENT = stepUrn('consent');
const EMAIL = 'agent-owner@example.test';
const AGENT_ID = 'release-bot';
const APP_ID = 'notes-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email'];
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };

/** The consent step an authorization request started, in the browser that sent it. */
interface StartedConsent {
  readonly browser: { readonly jar: CookieJar; readonly interactionId: string };
  readonly view: InteractionStepView;
  /** The step's params. */
  readonly params: Record<string, unknown>;
  readonly verifier: string;
}

describe('the consent step for an AI agent client (#845, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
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
   * Set the realm's `sso_max_lifespan`, as an operator does in the database,
   * and drop the host cache so the next request reads the new row.
   */
  async function setRealmLimit(
    app: FastifyInstance,
    seconds: number | null
  ): Promise<void> {
    await app.dbPool.query(
      'UPDATE realms SET sso_max_lifespan = $1 WHERE name = $2',
      [seconds, E2E_REALM_NAME]
    );
    app.realmHostCache.clear();
  }

  /**
   * A signed-in user, an operator-provisioned agent client and a client that
   * is not an agent, both public, with the same scopes. With `remembered` the
   * user has a stored consent that covers the request for both.
   *
   * @returns the browser session's cookie
   */
  async function signedInUser(
    app: FastifyInstance,
    opts: { agentName?: string; remembered?: boolean } = {}
  ): Promise<string> {
    const userId = await registerPasswordAccount(app, EMAIL);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    for (const [clientId, name, isAgent] of [
      [AGENT_ID, opts.agentName ?? 'Release Bot', true],
      [APP_ID, 'Notes App', false],
    ] as const) {
      const client = await app.repositories.oauthClients.create({
        realmId: realm.id,
        clientId,
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name,
        redirectUris: [REDIRECT_URI],
        scopes: SCOPES,
        grantTypes: ['authorization_code', 'refresh_token'],
        enabled: true,
        requirePkce: true,
        isAgent,
        // A seeded client: its redirect URI receives authorization errors.
        provisionedByOperator: true,
      });
      if (opts.remembered === true) {
        await app.repositories.oauthConsents.upsertGrant(
          realm.id,
          userId,
          client.id,
          SCOPES
        );
      }
    }
    const jar = await signInWithPassword(app, EMAIL);
    return jar.header() as string;
  }

  /** `/oauth/authorize` for `clientId` with the browser session's cookie. */
  async function authorize(
    app: FastifyInstance,
    cookie: string,
    clientId: string,
    extra: Record<string, string> = {}
  ): Promise<{ response: LightMyRequestResponse; verifier: string }> {
    const pkce = pkcePair();
    const response = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'agent-state',
        ...extra,
      }).toString()}`,
      headers: { cookie },
    });
    return { response, verifier: pkce.verifier };
  }

  /** The consent step the redirect `response` of an authorization request leads to. */
  async function stepOf(
    app: FastifyInstance,
    cookie: string,
    {
      response,
      verifier,
    }: { response: LightMyRequestResponse; verifier: string }
  ): Promise<StartedConsent> {
    const jar = new CookieJar();
    jar.absorb(cookie.split('; '));
    jar.absorb(response.headers['set-cookie']);
    const interactionId = interactionIdOf(
      response,
      'the authorization request'
    );
    const view = await readInteractionStep(app, interactionId);
    expect(view.step).toBe(CONSENT);
    return {
      browser: { jar, interactionId },
      view,
      params: view.params[CONSENT] ?? {},
      verifier,
    };
  }

  /** Authorize `clientId` and return the consent step it starts. */
  async function consentStep(
    app: FastifyInstance,
    cookie: string,
    clientId: string
  ): Promise<StartedConsent> {
    return stepOf(app, cookie, await authorize(app, cookie, clientId));
  }

  /**
   * Allow the step and return the code: with "Remember this decision" ticked
   * unless `remember` is false, which sends no `remember`, as a form post with
   * the box unticked does.
   */
  async function allow(
    app: FastifyInstance,
    { browser }: StartedConsent,
    remember = true
  ): Promise<string> {
    const decision = await answerInteractionStep(app, browser, {
      type: CONSENT,
      decision: 'allow',
      ...(remember ? { remember: true } : {}),
    });
    expect(decision.statusCode, decision.body).toBe(200);
    const answer = decision.json<InteractionAnswerResult>();
    if (answer.result !== 'redirect')
      throw new Error(`the consent goes on at ${answer.interaction.step}`);
    const code = new URL(answer.location).searchParams.get('code');
    if (code === null) throw new Error(`no code in ${answer.location}`);
    return code;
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

  /** Exchange an agent's code; the token response's body. */
  async function exchange(
    app: FastifyInstance,
    code: string,
    verifier: string
  ): Promise<Record<string, unknown>> {
    const response = await tokenRequest(app, {
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: AGENT_ID,
      code_verifier: verifier,
    });
    expect(response.statusCode).toBe(200);
    return response.json() as Record<string, unknown>;
  }

  /**
   * The stored `remembered` of an agent's code (#916), whose row also says the
   * approval was given to an agent (`agent_client`).
   */
  async function rememberedOf(
    app: FastifyInstance,
    code: string
  ): Promise<boolean> {
    const { rows } = await app.dbPool.query<{
      remembered: boolean;
      agent_client: boolean;
    }>(
      'SELECT remembered, agent_client FROM authorization_codes WHERE code = $1',
      [code]
    );
    expect(rows[0]?.agent_client).toBe(true);
    return defined(rows[0]).remembered;
  }

  /** The user's active consents for `clientId`: their sorted scopes and when they were granted. */
  async function consentsOf(
    app: FastifyInstance,
    clientId: string
  ): Promise<{ scopes: string[]; grantedAt: string }[]> {
    const { rows } = await app.dbPool.query<{
      scopes: string[];
      granted_at: string;
    }>(
      `SELECT c.scopes, c.granted_at FROM oauth_consents c
       JOIN oauth_clients o ON o.id = c.oauth_client_id
       WHERE o.client_id = $1 AND c.revoked_at IS NULL`,
      [clientId]
    );
    return rows.map((row) => ({
      scopes: [...row.scopes].sort(),
      grantedAt: String(row.granted_at),
    }));
  }

  async function codesOf(
    app: FastifyInstance,
    clientId: string
  ): Promise<number> {
    const { rows } = await app.dbPool.query<{ count: string }>(
      `SELECT count(*) AS count FROM authorization_codes c
       JOIN oauth_clients o ON o.id = c.oauth_client_id WHERE o.client_id = $1`,
      [clientId]
    );
    return Number(defined(rows[0]).count);
  }

  it('names an agent client as an AI agent, and a client that is not one without the member', async () => {
    const app = server();
    await setRealmLimit(app, null);
    const cookie = await signedInUser(app);

    // The member names no data the client declared: the declared name stays
    // in the interaction's `client` (ADR-019 Decision 6, #593). Without a
    // `max_lifespan` the agent keeps working until the person revokes it.
    const agent = await consentStep(app, cookie, AGENT_ID);
    expect(agent.params['agent']).toEqual({});
    expect(agent.view).toMatchObject({
      client: { declaredName: 'Release Bot' },
    });

    const notAgent = await consentStep(app, cookie, APP_ID);
    expect(notAgent.params).not.toHaveProperty('agent');
    expect(notAgent.view).toMatchObject({
      client: { declaredName: 'Notes App' },
    });
  });

  it('names the realm’s sso_max_lifespan, and the agent’s family ends that long after the sign-in (#552)', async () => {
    const app = server();
    // A one-hour limit, set before the user signs in: the browser session
    // ends an hour after the sign-in, and so does every family it backs.
    await setRealmLimit(app, 3600);
    const cookie = await signedInUser(app);
    const {
      rows: [session],
    } = await app.dbPool.query<{ created_at: string }>(
      'SELECT created_at FROM sessions ORDER BY created_at DESC LIMIT 1'
    );
    const signedInAt = Number(defined(session).created_at);

    // Half an hour after the sign-in the agent asks: an hour after the
    // allowance would be half an hour later than an hour after the sign-in,
    // so the two readings of the limit part.
    vi.setSystemTime(signedInAt + 30 * MINUTE);
    const limited = await consentStep(app, cookie, AGENT_ID);
    expect(limited.params['agent']).toEqual({ max_lifespan: 3600 });

    // The user allows it and remembers the decision: the exchange starts the
    // agent's refresh-token family.
    const code = await allow(app, limited);
    const exchange = await tokenRequest(app, {
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: AGENT_ID,
      code_verifier: limited.verifier,
    });
    expect(exchange.statusCode).toBe(200);
    const refreshToken = (exchange.json() as { refresh_token?: string })
      .refresh_token;
    if (refreshToken === undefined)
      throw new Error('the exchange issued no refresh token');

    // The family ends an hour after the sign-in, as the step said, not an hour
    // after its own start: the earlier of its start plus the limit and its
    // session's end, which is the sign-in plus the limit.
    const {
      rows: [family],
    } = await app.dbPool.query<{
      family_created_at: string;
      family_session_expires_at: string | null;
      signed_in_at: string;
    }>(
      `SELECT r.family_created_at, r.family_session_expires_at, s.created_at AS signed_in_at
       FROM refresh_tokens r
       JOIN oauth_clients o ON o.id = r.oauth_client_id
       JOIN authorization_codes c ON c.id = r.authorization_code_id
       JOIN sessions s ON s.id = c.session_id
       WHERE o.client_id = $1`,
      [AGENT_ID]
    );
    const familyCreatedAt = Number(defined(family).family_created_at);
    const familyEnd = Math.min(
      familyCreatedAt + 60 * MINUTE,
      Number(defined(family).family_session_expires_at)
    );
    expect(Number(defined(family).signed_in_at)).toBe(signedInAt);
    expect(familyCreatedAt).toBeGreaterThanOrEqual(signedInAt + 30 * MINUTE);
    expect(Number(defined(family).family_session_expires_at)).toBe(
      signedInAt + 60 * MINUTE
    );
    expect(familyEnd).toBe(signedInAt + 60 * MINUTE);

    // Before the end the agent refreshes; past it, invalid_grant, although
    // the family is not an hour old yet.
    vi.setSystemTime(familyEnd - MINUTE);
    const before = await tokenRequest(app, {
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: AGENT_ID,
    });
    expect(before.statusCode).toBe(200);
    const current = (before.json() as { refresh_token: string }).refresh_token;

    vi.setSystemTime(familyEnd + MINUTE);
    expect(familyEnd + MINUTE).toBeLessThan(familyCreatedAt + 60 * MINUTE);
    const after = await tokenRequest(app, {
      grant_type: 'refresh_token',
      refresh_token: current,
      client_id: AGENT_ID,
    });
    expect(after.statusCode).toBe(400);
    expect(after.json()).toMatchObject({ error: 'invalid_grant' });
    expect(after.json()).not.toHaveProperty('refresh_token');
  });

  it('shows the step to an agent under a covering stored consent, and skips it for a client that is not one', async () => {
    const app = server();
    await setRealmLimit(app, null);
    const cookie = await signedInUser(app, { remembered: true });

    const agent = await authorize(app, cookie, AGENT_ID);
    await stepOf(app, cookie, agent);
    expect(await codesOf(app, AGENT_ID)).toBe(0);

    const notAgent = await authorize(app, cookie, APP_ID);
    expect(notAgent.response.statusCode).toBe(302);
    const location = new URL(notAgent.response.headers['location'] as string);
    expect(`${location.origin}${location.pathname}`).toBe(REDIRECT_URI);
    expect(location.searchParams.get('code')).not.toBeNull();
    expect(await codesOf(app, APP_ID)).toBe(1);
  });

  it('answers prompt=none from an agent with consent_required and issues no code', async () => {
    const app = server();
    await setRealmLimit(app, null);
    const cookie = await signedInUser(app, { remembered: true });

    const { response } = await authorize(app, cookie, AGENT_ID, {
      prompt: 'none',
    });
    expect(response.statusCode).toBe(302);
    const location = new URL(response.headers['location'] as string);
    expect(`${location.origin}${location.pathname}`).toBe(REDIRECT_URI);
    expect(location.searchParams.get('error')).toBe('consent_required');
    expect(location.searchParams.get('state')).toBe('agent-state');
    expect(location.searchParams.get('code')).toBeNull();
    expect(await codesOf(app, AGENT_ID)).toBe(0);

    // The same silent request from a client that is not an agent is served
    // from its stored consent.
    const control = await authorize(app, cookie, APP_ID, { prompt: 'none' });
    expect(
      new URL(control.response.headers['location'] as string).searchParams.get(
        'code'
      )
    ).not.toBeNull();
  });

  it('ticks the box by default on an agent’s step, and a code allowed with it unticked gets no refresh token, even under a consent stored since (#916)', async () => {
    const app = server();
    await setRealmLimit(app, null);
    const cookie = await signedInUser(app);

    // The step says that the box starts ticked.
    const first = await consentStep(app, cookie, AGENT_ID);
    expect(first.params['remember_default']).toBe(true);
    // The user unticks it.
    const once = await allow(app, first, false);
    expect(await rememberedOf(app, once)).toBe(false);
    expect(await consentsOf(app, AGENT_ID)).toEqual([]);

    // In another visit the user ticks it: a consent covering the request is
    // stored, and that code starts a refresh-token family.
    const second = await consentStep(app, cookie, AGENT_ID);
    const kept = await allow(app, second, true);
    expect(await rememberedOf(app, kept)).toBe(true);
    expect(await consentsOf(app, AGENT_ID)).toHaveLength(1);

    // The code allowed unticked still gets the access token alone: the
    // consent stored since does not stand in for the box the user left
    // unticked. The remembered one gets its refresh token.
    const unticked = await exchange(app, once, first.verifier);
    expect(unticked['access_token']).toEqual(expect.any(String));
    expect(unticked).not.toHaveProperty('refresh_token');
    const ticked = await exchange(app, kept, second.verifier);
    expect(ticked['refresh_token']).toEqual(expect.any(String));
  });

  it('takes "remember" from the answer under a covering stored consent too: without it an agent’s code gets no refresh token, and the stored consent stays (#916)', async () => {
    const app = server();
    await setRealmLimit(app, null);
    const cookie = await signedInUser(app, { remembered: true });

    const before = await consentsOf(app, AGENT_ID);
    expect(before.map((consent) => consent.scopes)).toEqual([
      [...SCOPES].sort(),
    ]);

    // The stored consent does not stand in for the box left unticked.
    const unticked = await consentStep(app, cookie, AGENT_ID);
    expect(unticked.params['agent']).toEqual({});
    const once = await allow(app, unticked, false);
    expect(await rememberedOf(app, once)).toBe(false);
    expect(await consentsOf(app, AGENT_ID)).toEqual(before);
    expect(await exchange(app, once, unticked.verifier)).not.toHaveProperty(
      'refresh_token'
    );

    // Ticked, as it starts: the code is remembered, the consent stays one
    // row, and the exchange issues a refresh token.
    const ticked = await consentStep(app, cookie, AGENT_ID);
    const kept = await allow(app, ticked);
    expect(await rememberedOf(app, kept)).toBe(true);
    expect(
      (await consentsOf(app, AGENT_ID)).map((consent) => consent.scopes)
    ).toEqual([[...SCOPES].sort()]);
    const tokens = await exchange(app, kept, ticked.verifier);
    expect(tokens['refresh_token']).toEqual(expect.any(String));
  });

  it('puts nothing the client declared in the agent member', async () => {
    const app = server();
    await setRealmLimit(app, null);
    const cookie = await signedInUser(app, {
      agentName: '<script>alert(1)</script> & "Bot"',
    });

    const { params } = await consentStep(app, cookie, AGENT_ID);
    expect(params['agent']).toEqual({});
    expect(JSON.stringify(params)).not.toContain('Bot');
    expect(JSON.stringify(params)).not.toContain('script');
  });
});
