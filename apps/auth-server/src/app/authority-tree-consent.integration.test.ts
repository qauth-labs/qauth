import {
  CEREMONY_PAGE_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
} from 'vitest';

import {
  type DpopTestKey,
  dpopTestKey,
  sendWithDpopNonce,
} from '../testing/admin-dpop';
import {
  ledgerKinds,
  OWNER_EMAIL,
  refreshForm,
  type Tokens,
  TREE_SETTINGS,
} from '../testing/authority-trees';
import {
  CLIENT_AUTHENTICATION_TYP,
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  answerInteractionStep,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  decodeJwtClaims,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type InteractionAnswerResult,
  type InteractionInBrowser,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { AUTHORIZE_CHALLENGE_PATH } from '../testing/first-party-client';

/**
 * NO WAY TO A CODE STARTS AN AUTHORITY TREE WITHOUT ITS CONSENT SCREEN (ADR-014
 * §11, ADR-015 Decision 11, #1692), end to end against a real Postgres and
 * Redis with `AUTHORITY_TREE_ENABLED` on.
 *
 * A tree starts with a `root` row in the ledger. For an agent type there is one
 * only after the person allowed the consent step that named it an agent:
 *
 * - at `/oauth/authorize`, whatever lets an ordinary client through without
 *   the step, and under `prompt=none`;
 * - at the answer of a step, for a client that has become an agent type since
 *   the step was shown, or since the code was issued;
 * - at the authorization challenge endpoint and by the device grant, which have
 *   nothing for an agent type.
 *
 * Where the suite refuses an agent type, it also sees the same way serve the
 * client before it was one. `authorization-code-ways.test.ts` holds the list of
 * the ways to a code. A tree that an exchange starts from an ordinary client's
 * token shows no screen (ADR-014 §1); `authority-tree-ledger.integration.test.ts`
 * has it.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const CLIENT_ID = 'harness';
const REDIRECT_URI = 'https://harness.example.com/callback';
const SCOPES = ['openid', 'read:notes'];
const STATE = 'harness-state';
const TOKEN_PATH = '/oauth/token';
const DEVICE_CODE = 'urn:ietf:params:oauth:grant-type:device_code';
/** The address of the person whom a first-party app's backend signs in. */
const END_USER_IP = '198.51.100.23';

const CONSENT = stepUrn('consent');
const DEVICE_CONFIRM = stepUrn('device_confirm');
const PASSWORD = stepUrn('password');
/** The person allows, with "Remember this decision" ticked. */
const ALLOW = { decision: 'allow', remember: true };

/** The CHECK that keeps a first-party profile off an agent. */
const PROFILE_RULE = 'oauth_clients_first_party_operator_only';

/** The settings of the suite beside the trees' and the harness's. */
const SETTINGS = {
  ...TREE_SETTINGS,
  AUTHORITY_TREE_ENABLED: 'true',
  FIRST_PARTY_LOGIN_ENABLED: 'true',
  DEVICE_AUTHORIZATION_RATE_LIMIT: '10000',
};

type FirstPartyProfile = 'web_redirect' | 'native_backend';

/** What lets an ordinary client through without the consent step. */
const WAIVERS: readonly {
  readonly waiver: string;
  /** The profile that gives it; `null` for a stored consent. */
  readonly profile: FirstPartyProfile | null;
}[] = [
  { waiver: 'a stored consent that covers the request', profile: null },
  {
    waiver: 'the administrative consent of a web front-end of the realm',
    profile: 'web_redirect',
  },
  {
    waiver: 'the first-party profile of the backend of an app',
    profile: 'native_backend',
  },
];

/** Where an authorization request led its browser. */
interface Asked {
  readonly location: string;
  readonly jar: CookieJar;
  readonly verifier: string;
}

/** A step on the person's screen. */
interface ShownStep extends InteractionInBrowser {
  readonly step: string;
  readonly params: Readonly<Record<string, unknown>>;
}

describe('an agent type and the consent screen of its root (#1692, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let server: BootedAuthServer | undefined;
  let app: FastifyInstance;
  let key: ClientAssertionKey;
  let dpopKey: DpopTestKey;
  let issuer: string;
  let realmId: string;
  let userId: string;
  let clientRowId: string;
  /** The `cookie` header of the browser the person is signed in in. */
  let cookie: string;

  beforeAll(async () => {
    if (!(await requireDockerOrSkip())) return;
    infra = await startE2eInfrastructure();
    key = await clientAssertionKey();
    dpopKey = await dpopTestKey();
    server = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      ...SETTINGS,
    });
    app = server.app;
  }, 240_000);

  afterAll(async () => {
    await server?.close();
    await infra?.teardown();
    for (const name of Object.keys(SETTINGS)) delete process.env[name];
  });

  // The person, signed in, and an ordinary client, which each test makes an
  // agent type once it is where the test wants it.
  beforeEach(async (context) => {
    if (server === undefined) {
      context.skip();
      return;
    }
    await resetE2eState(app);
    userId = await registerPasswordAccount(app, OWNER_EMAIL);
    const realm = defined(
      (await app.repositories.realms.findByName(E2E_REALM_NAME)) ?? undefined
    );
    realmId = realm.id;
    issuer = defined(realm.issuer ?? undefined);
    const client = await app.repositories.oauthClients.create({
      realmId,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(key),
      name: 'Harness',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token', DEVICE_CODE],
      // A first-party backend needs a DPoP proof on each round otherwise.
      dpopBoundAccessTokens: false,
      enabled: true,
      requirePkce: true,
      // Its redirect URI receives authorization errors.
      provisionedByOperator: true,
    });
    clientRowId = client.id;
    cookie = defined((await signInWithPassword(app, OWNER_EMAIL)).header());
  });

  const sql = (text: string, values: unknown[] = []) =>
    app.dbPool.query(text, values);

  /** The operator gives the client a first-party profile, as the seed manifest does. */
  async function giveProfile(profile: FirstPartyProfile): Promise<void> {
    await sql(
      `UPDATE oauth_clients
          SET first_party_profile = $2, first_party_reason = 'The realm runs it.',
              first_party_policy = $3::jsonb
        WHERE client_id = $1`,
      [
        CLIENT_ID,
        profile,
        profile === 'native_backend'
          ? JSON.stringify({
              flows: ['login'],
              email_code_after_password: false,
              pkce_required: true,
            })
          : null,
      ]
    );
  }

  /** The operator makes the client an agent type, which has no first-party profile. */
  async function becomeAgentType(): Promise<void> {
    const { rowCount } = await sql(
      `UPDATE oauth_clients
          SET is_agent = true, max_agent_mode = 'readonly', first_party_profile = NULL,
              first_party_reason = NULL, first_party_policy = NULL
        WHERE client_id = $1`,
      [CLIENT_ID]
    );
    expect(rowCount).toBe(1);
  }

  /**
   * Make the client an agent type that keeps its first-party profile. The
   * database refuses such a row, so its rule is away until the test has
   * finished: the server must not rest on it.
   */
  async function becomeAgentTypeWithProfile(): Promise<void> {
    const flag = () =>
      sql(
        `UPDATE oauth_clients SET is_agent = true, max_agent_mode = 'readonly'
          WHERE client_id = $1 AND first_party_profile IS NOT NULL`,
        [CLIENT_ID]
      );
    await expect(flag()).rejects.toMatchObject({
      code: '23514',
      constraint: PROFILE_RULE,
    });
    const { rows } = await sql(
      'SELECT pg_get_constraintdef(oid) AS rule FROM pg_constraint WHERE conname = $1',
      [PROFILE_RULE]
    );
    await sql(`ALTER TABLE oauth_clients DROP CONSTRAINT ${PROFILE_RULE}`);
    onTestFinished(async () => {
      await becomeAgentType();
      await sql(
        `ALTER TABLE oauth_clients ADD CONSTRAINT ${PROFILE_RULE} ${defined(rows[0]).rule}`
      );
    });
    expect((await flag()).rowCount).toBe(1);
  }

  /**
   * Give the client what lets it through without the consent step, see it let
   * through, and make it an agent type.
   */
  async function becomeAgentTypeUnder(
    profile: FirstPartyProfile | null
  ): Promise<void> {
    if (profile === null) {
      await app.repositories.oauthConsents.upsertGrant(
        realmId,
        userId,
        clientRowId,
        SCOPES
      );
    } else {
      await giveProfile(profile);
    }
    codeIn((await authorize()).location);
    await (profile === null ? becomeAgentType() : becomeAgentTypeWithProfile());
  }

  /**
   * Post `form` as the client, with what an agent type must send and any client
   * may: its assertion, and at the token endpoint a DPoP proof (#1691).
   */
  async function post(
    url: string,
    form: Readonly<Record<string, string>>
  ): Promise<LightMyRequestResponse> {
    const send = async (headers: Readonly<Record<string, string>> = {}) =>
      app.inject({
        method: 'POST',
        url,
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          ...headers,
        },
        payload: new URLSearchParams({
          ...form,
          ...(await clientAssertionFields(key, CLIENT_ID, issuer, {
            typ: CLIENT_AUTHENTICATION_TYP,
            ...(url === AUTHORIZE_CHALLENGE_PATH
              ? { extra: { qauth_end_user_ip: END_USER_IP } }
              : {}),
          })),
        }).toString(),
      });
    return url === TOKEN_PATH
      ? sendWithDpopNonce(
          dpopKey,
          { method: 'POST', url: `${issuer}${url}` },
          send
        )
      : send();
  }

  function expectUnauthorizedClient(response: LightMyRequestResponse): void {
    expect(response.statusCode, response.body).toBe(400);
    expect(response.json()).toMatchObject({ error: 'unauthorized_client' });
  }

  /** The client's authorization request, in the person's browser. */
  async function authorize(
    extra: Readonly<Record<string, string>> = {}
  ): Promise<Asked> {
    const pkce = pkcePair();
    const response = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: STATE,
        ...extra,
      }).toString()}`,
      headers: { cookie },
    });
    expect([302, 303], response.body).toContain(response.statusCode);
    const jar = new CookieJar();
    jar.absorb(cookie.split('; '));
    jar.absorb(response.headers['set-cookie']);
    return {
      location: String(response.headers['location']),
      jar,
      verifier: pkce.verifier,
    };
  }

  /** The step of the ceremony page at `location`. */
  async function stepAt({
    location,
    jar,
  }: Pick<Asked, 'location' | 'jar'>): Promise<ShownStep> {
    const { pathname } = new URL(location, issuer);
    expect(pathname.startsWith(CEREMONY_PAGE_PREFIX), location).toBe(true);
    const interactionId = pathname.slice(CEREMONY_PAGE_PREFIX.length);
    const { step, params } = await readInteractionStep(app, interactionId);
    return { jar, interactionId, step, params: params[step] ?? {} };
  }

  /** The step at `location`, which is the consent step and names the client an agent. */
  async function agentConsentAt(
    at: Pick<Asked, 'location' | 'jar'>
  ): Promise<ShownStep> {
    const shown = await stepAt(at);
    expect(shown.step).toBe(CONSENT);
    expect(shown.params).toHaveProperty('agent');
    return shown;
  }

  /** The person answers the step; where the browser goes. */
  async function answer(
    { jar, interactionId, step }: ShownStep,
    fields: Readonly<Record<string, string | boolean>>
  ): Promise<string> {
    const answered = await answerInteractionStep(
      app,
      { jar, interactionId },
      { type: step, ...fields }
    );
    expect(answered.statusCode, answered.body).toBe(200);
    const result = answered.json<InteractionAnswerResult>();
    if (result.result !== 'redirect')
      throw new Error(`the answer goes on at ${result.interaction.step}`);
    return result.location;
  }

  /** What the client's redirect URI is called with at `location`. */
  function returnedAt(location: string): Record<string, string> {
    const url = new URL(location, issuer);
    expect(`${url.origin}${url.pathname}`).toBe(REDIRECT_URI);
    return Object.fromEntries(url.searchParams);
  }

  /** The code the client's redirect URI is called with at `location`. */
  function codeIn(location: string): string {
    return defined(returnedAt(location)['code']);
  }

  async function tokensOf(
    form: Readonly<Record<string, string>>
  ): Promise<Tokens> {
    const response = await post(TOKEN_PATH, form);
    expect(response.statusCode, response.body).toBe(200);
    return response.json<Tokens>();
  }

  const redeem = (code: string, verifier: string) =>
    tokensOf({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: verifier,
    });

  const treeOf = (tokens: Tokens): unknown =>
    decodeJwtClaims(tokens.access_token)['tree_id'];

  /** How many codes and interactions there are. */
  async function started(): Promise<{ codes: number; interactions: number }> {
    const { rows } = await sql(
      'SELECT count(*)::int AS codes FROM authorization_codes'
    );
    return {
      codes: defined(rows[0]).codes,
      interactions: await app.redis.zcard('interaction-expiry'),
    };
  }

  describe('at the authorization endpoint', () => {
    it.each(WAIVERS)(
      'shows it the consent step each time, and starts a tree only once the person allows, with $waiver',
      async ({ profile }) => {
        await becomeAgentTypeUnder(profile);
        const roots: string[] = [];

        for (let time = 1; time <= 2; time++) {
          const { codes } = await started();
          const asked = await authorize();
          const consent = await agentConsentAt(asked);
          expect((await started()).codes).toBe(codes);
          expect(await ledgerKinds(app)).toEqual(roots);

          const code = codeIn(await answer(consent, ALLOW));
          expect(treeOf(await redeem(code, asked.verifier))).toEqual(
            expect.any(String)
          );
          roots.push('root');
          expect(await ledgerKinds(app)).toEqual(roots);
        }
      }
    );

    // openid-connect-core-1_0@live §3.1.2.1, §3.1.2.6.
    it.each(WAIVERS)(
      'answers its prompt=none with consent_required and starts nothing, with $waiver',
      async ({ profile }) => {
        await becomeAgentTypeUnder(profile);
        const before = await started();

        const { location } = await authorize({ prompt: 'none' });

        const returned = returnedAt(location);
        expect(returned).toMatchObject({
          error: 'consent_required',
          state: STATE,
        });
        expect(returned).not.toHaveProperty('code');
        expect(await started()).toEqual(before);
        expect(await ledgerKinds(app)).toEqual([]);
      }
    );

    it('leaves nothing in the ledger when the person denies', async () => {
      await becomeAgentType();

      const consent = await agentConsentAt(await authorize());
      const returned = returnedAt(await answer(consent, { decision: 'deny' }));

      expect(returned).toMatchObject({ error: 'access_denied', state: STATE });
      expect((await started()).codes).toBe(0);
      expect(await ledgerKinds(app)).toEqual([]);
    });
  });

  describe('when the client becomes one on the way', () => {
    it('shows a new consent step to one that did at its old step, which gives no code', async () => {
      const asked = await authorize();
      const old = await stepAt(asked);
      expect(old.step).toBe(CONSENT);
      expect(old.params).not.toHaveProperty('agent');
      await becomeAgentType();

      const location = await answer(old, ALLOW);

      const consent = await agentConsentAt({ location, jar: asked.jar });
      expect(consent.interactionId).not.toBe(old.interactionId);
      expect((await started()).codes).toBe(0);
      expect(await ledgerKinds(app)).toEqual([]);

      const code = codeIn(await answer(consent, ALLOW));
      expect(treeOf(await redeem(code, asked.verifier))).toEqual(
        expect.any(String)
      );
      expect(await ledgerKinds(app)).toEqual(['root']);
    });

    it('starts no tree for one that did after its code was issued, and none at a refresh', async () => {
      const asked = await authorize();
      const code = codeIn(await answer(await stepAt(asked), ALLOW));
      await becomeAgentType();

      const tokens = await redeem(code, asked.verifier);
      expect(treeOf(tokens)).toBeUndefined();
      expect(treeOf(await tokensOf(refreshForm(tokens)))).toBeUndefined();
      expect(await ledgerKinds(app)).toEqual([]);
    });
  });

  describe('at the authorization challenge endpoint', () => {
    /** Round 0 of a sign-in of the person, with `extra`. */
    async function startSignIn(extra: Readonly<Record<string, string>> = {}) {
      const pkce = pkcePair();
      const response = await post(AUTHORIZE_CHALLENGE_PATH, {
        response_type: 'code',
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        interaction_types_supported: PASSWORD,
        login_hint: OWNER_EMAIL,
        ...extra,
      });
      return { response, verifier: pkce.verifier };
    }

    const WITH_PASSWORD = {
      qauth_interaction_type: PASSWORD,
      password: E2E_PASSWORD,
    };

    /** The sign-in in one round, and its code. */
    async function signIn(): Promise<{ code: string; verifier: string }> {
      const { response, verifier } = await startSignIn(WITH_PASSWORD);
      expect(response.statusCode, response.body).toBe(200);
      const { authorization_code: code } = response.json<{
        authorization_code: string;
      }>();
      return { code, verifier };
    }

    it('gives it no code, even with a first-party profile on its row', async () => {
      await giveProfile('native_backend');
      await signIn();
      await becomeAgentTypeWithProfile();

      const { response } = await startSignIn(WITH_PASSWORD);

      expectUnauthorizedClient(response);
      expect((await started()).codes).toBe(1);
      expect(await ledgerKinds(app)).toEqual([]);
    });

    it('gives one that became one between two rounds no code, and no tree for the code it had', async () => {
      await giveProfile('native_backend');
      const before = await signIn();
      const { response: asked } = await startSignIn();
      expect(asked.statusCode, asked.body).toBe(403);
      const { auth_session: authSession } = asked.json<{
        auth_session: string;
      }>();
      await becomeAgentType();

      expectUnauthorizedClient(
        await post(AUTHORIZE_CHALLENGE_PATH, {
          auth_session: authSession,
          ...WITH_PASSWORD,
        })
      );
      expect((await started()).codes).toBe(1);

      const tokens = await tokensOf({
        grant_type: 'authorization_code',
        code: before.code,
        code_verifier: before.verifier,
      });
      expect(treeOf(tokens)).toBeUndefined();
      expect(await ledgerKinds(app)).toEqual([]);
    });
  });

  describe('by the device grant', () => {
    const startDevice = () =>
      post('/oauth/device_authorization', { scope: SCOPES.join(' ') });

    /** The person opens the device's link, confirms the device and allows the client. */
    async function approveDevice(link: string): Promise<void> {
      const { pathname, search } = new URL(link);
      const opened = await app.inject({
        method: 'GET',
        url: `${pathname}${search}`,
        headers: { cookie },
      });
      const jar = new CookieJar();
      jar.absorb(cookie.split('; '));
      jar.absorb(opened.headers['set-cookie']);
      const confirm = await stepAt({
        location: String(opened.headers['location']),
        jar,
      });
      expect(confirm.step).toBe(DEVICE_CONFIRM);
      const consent = await stepAt({
        location: await answer(confirm, { decision: 'confirm' }),
        jar,
      });
      expect(consent.step).toBe(CONSENT);
      const end = new URL(await answer(consent, ALLOW), issuer);
      expect(end.searchParams.get('result')).toBe('approved');
    }

    it('gives it no device code', async () => {
      expect((await startDevice()).statusCode).toBe(200);
      await becomeAgentType();

      expectUnauthorizedClient(await startDevice());
    });

    it.each([
      { when: 'before the person approves the device', first: true },
      { when: 'once the person has approved the device', first: false },
    ])(
      'gives nothing to one that became one $when, and an agent without a mode no tree',
      async ({ first }) => {
        const response = await startDevice();
        expect(response.statusCode, response.body).toBe(200);
        const device = response.json<{
          device_code: string;
          verification_uri_complete: string;
        }>();
        const form = {
          grant_type: DEVICE_CODE,
          device_code: device.device_code,
        };

        if (first) await becomeAgentType();
        await approveDevice(device.verification_uri_complete);
        if (!first) await becomeAgentType();

        expectUnauthorizedClient(await post(TOKEN_PATH, form));
        expect(await ledgerKinds(app)).toEqual([]);

        // The approval is good: an agent client without a mode redeems it.
        await sql(
          'UPDATE oauth_clients SET max_agent_mode = NULL WHERE client_id = $1',
          [CLIENT_ID]
        );
        expect(treeOf(await tokensOf(form))).toBeUndefined();
        expect(await ledgerKinds(app)).toEqual([]);
      }
    );
  });
});
