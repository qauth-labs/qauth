import {
  sealUpstreamOidcConfig,
  type UpstreamOidcConfigInput,
} from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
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
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import {
  type ChallengeAnswer,
  FirstPartyBackend,
} from '../testing/first-party-client';
import { leavePageTarget } from '../testing/leave-page';
import { SESSION_COOKIE } from '../testing/session-cookie-value';

/**
 * THE SIGN-IN METHODS OF A REALM, PASSKEY-FIRST AND THE STEP-UP WINDOW (#1504;
 * ADR-020 §2 B, ADR-017 Decision 4), against a real Postgres and Redis, on the
 * hosted pages and at the authorization challenge endpoint (FiPA):
 *
 * - With `password` not allowed, neither transport offers it, and a correct
 *   password is refused.
 * - A method turned off during a live transaction is refused on its next
 *   round.
 * - `passkeyFirst` off starts at the identifier step; on, at a passkey.
 * - A sign-in older than the realm's step-up window does not satisfy a
 *   step-up, and a fresher one does.
 * - A known and an unknown address get the same first answers, under every
 *   combination of methods.
 *
 * The policy is written on the realm row, as another node's save would leave
 * it: nothing in this process is told. How an admin saves it, and that the
 * operator realm keeps its passkeys, is `sign-in-policy.integration.test.ts`'s
 * and the policy store's.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const CLIENT_ID = 'realm-methods-app';
const NATIVE_ID = 'realm-methods-backend';
const REDIRECT_URI = 'https://client.example.com/callback';
const DANGEROUS_SCOPE = 'write:notes';
const SCOPES = ['openid', 'email', DANGEROUS_SCOPE];
const KNOWN = 'known@example.test';
const UNKNOWN = 'unknown@example.test';
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const PASSWORD_RESET = stepUrn('password_reset');
const WEBAUTHN_GET = stepUrn('webauthn_get');
const WEBAUTHN_CREATE = stepUrn('webauthn_create');
const UPSTREAM = stepUrn('upstream');
/** The realm's one upstream provider: listed on the pages, never called here. */
const PROVIDER = 'oidc_corp';
const PROVIDER_CONFIG: UpstreamOidcConfigInput = {
  issuer: 'https://idp.example.com',
  clientId: 'qauth-corp',
  clientAuthentication: {
    method: 'client_secret_basic',
    clientSecret: 'an-upstream-client-secret-of-some-length-0042',
  },
};
const SIGN_IN_FAILED = 'urn:qauth:event:user.sign_in_failed:v1-rc.0';
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony page sends it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const IP = '203.0.113.10';
const MINUTE = 60_000;

const METHODS = ['password', 'passkey', 'wallet', 'upstream'] as const;
type Method = (typeof METHODS)[number];

/** Every set of methods a realm may allow: the fifteen that hold one or more. */
const COMBINATIONS: readonly (readonly Method[])[] = Array.from(
  { length: 15 },
  (_, index) => METHODS.filter((_method, bit) => ((index + 1) >> bit) & 1)
);

/** The members of `signIn` a test sets. */
interface SignInPolicyPatch {
  readonly methods?: readonly Method[];
  readonly passkeyFirst?: boolean;
  readonly stepUp?: { readonly freshSignInSeconds: number };
}

/** The step view the ceremony page reads. */
interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly alternatives: readonly string[];
  readonly [member: string]: unknown;
}

/** A sign-in in progress on the hosted pages: its browser and its interaction. */
interface HostedSignIn {
  readonly jar: CookieJar;
  readonly id: string;
}

/**
 * `value` without what is new in every answer, whoever asks: the CSRF value,
 * the handle, the passkey challenge, the expiry and the trace id.
 */
function sameEveryTime<T>(value: T): T {
  return JSON.parse(
    JSON.stringify(value, (name, member: unknown) =>
      [
        'csrf',
        'auth_session',
        'challenge',
        'expiresAt',
        'expires_at',
        'trace_id',
      ].includes(name)
        ? '(new)'
        : member
    )
  ) as T;
}

describe('the sign-in methods, passkey-first and the step-up window of a realm (#1504, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  let userId = '';
  let clientRowId = '';
  let nativeKey: ClientAssertionKey;
  let backend: FirstPartyBackend;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    nativeKey = await clientAssertionKey('realm-methods-key');
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      WEBAUTHN_ENABLED: 'true',
      FIRST_PARTY_LOGIN_ENABLED: 'true',
      // Every test calls from one address, and one compares each combination.
      AUTHORIZE_RATE_LIMIT: '10000',
      AUTHORIZE_RATE_LIMIT_LENIENT: '10000',
      TOKEN_RATE_LIMIT: '10000',
      TOKEN_RATE_LIMIT_LENIENT: '10000',
    });
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
    delete process.env['AUTHORIZE_RATE_LIMIT'];
    delete process.env['AUTHORIZE_RATE_LIMIT_LENIENT'];
    delete process.env['TOKEN_RATE_LIMIT'];
    delete process.env['TOKEN_RATE_LIMIT_LENIENT'];
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    const app = booted.app;
    await resetE2eState(app);
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    realmId = realm.id;
    const client = {
      realmId,
      clientSecretHash: 'unused',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code' as const, 'refresh_token' as const],
      enabled: true,
      requirePkce: true,
      // Seeded clients: their redirect URI receives authorization errors.
      provisionedByOperator: true,
    };
    clientRowId = (
      await app.repositories.oauthClients.create({
        ...client,
        clientId: CLIENT_ID,
        name: 'Realm methods app',
        tokenEndpointAuthMethod: 'none',
      })
    ).id;
    await app.repositories.oauthClients.create({
      ...client,
      clientId: NATIVE_ID,
      name: 'Realm methods backend',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(nativeKey),
    });
    // The operator flags the backend, as the seed manifest does.
    await app.dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'native_backend', first_party_reason = 'The methods app.',
              first_party_policy = '{"flows":["login","reset"],"email_code_after_password":false,"pkce_required":true}'
        WHERE client_id = $1`,
      [NATIVE_ID]
    );
    backend = new FirstPartyBackend({
      app,
      clientId: NATIVE_ID,
      key: nativeKey,
      audience: realm.issuer,
      peer: IP,
    });
    await app.repositories.realmUpstreamProviders.create({
      realmId,
      type: PROVIDER,
      displayName: 'Corp',
      displayOrder: 0,
      hidden: false,
      enabled: true,
      marksVerified: true,
      config: await sealUpstreamOidcConfig(
        app.signer,
        { realmId, providerId: PROVIDER, caller: 'api' },
        PROVIDER_CONFIG
      ),
    });
    userId = await registerPasswordAccount(app, KNOWN);
    await app.repositories.oauthConsents.upsertGrant(
      realmId,
      userId,
      clientRowId,
      SCOPES
    );
  }, 120_000);

  // ── Helpers ──────────────────────────────────────────────────────────────

  /** Save members of the realm's `signIn` policy on its row, as another node would. */
  async function setSignIn(signIn: SignInPolicyPatch): Promise<void> {
    const { rowCount } = await server().dbPool.query(
      `UPDATE realms
          SET policies = jsonb_set(
                policies, '{signIn}', coalesce(policies->'signIn', '{}'::jsonb) || $2::jsonb)
        WHERE id = $1 AND policies_version > 0`,
      [realmId, JSON.stringify(signIn)]
    );
    expect(rowCount).toBe(1);
  }

  /** `/oauth/authorize` from the browser holding `jar`. */
  async function authorize(
    jar: CookieJar,
    extra: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const response = await server().inject({
      method: 'GET',
      remoteAddress: IP,
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: 'openid email',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        state: 'realm-methods-state',
        ...extra,
      }).toString()}`,
      headers:
        jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** A new sign-in on the hosted pages. */
  async function hosted(
    extra: Record<string, string> = {}
  ): Promise<HostedSignIn> {
    const jar = new CookieJar();
    const response = await authorize(jar, extra);
    expect([302, 303], response.body).toContain(response.statusCode);
    const location = String(response.headers['location']);
    const path = location.startsWith(`${ORIGIN}/`)
      ? location.slice(ORIGIN.length)
      : location;
    expect(path.startsWith(CEREMONY_PAGE_PREFIX), path).toBe(true);
    return { jar, id: path.slice(CEREMONY_PAGE_PREFIX.length) };
  }

  /** The step read, as the ceremony app's server makes it. */
  async function read({ id }: HostedSignIn): Promise<StepView> {
    const response = await server().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json();
  }

  /** Answer with a form post from the ceremony page. */
  async function answer(
    signIn: HostedSignIn,
    type: string,
    fields: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(signIn);
    const response = await server().inject({
      method: 'POST',
      remoteAddress: IP,
      url: `${INTERACTION_API_PREFIX}/${signIn.id}/answer`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: signIn.jar.header() ?? '' },
      payload: new URLSearchParams({ type, csrf, ...fields }).toString(),
    });
    signIn.jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** A new sign-in on the hosted pages that has named `KNOWN`: at the password step. */
  async function atPasswordStep(): Promise<HostedSignIn> {
    const signIn = await hosted();
    const named = await answer(signIn, IDENTIFIER, { login_hint: KNOWN });
    expect(named.statusCode, named.body).toBe(303);
    expect((await read(signIn)).step).toBe(PASSWORD);
    return signIn;
  }

  /** A sign-in session of the first-party backend, for an app that shows a password. */
  const native = () =>
    backend.session({ endUserIp: '198.51.100.23', listing: [PASSWORD] });

  const offeredBy = ({ step, alternatives }: StepView): string[] => [
    step,
    ...alternatives,
  ];

  async function count(sql: string, params: unknown[] = []): Promise<number> {
    const { rows } = await server().dbPool.query<{ count: string }>(
      sql,
      params
    );
    return Number(rows[0]?.count ?? 0);
  }

  /** Why each refused step was refused, as its event records it. */
  async function refusalReasons(): Promise<string[]> {
    const { rows } = await server().dbPool.query<{ reason: string }>(
      `SELECT data->>'reason' AS reason FROM events WHERE type = $1 ORDER BY seq`,
      [SIGN_IN_FAILED]
    );
    return rows.map(({ reason }) => reason);
  }

  /** Nobody signed in: no code, no session, no cookie. */
  async function expectNobodySignedIn(jar?: CookieJar): Promise<void> {
    expect(
      await count('SELECT count(*) AS count FROM authorization_codes')
    ).toBe(0);
    expect(await count('SELECT count(*) AS count FROM sessions')).toBe(0);
    if (jar !== undefined) expect(jar.get(SESSION_COOKIE)).toBeUndefined();
  }

  /** An answer of the challenge endpoint that gives no code and names no password step. */
  function expectNoPassword({ status, body }: ChallengeAnswer): void {
    expect(status, JSON.stringify(body)).not.toBe(200);
    expect(body).not.toHaveProperty('authorization_code');
    const named = JSON.stringify(body);
    expect(named).not.toContain(PASSWORD);
    expect(named).not.toContain(PASSWORD_RESET);
  }

  // ── The methods ──────────────────────────────────────────────────────────

  it('offers no password where the realm allows none, and refuses a correct one, on both transports', async () => {
    await setSignIn({ methods: ['passkey', 'wallet', 'upstream'] });

    const requests: Record<string, string>[] = [{}, { login_hint: KNOWN }];
    for (const extra of requests) {
      const signIn = await hosted(extra);
      const first = await read(signIn);
      expect(first.step).toBe(WEBAUTHN_GET);
      expect(offeredBy(first)).not.toContain(PASSWORD);
      expect(offeredBy(first)).not.toContain(PASSWORD_RESET);
      expect(offeredBy(first)).not.toContain(IDENTIFIER);

      await answer(signIn, PASSWORD, {
        login_hint: KNOWN,
        password: E2E_PASSWORD,
      });
      expect(offeredBy(await read(signIn))).not.toContain(PASSWORD);
      await expectNobodySignedIn(signIn.jar);
    }

    expectNoPassword(await native().start({ login_hint: KNOWN }));
    // The whole sign-in in one call, which signs in while passwords are allowed.
    const eager = {
      login_hint: KNOWN,
      qauth_interaction_type: PASSWORD,
      password: E2E_PASSWORD,
    };
    expectNoPassword(await native().start(eager));
    await expectNobodySignedIn();

    await setSignIn({ methods: ['password', 'passkey'] });
    expect((await native().start(eager)).status).toBe(200);
  });

  it('refuses a password on the round after it was turned off, on both transports', async () => {
    const signIn = await atPasswordStep();
    const app = native();
    const asked = await app.start({ login_hint: KNOWN });
    expect(asked.body).toMatchObject({
      error: 'insufficient_authorization',
      interaction_type_required: PASSWORD,
    });

    await setSignIn({ methods: ['passkey'] });

    await answer(signIn, PASSWORD, { password: E2E_PASSWORD });
    const next = await read(signIn);
    expect(next.step).toBe(WEBAUTHN_GET);
    expect(offeredBy(next)).not.toContain(PASSWORD);
    expectNoPassword(await app.answer(PASSWORD, { password: E2E_PASSWORD }));
    await expectNobodySignedIn(signIn.jar);
    // Refused for its method, on each transport: neither was checked.
    expect(await refusalReasons()).toEqual([
      'method_not_allowed',
      'method_not_allowed',
    ]);

    // Allowed again, a new sign-in takes it, and goes on to the passkey offer.
    await setSignIn({ methods: ['password', 'passkey'] });
    const retried = await atPasswordStep();
    const done = await answer(retried, PASSWORD, { password: E2E_PASSWORD });
    expect(done.statusCode, done.body).toBe(303);
    expect((await read(retried)).step).toBe(WEBAUTHN_CREATE);
  });

  // ── Passkey-first ────────────────────────────────────────────────────────

  it('starts at the identifier step with passkey-first off, and at a passkey by default', async () => {
    const byDefault = await read(await hosted());
    expect(byDefault.step).toBe(WEBAUTHN_GET);
    expect(byDefault.alternatives).toEqual(
      expect.arrayContaining([PASSWORD, IDENTIFIER])
    );

    await setSignIn({ passkeyFirst: false });
    const signIn = await hosted();
    const first = await read(signIn);
    expect(first.step).toBe(IDENTIFIER);
    // The passkey stays one choice away.
    expect(first.alternatives).toContain(WEBAUTHN_GET);
    expect(first.alternatives).not.toContain(PASSWORD);

    const named = await answer(signIn, IDENTIFIER, { login_hint: KNOWN });
    expect(named.statusCode, named.body).toBe(303);
    expect((await read(signIn)).step).toBe(PASSWORD);
  });

  // ── The step-up window ───────────────────────────────────────────────────

  it.each([
    // The default, two minutes, would refuse the first and accept the last.
    { seconds: 600, fresh: 9 * MINUTE, stale: 11 * MINUTE },
    { seconds: 60, fresh: 30_000, stale: 90_000 },
  ])(
    'counts a sign-in as fresh for a step-up for the realm’s $seconds seconds',
    async ({ seconds, fresh, stale }) => {
      await setSignIn({ stepUp: { freshSignInSeconds: seconds } });
      const signedInAt = Date.now();
      const jar = await signInWithPassword(server(), KNOWN);
      const errorAt = async (age: number) => {
        vi.setSystemTime(signedInAt + age);
        const response = await authorize(jar, {
          scope: `openid ${DANGEROUS_SCOPE}`,
          prompt: 'none',
        });
        const callback = new URL(String(response.headers['location']));
        expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT_URI);
        return callback.searchParams.get('error');
      };

      // The consent is stored: a fresh sign-in gets its code, with no page.
      expect(await errorAt(fresh)).toBeNull();
      expect(await errorAt(stale)).toBe('login_required');
    }
  );

  it('asks for a sign-in again past the window, and goes on once the person signed in', async () => {
    await setSignIn({ stepUp: { freshSignInSeconds: 60 } });
    const jar = await signInWithPassword(server(), KNOWN);
    vi.setSystemTime(Date.now() + 90_000);

    const stepped = await authorize(jar, {
      scope: `openid ${DANGEROUS_SCOPE}`,
    });
    const location = String(stepped.headers['location']);
    const id = location.slice(
      location.indexOf(CEREMONY_PAGE_PREFIX) + CEREMONY_PAGE_PREFIX.length
    );
    const signIn = { jar, id };
    await answer(signIn, IDENTIFIER, { login_hint: KNOWN });
    const done = await answer(signIn, PASSWORD, { password: E2E_PASSWORD });
    expect(done.statusCode, done.body).toBeLessThan(400);
    // A server with passkeys on may offer one again: an empty answer declines it.
    const finished =
      done.statusCode === 303
        ? await answer(signIn, WEBAUTHN_CREATE, {})
        : done;
    expect(new URL(leavePageTarget(finished)).searchParams.get('code')).toMatch(
      /.+/
    );
  });

  // ── No account is told apart ─────────────────────────────────────────────

  it('answers a known and an unknown address alike, under every combination of methods', async () => {
    expect(COMBINATIONS).toHaveLength(15);
    /** What the page would read, whether the sign-in goes on or has nowhere to go. */
    const seen = async ({ id }: HostedSignIn) => {
      const response = await server().inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${id}`,
      });
      return {
        status: response.statusCode,
        body: response.json<Partial<StepView>>(),
      };
    };

    for (const methods of COMBINATIONS) {
      for (const passkeyFirst of [true, false]) {
        const label = `${methods.join('+')}, passkey-first ${passkeyFirst}`;
        await setSignIn({ methods, passkeyFirst });

        /** The first answers `address` gets: named in the request, at the identifier step, in an app. */
        const answersTo = async (address: string) => {
          const [hinted, signIn, challenged] = await Promise.all([
            hosted({ login_hint: address }),
            hosted(),
            native().start({ login_hint: address }),
          ]);
          const pages = [await seen(hinted), await seen(signIn)];
          const first = pages[1]?.body;
          if (
            [first?.step, ...(first?.alternatives ?? [])].includes(IDENTIFIER)
          ) {
            const { statusCode } = await answer(signIn, IDENTIFIER, {
              login_hint: address,
            });
            pages.push({ ...(await seen(signIn)), status: statusCode });
          }
          return sameEveryTime({
            pages,
            app: { status: challenged.status, body: challenged.body },
          });
        };

        const [known, unknown] = await Promise.all([
          answersTo(KNOWN),
          answersTo(UNKNOWN),
        ]);
        expect(unknown, label).toEqual(known);
        // Each sign-in started at a step the page can show, not at an error both addresses get.
        expect([known.pages[0]?.status, known.pages[1]?.status], label).toEqual(
          [200, 200]
        );
        // A method is named exactly while the realm allows it; it has one upstream provider.
        const wire = JSON.stringify(known);
        expect(wire.includes(PASSWORD), label).toBe(
          methods.includes('password')
        );
        expect(wire.includes(WEBAUTHN_GET), label).toBe(
          methods.includes('passkey')
        );
        expect(wire.includes(UPSTREAM), label).toBe(
          methods.includes('upstream')
        );
      }
    }
  }, 300_000);
});
