import { createHmac, randomBytes } from 'node:crypto';

import {
  ACCOUNT_API_AUDIENCE,
  ACCOUNT_API_PREFIX,
  SECURITY_LOG_KINDS,
} from '@qauth-labs/shared-account-contract';
import {
  ACCOUNT_STATUS_PATH,
  CEREMONY_PAGE_PREFIX,
  ceremonyPagePath,
  INTERACTION_API_PREFIX,
  stepUrn,
  WALLET_LINK_START_PATH,
  WALLET_RETURN_PATH,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import { signTestAccessToken } from '../testing/access-tokens';
import {
  advanceWallet,
  answerInteractionStep,
  answerLinkConfirmation,
  answerPasswordSignIn,
  backdateWalletPresentationSignal,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  cancelInteractionStep,
  confirmWalletLink,
  CookieJar,
  decodeHtmlEntities,
  decodeJwtClaims,
  E2E_PASSWORD,
  type E2eInfrastructure,
  followAndLink,
  followRedirect,
  generateJwtPem,
  interactionIdOf,
  linkWalletToNewAccount,
  makeLegacyCrossDeviceLinkFlow,
  type PemKeyPair,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  REQUIRED_TEST_ENVIRONMENT,
  resetE2eState,
  signedInSession,
  signInWithPassword,
  startE2eInfrastructure,
  type StartedWalletLogin,
  startWalletLink,
  startWalletLogin,
  WALLET_LINK_CONFIRM_TITLE,
  withoutNonces,
} from '../testing/e2e-harness';
import {
  createMockIssuer,
  createMockWallet,
  DEFAULT_VCT,
  type HeldCredential,
  issuerJwksConfig,
  type MockCredentialIssuer,
  type MockWallet,
  parseOid4vpRequest,
  parseOid4vpResponseAck,
} from '../testing/mock-wallet';
import { WALLET_RETURN_CODE_TTL_MS } from './constants';

/**
 * WALLET FEDERATION, END TO END (issue #240, ADR-004 / ADR-009 / ADR-010).
 *
 * The whole T4 stack against a real Postgres, a real Redis and a mock wallet
 * that speaks OID4VP 1.0 over the wire: an unsigned authorization request under
 * the `oid4vp-1.0-base` profile with a `redirect_uri` Client Identifier Prefix,
 * a DCQL query, a `vp_token` keyed by DCQL Credential Query id, and an
 * unencrypted `direct_post` form response.
 *
 * ## Why this suite exists at all
 *
 * Every sibling issue in T4 is unit-tested inside its own library, and each of
 * those suites necessarily stubs its neighbours. The properties that matter to a
 * deployment are the ones that only exist ACROSS the seams:
 *
 * - wallet sign-in never creates an account: a valid credential on an
 *   identifier nobody has is refused exactly as on a taken one, and writes
 *   nothing (ADR-009 §1, amended 2026-10-19; ANT-2026-NCX3VXDP). A wallet
 *   reaches an account by being linked from a signed-in session (#238); the
 *   linked credential keys on the account's identifier, never on a wallet key
 *   (ADR-009 Finding 1), and its claims land as `user_attributes` at its first
 *   sign-in;
 * - a linked wallet credential and the account's password credential mint tokens
 *   with the IDENTICAL `sub` (#238);
 * - an untrusted issuer is refused before any account is touched, with a refusal
 *   byte-identical to every other (#236);
 * - `acr` reaches the ID token on the wallet path (#237) and NEVER on the
 *   password path — the invariant most likely to break silently;
 * - a deployment with no `VerifierProfile` serves no wallet flow at all
 *   (#296 Q1, LOCKED);
 * - a flow started for a wallet on THIS device completes only on the return
 *   leg, in the browser that started it, and a cross-device flow completes by
 *   polling exactly as before (#405, OID4VP 1.0 §8.2 / §14.2, HAIP 1.0 §5.1) —
 *   the Response Code is minted by the response endpoint, spent by the return
 *   route and matched against the browser's binder cookie, three seams no
 *   unit test holds at once.
 *
 * ## The browser
 *
 * Both flows are steps of an interaction (#620): the suite answers them
 * through the Interaction API in the ceremony app's place, with the requests
 * its pages and its script (`apps/ceremony-app/src/enhance/wallet.js`) make,
 * and the return leg is the auth server's own page. The pages themselves are
 * checked in a browser by the ceremony app's `ui-checks`.
 *
 * ## The wallet is not the code under test
 *
 * `src/testing/mock-wallet.ts` is built on `@qauth-labs/core-crypto` and `jose`
 * and imports nothing from the verifier. Its presentations are validated by the
 * shipping #234 validator inside the running server, so an encoding divergence
 * fails here rather than being absorbed by a shared helper. See that module for
 * why it does not reuse `libs/server/federation/testing/sd-jwt-vc.fixture.ts`.
 *
 * ## Docker
 *
 * Locally the suite skips when no daemon is reachable; on CI it FAILS
 * (`requireDockerOrSkip`), because a silent skip here is indistinguishable from
 * a pass while asserting nothing.
 */

/** The realm's public origin. */
const ISSUER = new URL(REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER'] as string)
  .origin;

/** The realm every deployment in this suite uses. `OID4VP_*` maps key on it. */
const REALM = 'master';

/** The issuer a realm trusts, and the one it does not. */
const TRUSTED_ISSUER = 'https://issuer.example.com';
const UNTRUSTED_ISSUER = 'https://rogue-issuer.example.net';

/** The OAuth client the E2E exchanges an authorization code with. */
const CLIENT_ID = 'e2e-wallet-client';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email', 'profile'];
/** The same client, as a wallet sign-in's authorization request names it. */
const CLIENT = {
  clientId: CLIENT_ID,
  redirectUri: REDIRECT_URI,
  scopes: SCOPES,
};

/** The steps an interaction with a wallet stands at (#620). */
const WALLET = stepUrn('wallet');
const WALLET_LINK = stepUrn('wallet_link');
const WALLET_RESULT = stepUrn('wallet_result');

/** Selectively disclosable claims the mock credential carries. */
const CREDENTIAL_CLAIMS = {
  given_name: 'Alice',
  family_name: 'Doe',
  email: 'alice@example.com',
  // Disclosed, so the wallet email row is written verified (ANT-2026-BGP7XCR2):
  // an absent flag no longer counts.
  email_verified: true,
} as const;

/** The claim set `asserted-lookup` derives its entitlement binding from. */
const BINDING_CLAIMS = 'given_name,family_name';

describe('wallet federation E2E (oid4vp-1.0-base, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  /** Environment for a deployment that CAN serve wallet flows. */
  function walletEnabledEnv(
    overrides: Record<string, string> = {}
  ): Record<string, string> {
    if (infra === undefined || jwt === undefined)
      throw new Error('infrastructure not started');
    return {
      ...baseEnvironment(infra, jwt),
      WALLET_FEDERATION_ENABLED: 'true',
      OID4VP_VERIFIER_PROFILE: 'oid4vp-1.0-base',
      OID4VP_REQUESTED_VCT: DEFAULT_VCT,
      OID4VP_SUBJECT_RESOLUTION: 'asserted-lookup',
      OID4VP_SUBJECT_BINDING_CLAIMS: BINDING_CLAIMS,
      ...overrides,
    };
  }

  // ---------------------------------------------------------------- helpers

  /** Seed the realm and a public PKCE client, returning their ids. */
  async function seedClient(
    app: FastifyInstance
  ): Promise<{ realmId: string; clientId: string }> {
    const realm =
      (await app.repositories.realms.findByName(REALM)) ??
      (await app.repositories.realms.create({ name: REALM, enabled: true }));

    const client = await app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      // A PUBLIC client (`none`) with mandatory PKCE — the posture OAuth 2.1
      // prescribes for a browser client, and the one that needs no secret here.
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'E2E wallet client',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      enabled: true,
      requirePkce: true,
    });

    return { realmId: realm.id, clientId: client.id };
  }

  /**
   * Give `wallet`'s credential an account the only way QAuth allows since
   * ADR-009 §1's 2026-10-19 amendment: register `email` with a password, sign
   * in, and link the wallet from that session (#238).
   *
   * @returns the account's `users.id`.
   */
  async function linkedAccount(
    app: FastifyInstance,
    wallet: MockWallet,
    email: string
  ): Promise<string> {
    const { userId } = await linkWalletToNewAccount(
      app,
      email,
      async (invocationUri) =>
        (await wallet.buildResponse(invocationUri)).formBody
    );
    return userId;
  }

  /**
   * The `sessions` rows of `userId`, oldest first (#488): what the sign-ins of
   * that account stored through the session service.
   */
  async function sessionRowsOf(
    app: FastifyInstance,
    userId: string
  ): Promise<
    { id: string; realm_id: string; assurance_level: string | null }[]
  > {
    const { rows } = await app.dbPool.query<{
      id: string;
      realm_id: string;
      assurance_level: string | null;
    }>(
      'SELECT id, realm_id, assurance_level FROM sessions WHERE user_id = $1 ORDER BY created_at, id',
      [userId]
    );
    return rows;
  }

  /** The `provider_type` of every credential row on `email`, sorted. */
  async function providerTypesOn(
    app: FastifyInstance,
    realmId: string,
    email: string
  ): Promise<string[]> {
    const rows =
      await app.repositories.userCredentials.findAllByRealmAndExternalSub(
        realmId,
        email
      );
    return rows.map((row) => row.providerType).sort();
  }

  /** The cookie NAMES a reply set, sorted — values differ per flow, names must not. */
  function setCookieNames(headers: Record<string, unknown>): string[] {
    const setCookie = headers['set-cookie'];
    const all = Array.isArray(setCookie)
      ? (setCookie as string[])
      : typeof setCookie === 'string'
        ? [setCookie]
        : [];
    return all.map((header) => header.slice(0, header.indexOf('='))).sort();
  }

  /** A started wallet sign-in — the harness's shape, named for the reader. */
  type StartedFlow = StartedWalletLogin;

  /**
   * POST a wallet response to the `direct_post` endpoint.
   *
   * @returns the status code AND the parsed JSON body: since #405 the body
   * is the wallet's next instruction — `{}` to stop, `{ redirect_uri }` to
   * bring the user agent back (OID4VP 1.0 §8.2) — so a suite has to read it.
   */
  async function postWalletResponse(
    app: FastifyInstance,
    formBody: Record<string, string>
  ): Promise<{ statusCode: number; body: unknown }> {
    const response = await app.inject({
      method: 'POST',
      url: '/oid4vp/response',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams(formBody).toString(),
    });
    return {
      statusCode: response.statusCode,
      body: JSON.parse(response.body) as unknown,
    };
  }

  /**
   * The session cookie's name — `SESSION_COOKIE_NAME` in
   * `helpers/session-cookie.ts`, which reads `env` at load and so cannot be
   * imported by a file that boots deployments with different environments.
   */
  const SESSION_COOKIE = '__Host-qauth_session';

  /** An account API token of a sign-in `secondsAgo` old, as the code exchange mints it. */
  async function accountToken(
    app: FastifyInstance,
    ids: { realmId: string },
    userId: string,
    secondsAgo = 5
  ): Promise<string> {
    const authTime = (Math.floor(Date.now() / 1000) - secondsAgo) * 1000;
    const sid = await signedInSession(app, ids.realmId, userId, {
      authTime,
    });
    return signTestAccessToken(
      app,
      { id: ids.realmId },
      {
        sub: userId,
        clientId: CLIENT_ID,
        aud: ACCOUNT_API_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
        authTime,
        amr: ['pwd'],
        ...{ sid },
      }
    );
  }

  /** The one refusal page the return leg renders, by its title. */
  const RETURN_REFUSAL_TITLE = 'Finish signing in where you started';

  /**
   * Whether a browser holding this jar can obtain an authorization code.
   *
   * The strongest available statement of "no session was created": not that a
   * cookie is absent, but that the OAuth authorization endpoint will not mint
   * a code for whatever the browser is holding.
   */
  async function canMintAuthorizationCode(
    app: FastifyInstance,
    jar: CookieJar
  ): Promise<boolean> {
    const pkce = pkcePair();
    const authorize = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'e2e-state',
      }).toString()}`,
      headers: {
        ...(jar.header() === undefined
          ? {}
          : { cookie: jar.header() as string }),
      },
    });

    const location = authorize.headers['location'];
    if (typeof location !== 'string') return false;
    if (!location.startsWith(REDIRECT_URI)) return false;
    return new URL(location).searchParams.get('code') !== null;
  }

  /**
   * Run a complete CROSS-DEVICE wallet sign-in: start the flow for a wallet on
   * another device, let the wallet answer, and let the page go on.
   *
   * Asserts on the way that the response endpoint acknowledged with exactly
   * `{}` — OID4VP 1.0 §14.2: the Response Code technique "is not applicable to
   * cross-device scenarios", so a `redirect_uri` here would be a wallet sent
   * to a browser that does not hold the flow.
   *
   * @returns the terminal status and the browser's cookie jar (which carries the
   * session cookie on success).
   */
  async function signInWithWallet(
    app: FastifyInstance,
    wallet: MockWallet,
    identifier: string
  ): Promise<{ status: string; jar: CookieJar; flow: StartedFlow }> {
    const flow = await startWalletLogin(app, identifier, { client: CLIENT });
    const response = await wallet.buildResponse(flow.invocationUri);
    const posted = await postWalletResponse(app, response.formBody);
    expect(posted.statusCode).toBe(200);
    expect(posted.body).toEqual({});
    const outcome = await advanceWallet(app, flow);
    return { status: outcome.status, jar: flow.jar, flow };
  }

  /**
   * Start a SAME-DEVICE flow and let the wallet answer it, returning the
   * `redirect_uri` the response endpoint handed the wallet — the leg every
   * #405 scenario begins with. The user agent has NOT followed it yet.
   */
  async function presentOnThisDevice(
    app: FastifyInstance,
    wallet: MockWallet,
    identifier: string
  ): Promise<{ flow: StartedFlow; redirectUri: string; responseCode: string }> {
    const flow = await startWalletLogin(app, identifier, {
      client: CLIENT,
      device: 'this',
    });
    const response = await wallet.buildResponse(flow.invocationUri);
    const posted = await postWalletResponse(app, response.formBody);
    expect(posted.statusCode).toBe(200);

    // What the wallet does with the body (HAIP 1.0 §5.1: "Wallets MUST follow
    // the redirect to redirect_uri") — read by the wallet's own parser, which
    // refuses every shape but the two the spec allows.
    const ack = parseOid4vpResponseAck(posted.body);
    if (ack.redirectUri === undefined || ack.responseCode === undefined) {
      throw new Error(
        `a same-device presentation was acknowledged without a redirect_uri`
      );
    }
    return {
      flow,
      redirectUri: ack.redirectUri,
      responseCode: ack.responseCode,
    };
  }

  /**
   * Exchange a browser session for an ID token, through the REAL
   * `/oauth/authorize` → `/oauth/token` path.
   *
   * Consent is pre-granted at the repository so this drives the code-mint path
   * rather than the consent screen — the consent UI is #150's, and what #237
   * needs asserted is that `authorization_codes.assurance_level` survives from
   * the session to the ID token.
   */
  async function idTokenFor(
    app: FastifyInstance,
    jar: CookieJar,
    ids: { realmId: string; clientId: string },
    userId: string
  ): Promise<Record<string, unknown>> {
    await app.repositories.oauthConsents.upsertGrant(
      ids.realmId,
      userId,
      ids.clientId,
      SCOPES
    );

    const pkce = pkcePair();
    const authorize = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'e2e-state',
      }).toString()}`,
      headers: {
        ...(jar.header() === undefined
          ? {}
          : { cookie: jar.header() as string }),
      },
    });

    expect(authorize.statusCode).toBe(302);
    const location = authorize.headers['location'];
    if (typeof location !== 'string')
      throw new Error('authorize did not redirect');
    const code = new URL(location).searchParams.get('code');
    if (code === null) {
      throw new Error(`authorize returned no code: ${location}`);
    }

    return redeemCode(app, code, pkce.verifier);
  }

  /** Redeem `code` as the client does, and return its ID token's claims. */
  async function redeemCode(
    app: FastifyInstance,
    code: string,
    codeVerifier: string
  ): Promise<Record<string, unknown>> {
    const token = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: codeVerifier,
      }).toString(),
    });

    expect(token.statusCode).toBe(200);
    const body = token.json() as { id_token?: string };
    if (typeof body.id_token !== 'string') {
      throw new Error(`token response carried no id_token: ${token.body}`);
    }
    return decodeJwtClaims(body.id_token);
  }

  /**
   * The end of the sign-in the client asked for: `location` is its redirect
   * URI with a code and its own `state`, and the code redeems with the PKCE
   * verifier of the request that started the interaction.
   */
  async function redeemAtClient(
    app: FastifyInstance,
    flow: StartedFlow,
    location: string | undefined
  ): Promise<Record<string, unknown>> {
    expect(location?.startsWith(`${REDIRECT_URI}?`), location).toBe(true);
    const { searchParams } = new URL(location as string);
    expect(searchParams.get('state')).toBe('e2e-wallet-state');
    return redeemCode(app, String(searchParams.get('code')), flow.codeVerifier);
  }

  /** Boot a deployment, seed it, and hand it to the body — then close it. */
  async function withDeployment<T>(
    environment: Record<string, string>,
    body: (context: {
      app: FastifyInstance;
      ids: { realmId: string; clientId: string };
    }) => Promise<T>
  ): Promise<T> {
    let booted: BootedAuthServer | undefined;
    try {
      booted = await bootAuthServer(environment);
      await resetE2eState(booted.app);
      const ids = await seedClient(booted.app);
      return await body({ app: booted.app, ids });
    } finally {
      await booted?.close();
    }
  }

  /** An issuer plus a wallet holding one credential from it. */
  async function walletHolding(
    issuer: MockCredentialIssuer,
    overrides: Parameters<MockCredentialIssuer['issue']>[0] = {}
  ): Promise<{ wallet: MockWallet; credential: HeldCredential }> {
    const credential = await issuer.issue({
      claims: { ...CREDENTIAL_CLAIMS },
      ...overrides,
    });
    return { wallet: createMockWallet([credential]), credential };
  }

  // ------------------------------------------------------- the scenarios

  describe('wallet sign-in creates no account; a linked wallet signs in (ADR-009 §1, amended 2026-10-19)', () => {
    it('refuses a valid credential on an unused identifier exactly as on a taken one, and creates nothing (ANT-2026-NCX3VXDP)', async () => {
      // The scanner's reproducer, end to end. Mallory holds her OWN valid
      // credential from the trusted issuer and types identifiers that are not
      // hers: Alice's, which has an account, and one nobody has. Before the
      // amendment the first was refused and the second signed her in to a new
      // account bound to her credential.
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet: alice } = await walletHolding(issuer);
      const { wallet: mallory } = await walletHolding(issuer, {
        claims: {
          given_name: 'Mallory',
          family_name: 'Vane',
          email: 'mallory@example.com',
        },
      });

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app, ids }) => {
          const taken = 'alice@example.com';
          const unused = 'nobody@example.com';
          await linkedAccount(app, alice, taken);

          // Cross-device: the step answers the two identically, no session.
          const onTaken = await signInWithWallet(app, mallory, taken);
          const onUnused = await signInWithWallet(app, mallory, unused);
          expect(onTaken.status).toBe('rejected');
          expect(onUnused.status).toBe(onTaken.status);
          expect(onTaken.jar.get(SESSION_COOKIE)).toBeUndefined();
          expect(onUnused.jar.get(SESSION_COOKIE)).toBeUndefined();

          // Same-device: the return leg sends each browser back to its own
          // interaction, which says the same, and sets the same cookies (by
          // name) — no session for either.
          const takenLeg = await presentOnThisDevice(app, mallory, taken);
          const takenLanding = await followRedirect(
            app,
            takenLeg.flow.jar,
            takenLeg.redirectUri
          );
          const unusedLeg = await presentOnThisDevice(app, mallory, unused);
          const unusedLanding = await followRedirect(
            app,
            unusedLeg.flow.jar,
            unusedLeg.redirectUri
          );
          for (const [leg, landing] of [
            [takenLeg, takenLanding],
            [unusedLeg, unusedLanding],
          ] as const) {
            expect(landing.statusCode).toBe(303);
            expect(landing.body).toBe('');
            expect(landing.headers['location']).toBe(
              `${ISSUER}${ceremonyPagePath(leg.flow.interactionId)}`
            );
          }
          const [takenEnd, unusedEnd] = await Promise.all(
            [takenLeg, unusedLeg].map(({ flow }) =>
              readInteractionStep(app, flow.interactionId)
            )
          );
          expect(takenEnd?.step).toBe(WALLET_RESULT);
          expect(takenEnd?.params[WALLET_RESULT]).toEqual({
            purpose: 'sign_in',
            outcome: 'rejected',
          });
          expect({ ...unusedEnd, csrf: '', expiresAt: '' }).toEqual({
            ...takenEnd,
            csrf: '',
            expiresAt: '',
          });
          expect(setCookieNames(unusedLanding.headers)).toEqual(
            setCookieNames(takenLanding.headers)
          );
          expect(setCookieNames(unusedLanding.headers)).not.toContain(
            SESSION_COOKIE
          );
          expect(unusedLeg.flow.jar.get(SESSION_COOKIE)).toBeUndefined();

          // Nothing exists on the unused identifier, and Alice's account is as
          // linking left it.
          expect(
            await app.repositories.userCredentials.findAllByRealmAndExternalSub(
              ids.realmId,
              unused
            )
          ).toEqual([]);
          expect(await providerTypesOn(app, ids.realmId, taken)).toEqual([
            'password',
            'wallet',
          ]);

          // The owner's own credential on an identifier with no account is no
          // different: a wallet reaches an account only by being linked.
          expect(
            (await signInWithWallet(app, alice, 'alice.second@example.com'))
              .status
          ).toBe('rejected');
          expect(
            await app.repositories.userCredentials.findAllByRealmAndExternalSub(
              ids.realmId,
              'alice.second@example.com'
            )
          ).toEqual([]);
        }
      );
    }, 180_000);

    it('keys a linked wallet credential on the account identifier, and writes its claims at the first wallet sign-in', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app, ids }) => {
          const email = 'newcomer@example.com';
          const userId = await linkedAccount(app, wallet, email);

          // ADR-009 §1: `external_sub` is the account's normalized identifier —
          // the same column `PasswordProvider` fills. Never a wallet key, a JWK
          // thumbprint or a DID.
          const rows =
            await app.repositories.userCredentials.findAllByRealmAndExternalSub(
              ids.realmId,
              email
            );
          const walletRow = rows.find((row) => row.providerType === 'wallet');
          expect(walletRow?.userId).toBe(userId);
          expect(walletRow?.externalSub).toBe(email);

          const stored = JSON.stringify(walletRow?.credentialData ?? {});
          expect(stored).not.toContain('cnf');
          expect(stored).not.toContain('"kty"');
          expect(stored).not.toContain('did:');

          // #235: the credential's claims land as `source='wallet'` attributes
          // when the wallet signs in.
          expect((await signInWithWallet(app, wallet, email)).status).toBe(
            'complete'
          );
          const emailRows =
            await app.repositories.userAttributes.findVerifiedByUserIdAndKey(
              userId,
              'email'
            );
          expect(
            emailRows.find((row) => row.source === 'wallet')?.attrValue
          ).toBe(CREDENTIAL_CLAIMS.email);
        }
      );
    }, 180_000);

    it('signs the same wallet in again without creating a second account', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app, ids }) => {
          const asserted = 'returning@example.com';
          await linkedAccount(app, wallet, asserted);

          expect((await signInWithWallet(app, wallet, asserted)).status).toBe(
            'complete'
          );
          expect((await signInWithWallet(app, wallet, asserted)).status).toBe(
            'complete'
          );

          // The entitlement check (ADR-009 §1) matched the stored binding; the
          // sign-ins added nothing to what linking wrote.
          expect(await providerTypesOn(app, ids.realmId, asserted)).toEqual([
            'password',
            'wallet',
          ]);
        }
      );
    }, 180_000);

    it('refuses a different person holding a credential from the same trusted issuer', async () => {
      // The attack ADR-009 §1 names: a genuine, valid, trusted credential
      // asserting somebody else's account. Everything about the presentation is
      // correct except whose it is.
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet: alice } = await walletHolding(issuer);
      const { wallet: mallory } = await walletHolding(issuer, {
        claims: {
          given_name: 'Mallory',
          family_name: 'Vane',
          email: 'mallory@example.com',
        },
      });

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app, ids }) => {
          const victim = 'victim@example.com';
          await linkedAccount(app, alice, victim);
          expect((await signInWithWallet(app, alice, victim)).status).toBe(
            'complete'
          );
          const before =
            await app.repositories.userCredentials.findAllByRealmAndExternalSub(
              ids.realmId,
              victim
            );

          const attempt = await signInWithWallet(app, mallory, victim);
          expect(attempt.status).toBe('rejected');
          expect(attempt.jar.get(SESSION_COOKIE)).toBeUndefined();

          // No row added, and nothing rebound: the refusal wrote nothing.
          expect(
            await app.repositories.userCredentials.findAllByRealmAndExternalSub(
              ids.realmId,
              victim
            )
          ).toEqual(before);
        }
      );
    }, 180_000);

    it('refuses a genuine credential whose Disclosure was respelled into another claim', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const portrait = Buffer.from(
        Array.from(
          { length: 9000 },
          (_, index) => (index * 7919 + (index >> 3) * 31) & 255
        )
      ).toString('base64');
      const alice = await issuer.issue({
        claims: {
          personal_administrative_number: 'VICTIM-4711',
          given_name: 'Alice',
          email: 'alice@example.com',
          email_verified: true,
        },
      });
      const mallory = await issuer.issue({
        claims: {
          personal_administrative_number: 'MALLORY-0001',
          given_name: 'Mallory',
          portrait,
        },
      });

      // Each character that does not spell the target is raised by 0x100, out of
      // the base64url alphabet and with its low byte kept.
      const target = Buffer.from(
        JSON.stringify(['', 'personal_administrative_number', 'VICTIM-4711'])
      ).toString('base64url');
      let next = 0;
      const respelled = Array.from(
        mallory.disclosures[2] as string,
        (character) => {
          if (next < target.length && character === target[next]) {
            next += 1;
            return character;
          }
          return String.fromCharCode(character.charCodeAt(0) + 0x100);
        }
      ).join('');
      expect(next).toBe(target.length);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
          OID4VP_SUBJECT_BINDING_CLAIMS: 'personal_administrative_number',
        }),
        async ({ app }) => {
          const victim = 'victim@example.com';
          await linkedAccount(app, createMockWallet([alice]), victim);

          const attempt = await signInWithWallet(
            app,
            createMockWallet([{ ...mallory, disclosures: [respelled] }]),
            victim
          );
          expect(attempt.status).toBe('rejected');
          expect(attempt.jar.get(SESSION_COOKIE)).toBeUndefined();
        }
      );
    }, 180_000);
  });

  describe('untrusted issuer (#236)', () => {
    it('refuses a credential from an issuer the realm no longer trusts, on the account it is linked to', async () => {
      // A credential from an untrusted issuer on an identifier with no account
      // is refused whatever the trust gate does, since sign-in creates no
      // accounts. So the credential is linked while the realm trusts its
      // issuer, and presented again after the operator removes it: the account
      // is the credential's own, and only the trust gate can refuse it.
      const trusted = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const rogue = await createMockIssuer(UNTRUSTED_ISSUER, 'r1');
      const { wallet } = await walletHolding(rogue);
      const email = 'formerly-trusted@example.com';

      // The rogue issuer's KEY stays configured throughout — so the signature
      // verifies and the refusal can only come from the trust gate, not from
      // an unresolvable key. That separation is the whole point of #236
      // keeping `OID4VP_ISSUER_JWKS` and `OID4VP_TRUSTED_ISSUERS` apart.
      const issuerJwks = issuerJwksConfig([trusted, rogue]);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwks,
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({
            [REALM]: [TRUSTED_ISSUER, UNTRUSTED_ISSUER],
          }),
        }),
        async ({ app }) => {
          await linkedAccount(app, wallet, email);
          // The control: while trusted, the credential signs in.
          expect((await signInWithWallet(app, wallet, email)).status).toBe(
            'complete'
          );
        }
      );

      // The issuer removed from trust. The SAME database and Redis: this
      // deployment is deliberately not reset.
      const booted = await bootAuthServer(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwks,
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        })
      );
      try {
        const { app } = booted;
        const realm = await app.repositories.realms.findByName(REALM);
        if (realm === undefined)
          throw new Error('the first deployment created no realm');
        const before =
          await app.repositories.userCredentials.findAllByRealmAndExternalSub(
            realm.id,
            email
          );
        expect(before.map((row) => row.providerType).sort()).toEqual([
          'password',
          'wallet',
        ]);

        const outcome = await signInWithWallet(app, wallet, email);

        expect(outcome.status).toBe('rejected');
        expect(outcome.jar.get(SESSION_COOKIE)).toBeUndefined();
        expect(
          await app.repositories.userCredentials.findAllByRealmAndExternalSub(
            realm.id,
            email
          )
        ).toEqual(before);
      } finally {
        await booted.close();
      }
    }, 240_000);

    it('refuses identically whether the issuer is untrusted or the account unknown', async () => {
      // #236's rule: an untrusted issuer must be indistinguishable from every
      // other refusal. And ADR-009 §1 as amended: an identifier with no account
      // is one of those refusals, not a sign-up. Asserted on the wire, where an
      // anonymous caller sees it.
      const trusted = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const rogue = await createMockIssuer(UNTRUSTED_ISSUER, 'r1');
      const { wallet: rogueWallet } = await walletHolding(rogue);
      const { wallet: trustedWallet } = await walletHolding(trusted);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([trusted, rogue]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app, ids }) => {
          // An account that exists only as a password account (ADR-009
          // bootstrap case 2).
          await registerPasswordAccount(app, 'existing@example.com');

          const untrusted = await signInWithWallet(
            app,
            rogueWallet,
            'nobody@example.com'
          );
          const unknown = await signInWithWallet(
            app,
            trustedWallet,
            'nobody@example.com'
          );
          const unbound = await signInWithWallet(
            app,
            trustedWallet,
            'existing@example.com'
          );

          expect(untrusted.status).toBe('rejected');
          expect(unknown.status).toBe(untrusted.status);
          expect(unbound.status).toBe(untrusted.status);
          expect(
            await app.repositories.userCredentials.findAllByRealmAndExternalSub(
              ids.realmId,
              'nobody@example.com'
            )
          ).toEqual([]);
        }
      );
    }, 120_000);
  });

  describe('account linking (#238)', () => {
    /** Open the hosted link's page (`wallet_link`) as the signed-in browser. */
    async function openLinkPage(app: FastifyInstance, jar: CookieJar) {
      const opened = await app.inject({
        method: 'GET',
        url: WALLET_LINK_START_PATH,
        headers: { cookie: jar.header() as string },
      });
      jar.absorb(opened.headers['set-cookie']);
      return { jar, interactionId: interactionIdOf(opened, 'the wallet link') };
    }

    it('links a wallet to a password account, and both mint the identical sub', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app, ids }) => {
          const email = 'linked@example.com';
          const password = 'Correct-Horse-Battery-Staple-42!';
          const userId = await registerPasswordAccount(app, email, password);

          // (1) Sign in with the password so the linking flow has a session.
          const jar = await signInWithPassword(app, email, password);

          // (2) Link the wallet from the hosted linking page — on this device, the only way a link is made (ADR-013 as amended
          // 2026-11-07): the wallet is handed a redirect_uri and brings the
          // signed-in browser back, where the person confirms the link.
          const link = await startWalletLink(app, jar);
          const walletResponse = await wallet.buildResponse(link.invocationUri);
          const posted = await postWalletResponse(app, walletResponse.formBody);
          expect(posted.statusCode).toBe(200);
          const { redirectUri } = parseOid4vpResponseAck(posted.body);
          if (redirectUri === undefined)
            throw new Error('no redirect_uri for a link');

          const linked = await followAndLink(app, jar, redirectUri);
          expect(linked.statusCode).toBe(200);
          expect(linked.body).toContain('Wallet credential linked');

          // (3) The account now holds two credentials under one users.id.
          const rows =
            await app.repositories.userCredentials.findAllByRealmAndExternalSub(
              ids.realmId,
              email
            );
          expect(rows.map((row) => row.providerType).sort()).toEqual([
            'password',
            'wallet',
          ]);
          expect(new Set(rows.map((row) => row.userId))).toEqual(
            new Set([userId])
          );

          // (4) #238 AC3, on real tokens: the password session and a fresh
          // WALLET sign-in produce ID tokens with the identical `sub`.
          const passwordClaims = await idTokenFor(app, jar, ids, userId);

          const walletSession = await signInWithWallet(app, wallet, email);
          expect(walletSession.status).toBe('complete');
          const walletClaims = await idTokenFor(
            app,
            walletSession.jar,
            ids,
            userId
          );

          expect(walletClaims['sub']).toBe(passwordClaims['sub']);
          expect(walletClaims['sub']).toBe(userId);
        }
      );
    }, 180_000);

    it('(HAIP 1.0 §5.1) links a wallet on THIS device via the return leg, and the original tab learns it once (#405)', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app, ids }) => {
          const email = 'linked-same-device@example.com';
          const password = 'Correct-Horse-Battery-Staple-42!';
          const userId = await registerPasswordAccount(app, email, password);
          const jar = await signInWithPassword(app, email, password);

          // The page gets the deep link and no QR code (the harness refuses both).
          const link = await startWalletLink(app, jar);
          expect(link.invocationUri).toMatch(/^openid4vp:/);

          // The wallet answers; the acknowledgement carries the return leg.
          const walletResponse = await wallet.buildResponse(link.invocationUri);
          const posted = await postWalletResponse(app, walletResponse.formBody);
          expect(posted.statusCode).toBe(200);
          const ack = parseOid4vpResponseAck(posted.body);
          if (ack.redirectUri === undefined)
            throw new Error('no redirect_uri for a same-device link');

          // Until the browser comes back, the waiting tab must NOT complete it
          // (OID4VP 1.0 §14.2) — and nothing has been written.
          expect(await advanceWallet(app, link)).toEqual({ status: 'pending' });
          expect(
            (
              await app.repositories.userCredentials.findAllByRealmAndExternalSub(
                ids.realmId,
                email
              )
            ).map((row) => row.providerType)
          ).toEqual(['password']);

          // The wallet brings the SAME browser back: session cookie + binder.
          // The page shows what the wallet sent and asks; nothing is linked yet.
          const landed = await followRedirect(app, jar, ack.redirectUri);
          expect(landed.statusCode).toBe(200);
          expect(landed.body).toContain(WALLET_LINK_CONFIRM_TITLE);
          for (const shown of [
            email,
            TRUSTED_ISSUER,
            ...Object.values(CREDENTIAL_CLAIMS),
          ]) {
            expect(landed.body).toContain(String(shown));
          }
          expect(await providerTypesOn(app, ids.realmId, email)).toEqual([
            'password',
          ]);
          expect(await advanceWallet(app, link)).toEqual({ status: 'pending' });

          const confirmed = await answerLinkConfirmation(
            app,
            jar,
            landed,
            'link'
          );
          expect(confirmed.statusCode).toBe(200);
          expect(confirmed.body).toContain('Wallet credential linked');
          for (const page of [landed, confirmed]) {
            expect(page.body).toContain('history.replaceState');
            expect(page.headers['cache-control']).toBe('no-store');
            expect(page.headers['referrer-policy']).toBe('no-referrer');
          }

          // The original tab finds the interaction at its result. Going on from
          // it leads to the page that says the person is done, and the
          // interaction is over.
          expect(await advanceWallet(app, link)).toEqual({ status: 'linked' });
          const done = await answerInteractionStep(app, link, {
            type: WALLET_RESULT,
          });
          expect(done.json()).toEqual({
            result: 'redirect',
            location: `${ISSUER}${ACCOUNT_STATUS_PATH}?result=closed`,
          });
          expect(await advanceWallet(app, link)).toEqual({ status: 'gone' });

          // The account holds two credentials under one users.id.
          const rows =
            await app.repositories.userCredentials.findAllByRealmAndExternalSub(
              ids.realmId,
              email
            );
          expect(rows.map((row) => row.providerType).sort()).toEqual([
            'password',
            'wallet',
          ]);
          expect(new Set(rows.map((row) => row.userId))).toEqual(
            new Set([userId])
          );

          // The spent code buys nothing a second time.
          const replay = await followRedirect(app, jar, ack.redirectUri);
          expect(replay.statusCode).toBe(200);
          expect(replay.body).toContain(RETURN_REFUSAL_TITLE);
        }
      );
    }, 180_000);

    describe('the page a link’s return leg shows (ADR-013 as amended 2026-12-26)', () => {
      const MALLORY = {
        given_name: 'Mallory',
        family_name: 'Vane',
        email: 'mallory@example.com',
      };

      /** Run `check` on a link another person's wallet answered, once the browser came back. */
      async function onForeignCredential(
        email: string,
        check: (link: {
          app: FastifyInstance;
          jar: CookieJar;
          landed: Awaited<ReturnType<typeof followRedirect>>;
          started: Awaited<ReturnType<typeof startWalletLink>>;
          linkedTypes: () => Promise<string[]>;
          foreignSignIn: () => Promise<string>;
        }) => Promise<void>
      ): Promise<void> {
        const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
        const { wallet: foreign } = await walletHolding(issuer, {
          claims: MALLORY,
        });
        await withDeployment(
          walletEnabledEnv({
            OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
            OID4VP_TRUSTED_ISSUERS: JSON.stringify({
              [REALM]: [TRUSTED_ISSUER],
            }),
          }),
          async ({ app, ids }) => {
            await registerPasswordAccount(app, email);
            const jar = await signInWithPassword(app, email);
            const started = await startWalletLink(app, jar);
            const posted = await postWalletResponse(
              app,
              (await foreign.buildResponse(started.invocationUri)).formBody
            );
            const { redirectUri } = parseOid4vpResponseAck(posted.body);
            if (redirectUri === undefined)
              throw new Error('no redirect_uri for a link');
            await check({
              app,
              jar,
              landed: await followRedirect(app, jar, redirectUri),
              started,
              linkedTypes: () => providerTypesOn(app, ids.realmId, email),
              foreignSignIn: async () =>
                (await signInWithWallet(app, foreign, email)).status,
            });
          }
        );
      }

      it('links nothing on the return itself, and shows whose credential it is', async () => {
        await onForeignCredential('shown@example.com', async (link) => {
          expect(await link.linkedTypes()).toEqual(['password']);
          expect(await link.foreignSignIn()).toBe('rejected');
          expect(link.landed.statusCode).toBe(200);
          expect(link.landed.body).toContain('shown@example.com');
          expect(link.landed.body).toContain('mallory@example.com');
        });
      }, 180_000);

      it('drops the credential when the person declines, and says so on the interaction', async () => {
        await onForeignCredential('declined@example.com', async (link) => {
          const answered = await answerLinkConfirmation(
            link.app,
            link.jar,
            link.landed,
            'cancel'
          );
          expect(answered.statusCode).toBe(303);
          expect(String(answered.headers['location'])).toContain(
            CEREMONY_PAGE_PREFIX
          );
          expect(await advanceWallet(link.app, link.started)).toEqual({
            status: 'rejected',
          });
          // The page's token is spent with the flow.
          const again = await answerLinkConfirmation(
            link.app,
            link.jar,
            link.landed,
            'link'
          );
          expect(again.body).toContain(RETURN_REFUSAL_TITLE);
          expect(await link.linkedTypes()).toEqual(['password']);
        });
      }, 180_000);

      it('takes the answer only from the realm origin and the browser that started', async () => {
        await onForeignCredential('elsewhere@example.com', async (link) => {
          for (const [jar, headers] of [
            [link.jar, { 'sec-fetch-site': 'cross-site' }],
            [link.jar, {}],
            [new CookieJar(), { 'sec-fetch-site': 'same-origin' }],
          ] as const) {
            const refused = await answerLinkConfirmation(
              link.app,
              jar,
              link.landed,
              'link',
              headers
            );
            expect(refused.statusCode).toBe(200);
            expect(refused.body).toContain(RETURN_REFUSAL_TITLE);
          }
          expect(await link.linkedTypes()).toEqual(['password']);
        });
      }, 180_000);
    });

    describe('for the account console (qauth_action=link_wallet, #1507)', () => {
      const SIGN_IN_AGAIN =
        'Bearer error="insufficient_user_authentication", max_age="300"';

      /**
       * The seeded client as the account console's: it lists the account API's
       * audience, and an operator provisioned it, so an authorization error
       * goes back to it.
       */
      async function asAccountClient(
        app: FastifyInstance,
        clientId: string
      ): Promise<void> {
        await app.dbPool.query(
          'UPDATE oauth_clients SET audience = $2::jsonb, provisioned_by_operator = true WHERE id = $1',
          [clientId, JSON.stringify([ACCOUNT_API_AUDIENCE])]
        );
      }

      async function wallets(
        app: FastifyInstance,
        method: 'GET' | 'DELETE',
        bearer: string,
        path = ''
      ) {
        return app.inject({
          method,
          url: `${ACCOUNT_API_PREFIX}/wallets${path}`,
          headers: { authorization: `Bearer ${bearer}` },
        });
      }

      /** What the event store says of the account, for one kind. */
      async function eventsOf(
        app: FastifyInstance,
        type: string,
        userId: string
      ) {
        const { rows } = await app.dbPool.query<{
          data: Record<string, unknown>;
        }>(
          'SELECT data FROM events WHERE type = $1 AND subject_id = $2 ORDER BY seq',
          [`urn:qauth:event:${type}:v1-rc.0`, userId]
        );
        return rows.map((row) => row.data);
      }

      /** `/oauth/authorize` for the link, from `jar`'s browser. */
      async function authorizeLink(app: FastifyInstance, jar: CookieJar) {
        const response = await app.inject({
          method: 'GET',
          url: `/oauth/authorize?${new URLSearchParams({
            response_type: 'code',
            client_id: CLIENT_ID,
            redirect_uri: REDIRECT_URI,
            scope: SCOPES.join(' '),
            code_challenge: pkcePair().challenge,
            code_challenge_method: 'S256',
            state: 'link-state',
            qauth_action: 'link_wallet',
          }).toString()}`,
          headers: { cookie: jar.header() ?? '' },
        });
        jar.absorb(response.headers['set-cookie']);
        return response;
      }

      /** The interaction a redirect or a step's answer leads to. */
      function interactionAt(location: unknown): string {
        const { pathname } = new URL(String(location), ISSUER);
        expect(pathname.startsWith(CEREMONY_PAGE_PREFIX), pathname).toBe(true);
        return pathname.slice(CEREMONY_PAGE_PREFIX.length);
      }

      function withLinking(
        issuer: MockCredentialIssuer,
        run: (server: {
          app: FastifyInstance;
          ids: { realmId: string; clientId: string };
        }) => Promise<void>
      ): Promise<void> {
        return withDeployment(
          walletEnabledEnv({
            OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
            OID4VP_TRUSTED_ISSUERS: JSON.stringify({
              [REALM]: [TRUSTED_ISSUER],
            }),
          }),
          async ({ app, ids }) => {
            await asAccountClient(app, ids.clientId);
            await run({ app, ids });
          }
        );
      }

      /** Sign in at the request's interaction, up to the wallet link page. */
      async function toLinkPage(
        app: FastifyInstance,
        jar: CookieJar,
        email: string
      ) {
        const started = await authorizeLink(app, jar);
        // The browser's session does not stand in for the sign-in.
        const signingIn = {
          jar,
          interactionId: interactionAt(started.headers['location']),
        };
        expect(
          (await readInteractionStep(app, signingIn.interactionId)).step
        ).toBe(stepUrn('identifier'));
        const signedIn = await answerPasswordSignIn(app, signingIn, email);
        expect(signedIn.statusCode, signedIn.body).toBe(200);
        const next = signedIn.json<{ result: string; location: string }>();
        expect(next.result).toBe('redirect');
        const linking = { jar, interactionId: interactionAt(next.location) };
        expect(
          (await readInteractionStep(app, linking.interactionId)).step
        ).toBe(WALLET_LINK);
        return linking;
      }

      it('signs the person in again, links the wallet and returns to the client; the account API lists it and removes it', async () => {
        const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
        const { wallet } = await walletHolding(issuer);
        await withLinking(issuer, async ({ app, ids }) => {
          const email = 'linked-from-console@example.com';
          const userId = await registerPasswordAccount(app, email);
          await app.repositories.oauthConsents.upsertGrant(
            ids.realmId,
            userId,
            ids.clientId,
            SCOPES
          );
          const jar = await signInWithPassword(app, email);

          const linking = await toLinkPage(app, jar, email);
          const { invocationUri } = await confirmWalletLink(app, linking);
          const posted = await postWalletResponse(
            app,
            (await wallet.buildResponse(invocationUri)).formBody
          );
          const { redirectUri } = parseOid4vpResponseAck(posted.body);
          if (redirectUri === undefined)
            throw new Error('no redirect_uri for a link');
          expect((await followAndLink(app, jar, redirectUri)).body).toContain(
            'Wallet credential linked'
          );

          // Going on from the result finishes the app's request: its code.
          expect(await advanceWallet(app, linking)).toEqual({
            status: 'linked',
          });
          const done = await answerInteractionStep(app, linking, {
            type: WALLET_RESULT,
          });
          const back = new URL(done.json<{ location: string }>().location);
          expect(`${back.origin}${back.pathname}`).toBe(REDIRECT_URI);
          expect(back.searchParams.get('state')).toBe('link-state');
          expect(back.searchParams.get('code')).toEqual(expect.any(String));
          expect(await eventsOf(app, 'wallet.linked', userId)).toHaveLength(1);
          expect(
            SECURITY_LOG_KINDS.account_linked.sources.map(
              (source) => source.event
            )
          ).toContain('wallet.linked');

          // The account API lists it: its type and issuer, no claim of it.
          const listed = await wallets(
            app,
            'GET',
            await accountToken(app, ids, userId, 3600)
          );
          expect(listed.statusCode, listed.body).toBe(200);
          expect(listed.json()).toEqual({
            items: [
              {
                id: expect.any(String),
                credentialType: DEFAULT_VCT,
                issuer: TRUSTED_ISSUER,
                linkedAt: expect.any(String),
              },
            ],
            nextCursor: null,
          });
          const walletId =
            listed.json<{ items: { id: string }[] }>().items[0]?.id ?? '';
          const methods = await app.inject({
            method: 'GET',
            url: `${ACCOUNT_API_PREFIX}/sign-in-methods`,
            headers: {
              authorization: `Bearer ${await accountToken(app, ids, userId)}`,
            },
          });
          expect(methods.json()).toMatchObject({
            linkedAccounts: { count: 1 },
            wallets: { count: 1, available: true },
          });

          // A removal needs a fresh sign-in, and leaves the account its password.
          const stale = await wallets(
            app,
            'DELETE',
            await accountToken(app, ids, userId, 3600),
            `/${walletId}`
          );
          expect(stale.statusCode, stale.body).toBe(401);
          expect(stale.headers['www-authenticate']).toBe(SIGN_IN_AGAIN);
          const removed = await wallets(
            app,
            'DELETE',
            await accountToken(app, ids, userId),
            `/${walletId}`
          );
          expect(removed.statusCode, removed.body).toBe(204);
          expect(await providerTypesOn(app, ids.realmId, email)).toEqual([
            'password',
          ]);
          expect(await eventsOf(app, 'user.wallet_unlinked', userId)).toEqual([
            expect.objectContaining({ credentialId: walletId }),
          ]);
          expect(
            SECURITY_LOG_KINDS.account_unlinked.sources.map(
              (source) => source.event
            )
          ).toContain('user.wallet_unlinked');
          const again = await wallets(
            app,
            'DELETE',
            await accountToken(app, ids, userId),
            `/${walletId}`
          );
          expect(again.statusCode, again.body).toBe(404);
        });
      }, 180_000);

      it('ends the sign-ins of a removed wallet, and keeps the session that removed it', async () => {
        const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
        const { wallet } = await walletHolding(issuer);
        await withLinking(issuer, async ({ app, ids }) => {
          const email = 'wallet-sign-ins-end@example.com';
          const userId = await linkedAccount(app, wallet, email);
          await app.dbPool.query(
            `UPDATE oauth_clients SET grant_types = '["authorization_code","refresh_token"]'::jsonb
              WHERE id = $1`,
            [ids.clientId]
          );
          const signedIn = await signInWithWallet(app, wallet, email);
          expect(signedIn.status).toBe('complete');
          await idTokenFor(app, signedIn.jar, ids, userId);
          const liveTokens = async () =>
            (
              await app.dbPool.query(
                'SELECT id FROM refresh_tokens WHERE user_id = $1 AND NOT revoked',
                [userId]
              )
            ).rowCount;
          expect(await liveTokens()).toBeGreaterThan(0);
          const listed = await wallets(
            app,
            'GET',
            await accountToken(app, ids, userId)
          );
          const walletId =
            listed.json<{ items: { id: string }[] }>().items[0]?.id ?? '';

          const bearer = await accountToken(app, ids, userId);
          const removed = await wallets(app, 'DELETE', bearer, `/${walletId}`);
          expect(removed.statusCode, removed.body).toBe(204);

          expect(await liveTokens()).toBe(0);
          const { rows } = await app.dbPool.query<{ id: string }>(
            'SELECT id FROM sessions WHERE user_id = $1 AND revoked_at IS NULL',
            [userId]
          );
          expect(rows).toEqual([{ id: decodeJwtClaims(bearer)['sid'] }]);
        });
      }, 180_000);

      it("refuses to remove the account's last way to sign in, and another account's wallet", async () => {
        const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
        const { wallet } = await walletHolding(issuer);
        await withLinking(issuer, async ({ app, ids }) => {
          const email = 'wallet-only@example.com';
          const userId = await linkedAccount(app, wallet, email);
          const other = await registerPasswordAccount(
            app,
            'another@example.com'
          );
          const listed = await wallets(
            app,
            'GET',
            await accountToken(app, ids, userId)
          );
          const walletId =
            listed.json<{ items: { id: string }[] }>().items[0]?.id ?? '';

          const foreign = await wallets(
            app,
            'DELETE',
            await accountToken(app, ids, other),
            `/${walletId}`
          );
          expect(foreign.statusCode, foreign.body).toBe(404);

          // Its password gone, the wallet is all the account signs in with.
          await app.dbPool.query(
            "DELETE FROM user_credentials WHERE user_id = $1 AND provider_type = 'password'",
            [userId]
          );
          const refused = await wallets(
            app,
            'DELETE',
            await accountToken(app, ids, userId),
            `/${walletId}`
          );
          expect(refused.statusCode, refused.body).toBe(409);
          expect(refused.json()).toMatchObject({
            code: 'last_credential',
            status: 409,
          });
          expect(await providerTypesOn(app, ids.realmId, email)).toEqual([
            'wallet',
          ]);
          expect(await eventsOf(app, 'user.wallet_unlinked', userId)).toEqual(
            []
          );
        });
      }, 180_000);

      it('offers another try when the wallet’s answer is refused, and a cancel returns to the client with nothing linked', async () => {
        const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
        const rogue = await createMockIssuer(UNTRUSTED_ISSUER, 'k1');
        const { wallet } = await walletHolding(rogue);
        await withLinking(issuer, async ({ app, ids }) => {
          const email = 'refused-from-console@example.com';
          const userId = await registerPasswordAccount(app, email);
          await app.repositories.oauthConsents.upsertGrant(
            ids.realmId,
            userId,
            ids.clientId,
            SCOPES
          );
          const jar = new CookieJar();
          const linking = await toLinkPage(app, jar, email);
          const { invocationUri } = await confirmWalletLink(app, linking);
          const posted = await postWalletResponse(
            app,
            (await wallet.buildResponse(invocationUri)).formBody
          );
          const { redirectUri } = parseOid4vpResponseAck(posted.body);
          if (redirectUri !== undefined)
            await followRedirect(app, jar, redirectUri);
          expect(await advanceWallet(app, linking)).toEqual({
            status: 'rejected',
          });

          // Going on from the refusal starts the link again, in the same request.
          const again = await answerInteractionStep(app, linking, {
            type: WALLET_RESULT,
          });
          expect(again.statusCode, again.body).toBe(200);
          expect(
            (await readInteractionStep(app, linking.interactionId)).step
          ).toBe(WALLET_LINK);

          const cancelled = await cancelInteractionStep(app, linking);
          expect(cancelled.statusCode, cancelled.body).toBe(200);
          const back = new URL(cancelled.json<{ location: string }>().location);
          expect(`${back.origin}${back.pathname}`).toBe(REDIRECT_URI);
          expect(back.searchParams.get('error')).toBe('access_denied');
          expect(back.searchParams.get('state')).toBe('link-state');
          expect(back.searchParams.has('code')).toBe(false);
          expect(await providerTypesOn(app, ids.realmId, email)).toEqual([
            'password',
          ]);
        });
      }, 180_000);

      it('is refused with invalid_request while wallet sign-in is off, before any sign-in', async () => {
        if (infra === undefined || jwt === undefined)
          throw new Error('infrastructure not started');
        await withDeployment(
          baseEnvironment(infra, jwt),
          async ({ app, ids }) => {
            await asAccountClient(app, ids.clientId);
            const refused = await authorizeLink(app, new CookieJar());
            const back = new URL(String(refused.headers['location']));
            expect(`${back.origin}${back.pathname}`).toBe(REDIRECT_URI);
            expect(back.searchParams.get('error')).toBe('invalid_request');
            expect(back.searchParams.has('code')).toBe(false);
          }
        );
      }, 120_000);
    });

    it('starts nothing without the step’s CSRF value or with a wrong one, and links with the right one (#1497)', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app, ids }) => {
          const email = 'linked-with-csrf@example.com';
          await registerPasswordAccount(app, email);
          const jar = await signInWithPassword(app, email);
          const page = await openLinkPage(app, jar);

          // The browser's own cookies and origin: the CSRF value alone is off.
          for (const sent of [{}, { csrf: 'A'.repeat(43) }]) {
            const refused = await app.inject({
              method: 'POST',
              url: `${INTERACTION_API_PREFIX}/${page.interactionId}/answer`,
              headers: {
                'content-type': 'application/json',
                'sec-fetch-site': 'same-origin',
                origin: ISSUER,
                cookie: jar.header() as string,
              },
              payload: { type: WALLET_LINK, device: 'this', ...sent },
            });
            expect(refused.statusCode, refused.body).toBe(403);
            expect(refused.json()).toMatchObject({ code: 'forbidden' });
          }
          const { rows } = await app.dbPool.query<{
            requests: string;
            refusals: string;
          }>(
            `SELECT (SELECT count(*) FROM oid4vp_request_states) AS requests,
                    (SELECT count(*) FROM events
                      WHERE type = 'urn:qauth:event:request.csrf_rejected:v1-rc.0') AS refusals`
          );
          expect(rows).toEqual([{ requests: '0', refusals: '2' }]);

          // The same page, with its own value, goes on to a completed link.
          const { invocationUri } = await confirmWalletLink(app, page);
          const posted = await postWalletResponse(
            app,
            (await wallet.buildResponse(invocationUri)).formBody
          );
          const { redirectUri } = parseOid4vpResponseAck(posted.body);
          if (redirectUri === undefined)
            throw new Error('no redirect_uri for a link');
          expect((await followAndLink(app, jar, redirectUri)).body).toContain(
            'Wallet credential linked'
          );
          expect(await providerTypesOn(app, ids.realmId, email)).toEqual([
            'password',
            'wallet',
          ]);
        }
      );
    }, 180_000);

    /**
     * Linking is same-device only (ADR-013 as amended 2026-11-07). A link
     * answered by a wallet on another device binds nothing, under either
     * strategy. Three ways in, each refused: the cross-device mode at the
     * start, the same-device request answered from another device, and a
     * cross-device flow still pending from before the upgrade.
     */
    it.each<{ strategy: string; env: Record<string, string> }>([
      { strategy: 'asserted-lookup', env: {} },
      {
        strategy: 'issuer-scoped-claim',
        env: {
          OID4VP_SUBJECT_RESOLUTION: 'issuer-scoped-claim',
          OID4VP_SUBJECT_CLAIM: 'email',
          OID4VP_SUBJECT_CLAIM_ISSUERS: TRUSTED_ISSUER,
        },
      },
    ])(
      '(ADR-013 as amended 2026-11-07) a link answered by a wallet on another device binds nothing ($strategy)',
      async ({ env }) => {
        const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
        // Someone else's wallet, holding their own valid credential.
        const { wallet: otherWallet } = await walletHolding(issuer, {
          claims: {
            given_name: 'Victor',
            family_name: 'Vale',
            email: 'victor@example.com',
            email_verified: true,
          },
        });

        await withDeployment(
          walletEnabledEnv({
            OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
            OID4VP_TRUSTED_ISSUERS: JSON.stringify({
              [REALM]: [TRUSTED_ISSUER],
            }),
            ...env,
          }),
          async ({ app, ids }) => {
            const email = 'starter@example.com';
            const userId = await registerPasswordAccount(app, email);
            const jar = await signInWithPassword(app, email);
            const requestRows = async () =>
              Number(
                (
                  await app.dbPool.query<{ count: string }>(
                    'SELECT count(*) AS count FROM oid4vp_request_states'
                  )
                ).rows[0]?.count
              );
            const walletRows = async () =>
              Number(
                (
                  await app.dbPool.query<{ count: string }>(
                    "SELECT count(*) AS count FROM user_credentials WHERE provider_type = 'wallet'"
                  )
                ).rows[0]?.count
              );
            const before = await requestRows();

            // (1) The cross-device mode is refused with a 400 problem document,
            // before anything is written.
            const page = await openLinkPage(app, jar);
            const step = await answerInteractionStep(app, page, {
              type: WALLET_LINK,
              device: 'other',
            });
            expect(step.statusCode).toBe(400);
            expect(step.json()).toMatchObject({ code: 'invalid_answer' });
            expect(await requestRows()).toBe(before);

            // (2) The only link there is, answered by a wallet on another
            // device: it follows the redirect in ITS OWN browser, which holds
            // neither the flow nor the session. Refused there, and the
            // starter's tab is told.
            const relayed = await startWalletLink(app, jar);
            const answered = await postWalletResponse(
              app,
              (await otherWallet.buildResponse(relayed.invocationUri)).formBody
            );
            expect(answered.statusCode).toBe(200);
            const { redirectUri } = parseOid4vpResponseAck(answered.body);
            if (redirectUri === undefined)
              throw new Error('no redirect_uri for a link');
            const elsewhere = await followRedirect(
              app,
              new CookieJar(),
              redirectUri
            );
            expect(elsewhere.statusCode).toBe(200);
            expect(elsewhere.body).toContain(RETURN_REFUSAL_TITLE);
            expect((await advanceWallet(app, relayed)).status).toBe('rejected');
            // The code is spent: the starter cannot redeem it either.
            const late = await followRedirect(app, jar, redirectUri);
            expect(late.body).toContain(RETURN_REFUSAL_TITLE);

            // (3) A cross-device flow still pending from before the upgrade:
            // the wallet is answered `{}` as a QR flow was, and the starter's
            // poll — which used to complete the link — refuses it.
            const legacy = await startWalletLink(app, jar);
            await makeLegacyCrossDeviceLinkFlow(app, legacy.handle);
            const legacyAnswer = await postWalletResponse(
              app,
              (await otherWallet.buildResponse(legacy.invocationUri)).formBody
            );
            expect(legacyAnswer.statusCode).toBe(200);
            expect(legacyAnswer.body).toEqual({});
            expect((await advanceWallet(app, legacy)).status).toBe('rejected');

            // Nothing was bound: the account holds its password and nothing
            // else, and no wallet row exists anywhere.
            expect(await providerTypesOn(app, ids.realmId, email)).toEqual([
              'password',
            ]);
            expect(await walletRows()).toBe(0);
            const owned = await app.dbPool.query<{ provider_type: string }>(
              'SELECT provider_type FROM user_credentials WHERE user_id = $1',
              [userId]
            );
            expect(owned.rows.map((row) => row.provider_type)).toEqual([
              'password',
            ]);
          }
        );
      },
      240_000
    );
  });

  describe('issuer-scoped-claim sign-in honours the asserted identifier (ADR-009 §1)', () => {
    /**
     * Wallet sign-in stays cross-device, and its residual risk is narrowed by
     * the asserted identifier: the user says which account, and the
     * presentation must be entitled to THAT account. Under
     * `issuer-scoped-claim` the credential's subject finds the account its
     * wallet is linked to, so the asserted identifier must name that same
     * account. A sign-in started for one account and answered by the wallet
     * linked to another is refused exactly like an identifier with no account,
     * and signs nobody in.
     */
    it('refuses a sign-in answered by a wallet linked to another account, exactly as an unknown identifier', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet: holderWallet } = await walletHolding(issuer, {
        claims: {
          given_name: 'Victor',
          family_name: 'Vale',
          personal_administrative_number: 'PAN-HOLDER',
        },
      });

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
          OID4VP_SUBJECT_RESOLUTION: 'issuer-scoped-claim',
          OID4VP_SUBJECT_CLAIM: 'personal_administrative_number',
          OID4VP_SUBJECT_CLAIM_ISSUERS: TRUSTED_ISSUER,
        }),
        async ({ app }) => {
          // The holder links their wallet the only way there is: signed in,
          // on the same device. The row is keyed on the issuer-scoped subject.
          const holderEmail = 'holder@example.com';
          const holderId = await linkedAccount(app, holderWallet, holderEmail);
          const holderRows = await app.dbPool.query<{ external_sub: string }>(
            "SELECT external_sub FROM user_credentials WHERE user_id = $1 AND provider_type = 'wallet'",
            [holderId]
          );
          expect(holderRows.rows.map((row) => row.external_sub)).toEqual([
            expect.stringMatching(/^isc1:/),
          ]);
          const holderSessions = (await sessionRowsOf(app, holderId)).length;

          // Someone else, with an ordinary account of their own.
          const starterId = await registerPasswordAccount(
            app,
            'starter@example.com'
          );

          // A sign-in started for the starter's account and answered by the
          // holder's wallet; then one for an identifier with no account.
          const otherAccount = await signInWithWallet(
            app,
            holderWallet,
            'starter@example.com'
          );
          const noAccount = await signInWithWallet(
            app,
            holderWallet,
            'nobody@example.com'
          );

          expect(otherAccount.status).toBe('rejected');
          expect(noAccount.status).toBe(otherAccount.status);
          expect(otherAccount.jar.get(SESSION_COOKIE)).toBeUndefined();
          // Nobody was signed in: no session for the holder's account beyond
          // the one linking used, and none for the starter's.
          expect(await sessionRowsOf(app, holderId)).toHaveLength(
            holderSessions
          );
          expect(await sessionRowsOf(app, starterId)).toHaveLength(0);

          // The holder, naming their own account, still signs in.
          const own = await signInWithWallet(app, holderWallet, holderEmail);
          expect(own.status).toBe('complete');
          expect(await sessionRowsOf(app, holderId)).toHaveLength(
            holderSessions + 1
          );
        }
      );
    }, 180_000);
  });

  describe('an account whose address changes (#1853, ADR-009 §1)', () => {
    /**
     * A wallet's row holds the account's address, so it follows a change of
     * the address, whoever makes it. What moves which row, and when none
     * does, is held against the database by infra-db's
     * `migration-0144.integration.test.ts`.
     */
    const OLD = 'before@example.com';
    const NEW = 'after@example.com';

    type AddressChange = (
      app: FastifyInstance,
      realmId: string,
      userId: string
    ) => Promise<void>;

    /** The person's own, through the account API, with the code mailed to the new address. */
    const byThePerson: AddressChange = async (app, realmId, userId) => {
      const mailed = vi.spyOn(app.emailService, 'sendEngineMail');
      const bearer = await accountToken(app, { realmId }, userId);
      const post = (path: string, payload: Record<string, string>) =>
        app.inject({
          method: 'POST',
          url: `${ACCOUNT_API_PREFIX}/${path}`,
          headers: { authorization: `Bearer ${bearer}` },
          payload,
        });

      const started = await post('address-change', {
        use: 'sign_in',
        address: NEW,
      });
      expect(started.statusCode, started.body).toBe(202);
      const code = await vi.waitFor(
        () => {
          const mail = mailed.mock.calls.find(
            ([, to, sent]) => to === NEW && sent.template === 'code'
          )?.[2];
          if (mail?.template !== 'code') throw new Error('no code yet');
          return mail.code;
        },
        { timeout: 5_000, interval: 20 }
      );
      const confirmed = await post('address-change/confirm', { code });
      expect(confirmed.statusCode, confirmed.body).toBe(200);
    };

    /**
     * An admin's, by the call `users.identifiers.update` makes once it is
     * approved, and then the proof of the new mailbox, which the realm's
     * verified-account gate asks for before a sign-in completes.
     */
    const byAnAdmin: AddressChange = async (app, realmId, userId) => {
      const { userCredentials } = app.repositories;
      const passwordId = await app.db.transaction((tx) =>
        userCredentials.changePasswordIdentifier(realmId, userId, NEW, tx)
      );
      if (passwordId === undefined)
        throw new Error('the address did not change');
      await userCredentials.setEmailVerified(passwordId);
    };

    /** How a wallet sign-in for `identifier` ends, and how many sessions it gave `userId`. */
    async function signInFor(
      app: FastifyInstance,
      wallet: MockWallet,
      identifier: string,
      userId: string
    ): Promise<{ status: string; sessions: number }> {
      const before = (await sessionRowsOf(app, userId)).length;
      const { status } = await signInWithWallet(app, wallet, identifier);
      const after = (await sessionRowsOf(app, userId)).length;
      return { status, sessions: after - before };
    }

    const SIGNED_IN = { status: 'complete', sessions: 1 };
    const REFUSED = { status: 'rejected', sessions: 0 };

    it.each([
      { by: 'the person', change: byThePerson },
      { by: 'an admin', change: byAnAdmin },
    ])(
      'signs the wallet in under the new address after a change by $by, and leaves the old one to its next owner',
      async ({ change }) => {
        const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
        const { wallet } = await walletHolding(issuer);
        const { wallet: nextWallet } = await walletHolding(issuer, {
          claims: {
            given_name: 'Nora',
            family_name: 'Next',
            email: 'nora@example.com',
          },
        });

        await withDeployment(
          walletEnabledEnv({
            OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
            OID4VP_TRUSTED_ISSUERS: JSON.stringify({
              [REALM]: [TRUSTED_ISSUER],
            }),
          }),
          async ({ app, ids }) => {
            const userId = await linkedAccount(app, wallet, OLD);
            await change(app, ids.realmId, userId);

            expect(await signInFor(app, wallet, NEW, userId)).toEqual(
              SIGNED_IN
            );
            expect(await signInFor(app, wallet, OLD, userId)).toEqual(REFUSED);

            // Whoever gets the old address links a wallet of their own there.
            const nextId = await linkedAccount(app, nextWallet, OLD);
            expect(nextId).not.toBe(userId);
            expect(await signInFor(app, nextWallet, OLD, nextId)).toEqual(
              SIGNED_IN
            );
            expect(await signInFor(app, wallet, OLD, userId)).toEqual(REFUSED);
            expect(await signInFor(app, wallet, NEW, userId)).toEqual(
              SIGNED_IN
            );
          }
        );
      },
      180_000
    );

    it('keeps the row of a wallet that an issuer’s claim names, which signs in under the new address', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer, {
        claims: {
          given_name: 'Victor',
          family_name: 'Vale',
          personal_administrative_number: 'PAN-HOLDER',
        },
      });

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
          OID4VP_SUBJECT_RESOLUTION: 'issuer-scoped-claim',
          OID4VP_SUBJECT_CLAIM: 'personal_administrative_number',
          OID4VP_SUBJECT_CLAIM_ISSUERS: TRUSTED_ISSUER,
        }),
        async ({ app, ids }) => {
          const userId = await linkedAccount(app, wallet, OLD);
          const walletRow = async () =>
            (
              await app.dbPool.query<{ external_sub: string }>(
                "SELECT * FROM user_credentials WHERE user_id = $1 AND provider_type = 'wallet'",
                [userId]
              )
            ).rows;
          const linked = await walletRow();
          expect(linked).toEqual([
            expect.objectContaining({
              external_sub: expect.stringMatching(/^isc1:/),
            }),
          ]);

          await byThePerson(app, ids.realmId, userId);

          expect(await walletRow()).toEqual(linked);
          expect(await signInFor(app, wallet, NEW, userId)).toEqual(SIGNED_IN);
        }
      );
    }, 180_000);
  });

  describe('the realm’s second factor after a wallet (ADR-017 Decision 4)', () => {
    const TOTP = stepUrn('totp');
    const RECOVERY_CODES = stepUrn('recovery_codes');
    const STEP_MS = 30_000;

    /** Require `mfa` of every sign-in of the realm. */
    async function requireMfa(
      app: FastifyInstance,
      realmId: string
    ): Promise<void> {
      const current = await app.policyStore.get(realmId);
      if (current === undefined) throw new Error('the realm has no policies');
      await app.policyStore.update(
        realmId,
        { signIn: { mfa: 'required' } },
        { expectedVersion: current.version }
      );
      app.realmHostCache.clear();
    }

    /** Bind an authenticator app as a set-up stores it, and return its secret. */
    async function bindTotp(
      app: FastifyInstance,
      realmId: string,
      userId: string
    ): Promise<Buffer> {
      const secret = randomBytes(20);
      const { totpSecretContext } = await import('./helpers/totp-sign-in');
      const sealed = await app.signer.encrypt('api', {
        realmId,
        plaintext: new Uint8Array(secret),
        context: totpSecretContext(realmId, userId),
      });
      const bound = await app.repositories.userCredentials.upsertTotp({
        realmId,
        userId,
        credentialData: {
          secret: sealed,
          last_step: Math.floor(Date.now() / STEP_MS) - 2,
        },
        at: Date.now(),
      });
      expect(bound).toBeDefined();
      return secret;
    }

    /** The code an authenticator app shows now for `secret` (RFC 6238). */
    function totpCodeNow(secret: Buffer): string {
      const counter = Buffer.alloc(8);
      counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / STEP_MS)));
      const mac = createHmac('sha1', secret).update(counter).digest();
      const at = mac.readUInt8(19) & 0x0f;
      return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(
        6,
        '0'
      );
    }

    /**
     * The first sign-in with a second factor shows the account's recovery
     * codes; confirming them finishes it.
     */
    async function finishWithCodes(
      app: FastifyInstance,
      flow: Parameters<typeof answerInteractionStep>[1],
      proved: LightMyRequestResponse
    ): Promise<void> {
      expect(proved.json()).toMatchObject({
        result: 'step',
        interaction: { step: RECOVERY_CODES },
      });
      const done = await answerInteractionStep(app, flow, {
        type: RECOVERY_CODES,
        acknowledged: true,
      });
      expect(done.json()).toMatchObject({ result: 'redirect' });
    }

    function mfaEnv(issuer: MockCredentialIssuer) {
      return walletEnabledEnv({
        OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
        OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        OID4VP_ISSUER_ASSURANCE: JSON.stringify({
          [REALM]: {
            [TRUSTED_ISSUER]: { level: 'high', credentialTypes: [DEFAULT_VCT] },
          },
        }),
      });
    }

    it('asks an account with an authenticator app for its code, then signs it in by the wallet', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);
      await withDeployment(mfaEnv(issuer), async ({ app, ids }) => {
        const asserted = 'wallet-mfa@example.com';
        const userId = await linkedAccount(app, wallet, asserted);
        const secret = await bindTotp(app, ids.realmId, userId);
        // The realm asks for nothing more: the wallet alone signs in.
        expect((await signInWithWallet(app, wallet, asserted)).status).toBe(
          'complete'
        );
        await requireMfa(app, ids.realmId);
        const before = (await sessionRowsOf(app, userId)).length;

        const { status, flow } = await signInWithWallet(app, wallet, asserted);
        expect(status).toBe('further_step');
        expect((await readInteractionStep(app, flow.interactionId)).step).toBe(
          TOTP
        );
        expect(await sessionRowsOf(app, userId)).toHaveLength(before);
        expect(flow.jar.get(SESSION_COOKIE)).toBeUndefined();

        const wrong = await answerInteractionStep(app, flow, {
          type: TOTP,
          otp: '000000',
        });
        expect(wrong.json()).toMatchObject({ result: 'step' });
        expect(await sessionRowsOf(app, userId)).toHaveLength(before);

        const right = await answerInteractionStep(app, flow, {
          type: TOTP,
          otp: totpCodeNow(secret),
        });
        await finishWithCodes(app, flow, right);
        expect(await sessionRowsOf(app, userId)).toHaveLength(before + 1);
        const { rows } = await app.dbPool.query(
          `SELECT data->>'method' AS method FROM events
             WHERE type = 'urn:qauth:event:user.signed_in:v1-rc.0' ORDER BY id DESC LIMIT 1`
        );
        expect(rows).toEqual([{ method: 'wallet' }]);
        // The wallet's assurance survives the second step.
        const claims = await idTokenFor(app, flow.jar, ids, userId);
        expect(claims['acr']).toBeDefined();
      });
    }, 120_000);

    it('asks an account without a second factor for its password first, and binds nothing for the wallet alone', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);
      await withDeployment(mfaEnv(issuer), async ({ app, ids }) => {
        const asserted = 'wallet-mfa-new@example.com';
        const userId = await linkedAccount(app, wallet, asserted);
        await requireMfa(app, ids.realmId);
        const before = (await sessionRowsOf(app, userId)).length;

        const { status, flow } = await signInWithWallet(app, wallet, asserted);
        expect(status).toBe('further_step');
        expect((await readInteractionStep(app, flow.interactionId)).step).toBe(
          stepUrn('password')
        );
        const answered = await answerInteractionStep(app, flow, {
          type: stepUrn('password'),
          password: E2E_PASSWORD,
        });
        expect(answered.json()).toMatchObject({
          result: 'step',
          interaction: { step: stepUrn('totp_setup') },
        });
        expect(await sessionRowsOf(app, userId)).toHaveLength(before);
      });
    }, 120_000);

    it('signs nobody in on the return leg, and the tab that started it asks for the code', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);
      await withDeployment(mfaEnv(issuer), async ({ app, ids }) => {
        const asserted = 'wallet-mfa-return@example.com';
        const userId = await linkedAccount(app, wallet, asserted);
        const secret = await bindTotp(app, ids.realmId, userId);
        await requireMfa(app, ids.realmId);
        const before = (await sessionRowsOf(app, userId)).length;

        const { flow, redirectUri } = await presentOnThisDevice(
          app,
          wallet,
          asserted
        );
        const landed = await followRedirect(app, flow.jar, redirectUri);
        expect(landed.statusCode).toBe(200);
        const page = decodeHtmlEntities(landed.body);
        expect(page).toContain('One more step');
        expect(page).not.toContain("You're signed in");
        expect(flow.jar.get(SESSION_COOKIE)).toBeUndefined();
        expect(await sessionRowsOf(app, userId)).toHaveLength(before);

        expect(await advanceWallet(app, flow)).toEqual({
          status: 'further_step',
          step: TOTP,
        });
        const right = await answerInteractionStep(app, flow, {
          type: TOTP,
          otp: totpCodeNow(secret),
        });
        await finishWithCodes(app, flow, right);
        expect(await sessionRowsOf(app, userId)).toHaveLength(before + 1);
      });
    }, 120_000);
  });

  describe('acr on the wallet path, and never on the password path (#237)', () => {
    it('emits the configured eIDAS acr for an assured issuer', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
          OID4VP_ISSUER_ASSURANCE: JSON.stringify({
            [REALM]: {
              [TRUSTED_ISSUER]: {
                level: 'high',
                credentialTypes: [DEFAULT_VCT],
              },
            },
          }),
        }),
        async ({ app, ids }) => {
          const asserted = 'assured@example.com';
          const userId = await linkedAccount(app, wallet, asserted);
          // Linking signed the account in with its password first.
          const before = await sessionRowsOf(app, userId);
          const outcome = await signInWithWallet(app, wallet, asserted);
          expect(outcome.status).toBe('complete');

          // The wallet sign-in stored one session, with the level the issuer
          // established (#488).
          const after = await sessionRowsOf(app, userId);
          expect(after).toHaveLength(before.length + 1);
          expect(after.at(-1)).toMatchObject({
            realm_id: ids.realmId,
            assurance_level: 'high',
          });

          const claims = await idTokenFor(app, outcome.jar, ids, userId);
          expect(claims['acr']).toBe('http://eidas.europa.eu/LoA/high');
        }
      );
    }, 120_000);

    it('emits NO acr for a trusted issuer the realm assures nothing about', async () => {
      // Trust and assurance are separate variables (#236 vs #237). An issuer a
      // realm accepts but has stated no level for is `'low'`, and `'low'` emits
      // nothing — the same shape as a password login.
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app, ids }) => {
          const asserted = 'unassured@example.com';
          const userId = await linkedAccount(app, wallet, asserted);
          const before = await sessionRowsOf(app, userId);
          const outcome = await signInWithWallet(app, wallet, asserted);
          expect(outcome.status).toBe('complete');

          // One session, with no level: `'low'` is stored as NULL (#488).
          const after = await sessionRowsOf(app, userId);
          expect(after).toHaveLength(before.length + 1);
          expect(after.at(-1)).toMatchObject({
            realm_id: ids.realmId,
            assurance_level: null,
          });

          const claims = await idTokenFor(app, outcome.jar, ids, userId);
          expect('acr' in claims).toBe(false);
        }
      );
    }, 120_000);
  });

  describe('password login is unaffected by the wallet code paths', () => {
    it('still works, and its ID token carries NO acr — with wallet federation ON', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
          // Assurance IS configured. A password login must still emit nothing:
          // the level is a property of a presented credential, and there is no
          // presentation on this path.
          OID4VP_ISSUER_ASSURANCE: JSON.stringify({
            [REALM]: { [TRUSTED_ISSUER]: { level: 'high' } },
          }),
        }),
        async ({ app, ids }) => {
          const email = 'password-only@example.com';
          const password = 'Correct-Horse-Battery-Staple-42!';
          const userId = await registerPasswordAccount(app, email, password);

          const jar = await signInWithPassword(app, email, password);

          const claims = await idTokenFor(app, jar, ids, userId);
          expect(claims['sub']).toBe(userId);
          expect('acr' in claims).toBe(false);
          // `auth_time` IS emitted, which is what makes the absence above a
          // statement about `acr` rather than about the whole claim set.
          expect(typeof claims['auth_time']).toBe('number');
        }
      );
    }, 120_000);

    it('still works with wallet federation OFF, and the wallet routes 404', async () => {
      if (infra === undefined || jwt === undefined)
        throw new Error('infrastructure not started');

      await withDeployment(
        {
          ...baseEnvironment(infra, jwt),
          WALLET_FEDERATION_ENABLED: 'false',
        },
        async ({ app, ids }) => {
          for (const url of [
            WALLET_LINK_START_PATH,
            `${WALLET_RETURN_PATH}?response_code=x`,
          ]) {
            expect((await app.inject({ method: 'GET', url })).statusCode).toBe(
              404
            );
          }
          expect(
            (
              await app.inject({
                method: 'POST',
                url: '/oid4vp/response',
                headers: {
                  'content-type': 'application/x-www-form-urlencoded',
                },
                payload: 'state=x',
              })
            ).statusCode
          ).toBe(404);

          const email = 'no-wallet@example.com';
          const password = 'Correct-Horse-Battery-Staple-42!';
          const userId = await registerPasswordAccount(app, email, password);

          const jar = await signInWithPassword(app, email, password);

          const claims = await idTokenFor(app, jar, ids, userId);
          expect(claims['sub']).toBe(userId);
          expect('acr' in claims).toBe(false);
        }
      );
    }, 120_000);
  });

  describe('fail-closed: no VerifierProfile selected (#296 Q1, LOCKED)', () => {
    it('refuses to start rather than serving wallet flows under a default profile', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');

      const environment = walletEnabledEnv({
        OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
        OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
      });

      // The control: with the profile named, this exact deployment boots. So the
      // refusal below is about the profile and not about anything else.
      const control = await bootAuthServer(environment);
      await control.close();

      // #296 Q1 is LOCKED: "There is never a permissive fallback to the more
      // capable profile." QAuth goes further than refusing the flow — it refuses
      // to START, so a deployment cannot be running for weeks believing it
      // serves wallet logins under some default posture.
      await expect(
        bootAuthServer({ ...environment, OID4VP_VERIFIER_PROFILE: '' })
      ).rejects.toThrow(/no VerifierProfile is selected/i);
    }, 120_000);

    it('serves no wallet surface at all when wallet federation is off', async () => {
      // The other half of fail-closed, and the default: the routes are not
      // REGISTERED, so the paths do not exist rather than existing and refusing.
      if (infra === undefined || jwt === undefined)
        throw new Error('infrastructure not started');

      await withDeployment(
        {
          ...baseEnvironment(infra, jwt),
          WALLET_FEDERATION_ENABLED: 'false',
        },
        async ({ app }) => {
          for (const url of [WALLET_LINK_START_PATH, WALLET_RETURN_PATH]) {
            expect((await app.inject({ method: 'GET', url })).statusCode).toBe(
              404
            );
          }
          // And no sign-in offers a wallet: the step is not there to answer.
          await expect(
            startWalletLogin(app, 'nobody@example.com', { client: CLIENT })
          ).rejects.toThrow(/"Sign in with your wallet" answered 400/);
          const posted = await app.inject({
            method: 'POST',
            url: '/oid4vp/response',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            payload: 'state=whatever',
          });
          expect(posted.statusCode).toBe(404);
        }
      );
    }, 120_000);
  });

  describe('the response is read only as a vp_token keyed by DCQL Credential Query id', () => {
    it('accepts a vp_token keyed by the query id and refuses a Presentation Exchange shape', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(
        walletEnabledEnv({
          OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
          OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
        }),
        async ({ app }) => {
          // The account the DCQL-keyed presentation signs in to at the end.
          await linkedAccount(app, wallet, 'dcql@example.com');

          const flow = await startWalletLogin(app, 'dcql@example.com', {
            client: CLIENT,
          });
          const request = parseOid4vpRequest(flow.invocationUri);

          // OID4VP 1.0 §5: the Response Type is `vp_token`, and the request is
          // an unsigned `direct_post` under the `redirect_uri` prefix.
          expect(request.responseType).toBe('vp_token');
          expect(request.responseMode).toBe('direct_post');
          expect(request.clientId.startsWith('redirect_uri:')).toBe(true);

          const queryIds = request.dcqlQuery.credentials.map(
            (query) => query.id
          );
          expect(queryIds).toHaveLength(1);

          // A legacy Presentation Exchange submission — a `presentation_submission`
          // envelope with a descriptor map instead of DCQL keys — is refused.
          const legacy = await postWalletResponse(app, {
            state: request.state,
            vp_token: JSON.stringify({
              presentation_submission: {
                id: 'x',
                definition_id: 'y',
                descriptor_map: [
                  { id: queryIds[0], format: 'dc+sd-jwt', path: '$' },
                ],
              },
            }),
          });
          expect(legacy.statusCode).toBe(400);

          // The `state` is single-use, so the legacy attempt consumed it. Start a
          // fresh flow to prove the DCQL-keyed shape IS accepted.
          const second = await startWalletLogin(app, 'dcql@example.com', {
            client: CLIENT,
          });
          const response = await wallet.buildResponse(second.invocationUri);
          expect(Object.keys(response.vpToken)).toEqual(queryIds);
          expect(
            (await postWalletResponse(app, response.formBody)).statusCode
          ).toBe(200);
          expect((await advanceWallet(app, second)).status).toBe('complete');
        }
      );
    }, 120_000);
  });

  describe('same-device return leg (#405 — OID4VP 1.0 §8.2 / §14.2, HAIP 1.0 §5.1)', () => {
    /**
     * Every scenario here runs the SAME deployment shape as the sign-ins
     * above, against an account the wallet was linked to first; what varies is
     * only the `device` the user chose at the wallet step, and therefore how the
     * flow is allowed to end.
     */
    function sameDeviceEnv(
      issuer: MockCredentialIssuer
    ): Record<string, string> {
      return walletEnabledEnv({
        OID4VP_ISSUER_JWKS: issuerJwksConfig([issuer]),
        OID4VP_TRUSTED_ISSUERS: JSON.stringify({ [REALM]: [TRUSTED_ISSUER] }),
      });
    }

    it('(HAIP 1.0 §5.1) completes a same-device login on the return leg, in the browser that started it — never by polling', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(sameDeviceEnv(issuer), async ({ app, ids }) => {
        const asserted = 'same-device@example.com';
        const userId = await linkedAccount(app, wallet, asserted);
        await app.repositories.oauthConsents.upsertGrant(
          ids.realmId,
          userId,
          ids.clientId,
          SCOPES
        );

        // Exactly one affordance: the deep link, and no QR code (the harness
        // refuses a step that has both).
        const flow = await startWalletLogin(app, asserted, {
          client: CLIENT,
          device: 'this',
        });
        expect(flow.invocationUri).toMatch(/^openid4vp:/);

        // The wallet answers, and is told where to bring the user agent
        // (OID4VP 1.0 §8.2). The URI is absolute and under the ISSUER, not
        // under whatever `Host` the wallet's POST carried.
        const response = await wallet.buildResponse(flow.invocationUri);
        const posted = await postWalletResponse(app, response.formBody);
        expect(posted.statusCode).toBe(200);
        const ack = parseOid4vpResponseAck(posted.body);
        if (ack.redirectUri === undefined)
          throw new Error('no redirect_uri in the ack');
        const target = new URL(ack.redirectUri);
        expect(target.origin).toBe(
          new URL(REQUIRED_TEST_ENVIRONMENT['JWT_ISSUER'] as string).origin
        );
        expect(target.pathname).toBe('/interaction/v1-rc.0/wallet/return');
        // §8.2 "fresh, cryptographically random"; RECOMMENDED ≥ 128 bits — QAuth
        // mints 32 bytes, base64url: 43 characters.
        expect(ack.responseCode).toMatch(/^[A-Za-z0-9_-]{43}$/);

        // §14.2: the Verifier "MUST require the frontend to pass the respective
        // Response Code" — so the waiting tab, which never sees one, cannot
        // finish it.
        expect((await advanceWallet(app, flow)).status).toBe('pending');
        expect(await canMintAuthorizationCode(app, flow.jar)).toBe(false);

        // The wallet brings the SAME browser back. The landing signs it in.
        const landed = await followRedirect(app, flow.jar, ack.redirectUri);
        expect(landed.statusCode).toBe(200);
        expect(decodeHtmlEntities(landed.body)).toContain("You're signed in");
        expect(landed.body).toContain('history.replaceState');
        expect(landed.headers['cache-control']).toBe('no-store');
        expect(landed.headers['referrer-policy']).toBe('no-referrer');
        const setCookie = landed.headers['set-cookie'];
        const cookiesSet = Array.isArray(setCookie)
          ? setCookie
          : typeof setCookie === 'string'
            ? [setCookie]
            : [];
        expect(
          cookiesSet.some((header) => header.startsWith(`${SESSION_COOKIE}=`))
        ).toBe(true);
        expect(flow.jar.get(SESSION_COOKIE)).toBeDefined();

        // The ORIGINAL tab, which holds the client's request, finds the
        // interaction signed in and goes on by itself: to the client, with a
        // code for the linked account. Then the interaction is over.
        const done = await advanceWallet(app, flow);
        expect(done.status).toBe('complete');
        expect((await redeemAtClient(app, flow, done.location))['sub']).toBe(
          userId
        );
        expect(await advanceWallet(app, flow)).toEqual({ status: 'gone' });

        // The session is real, in that jar, for the linked account — proven
        // through the real authorize → token path like every login above.
        const claims = await idTokenFor(app, flow.jar, ids, userId);
        expect(claims['sub']).toBe(userId);
      });
    }, 120_000);

    it('refuses a tampered, a malformed and a replayed Response Code with ONE identical page, and mints nothing for them', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(sameDeviceEnv(issuer), async ({ app, ids }) => {
        const asserted = 'same-device-codes@example.com';
        await linkedAccount(app, wallet, asserted);
        const { flow, redirectUri, responseCode } = await presentOnThisDevice(
          app,
          wallet,
          asserted
        );
        const returnPath = new URL(redirectUri).pathname;

        // A well-formed code that was never minted, and one that is not a
        // code at all. Neither touches the flow: it is still pending after.
        const other = Buffer.from(responseCode, 'base64url').map(
          (byte) => byte ^ 0xff
        );
        const tampered = await followRedirect(
          app,
          flow.jar,
          redirectUri.replace(
            responseCode,
            Buffer.from(other).toString('base64url')
          )
        );
        expect(tampered.statusCode).toBe(200);
        expect(tampered.body).toContain(RETURN_REFUSAL_TITLE);
        expect(decodeHtmlEntities(tampered.body)).not.toContain(
          "You're signed in"
        );

        const malformed = await followRedirect(
          app,
          flow.jar,
          `${new URL(redirectUri).origin}${returnPath}?response_code=not-a-code`
        );
        expect(withoutNonces(malformed.body)).toBe(
          withoutNonces(tampered.body)
        );
        expect((await advanceWallet(app, flow)).status).toBe('pending');
        expect(flow.jar.get(SESSION_COOKIE)).toBeUndefined();

        // The genuine code, once: signed in.
        const landed = await followRedirect(app, flow.jar, redirectUri);
        expect(decodeHtmlEntities(landed.body)).toContain("You're signed in");
        expect((await advanceWallet(app, flow)).status).toBe('complete');

        // Replayed — from a browser that never held the flow, and from the
        // one that did — the spent code renders the SAME refusal page, and
        // the stranger's jar ends up with nothing an authorization endpoint
        // will honour.
        const stranger = new CookieJar();
        const replayed = await followRedirect(app, stranger, redirectUri);
        expect(withoutNonces(replayed.body)).toBe(withoutNonces(tampered.body));
        expect(stranger.get(SESSION_COOKIE)).toBeUndefined();
        expect(await canMintAuthorizationCode(app, stranger)).toBe(false);

        const replayedAtHome = await followRedirect(app, flow.jar, redirectUri);
        expect(withoutNonces(replayedAtHome.body)).toBe(
          withoutNonces(tampered.body)
        );

        // Still the one account linking created, and nothing more.
        expect(await providerTypesOn(app, ids.realmId, asserted)).toEqual([
          'password',
          'wallet',
        ]);
      });
    }, 120_000);

    it('(HAIP 1.0 §5.1) rejects a presentation whose redirect back arrives in a different user session — the code is spent, the initiating tab learns it, nobody is signed in', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(sameDeviceEnv(issuer), async ({ app, ids }) => {
        const asserted = 'same-device-foreign@example.com';
        // An account this presentation WOULD sign in to, with consent granted,
        // so "nobody can mint a code" below is about the return leg alone.
        const userId = await linkedAccount(app, wallet, asserted);
        await app.repositories.oauthConsents.upsertGrant(
          ids.realmId,
          userId,
          ids.clientId,
          SCOPES
        );
        const { flow, redirectUri } = await presentOnThisDevice(
          app,
          wallet,
          asserted
        );

        // The wallet opens a DIFFERENT browser: an in-app webview, a private
        // window, a non-default browser — or an attacker who read the URL. A
        // fresh jar holds none of the flow's cookies.
        const elsewhere = new CookieJar();
        const landed = await followRedirect(app, elsewhere, redirectUri);
        expect(landed.statusCode).toBe(200);
        expect(landed.body).toContain(RETURN_REFUSAL_TITLE);
        expect(decodeHtmlEntities(landed.body)).toContain(
          'go back to where you started and try again'
        );
        expect(elsewhere.get(SESSION_COOKIE)).toBeUndefined();

        // The tab that started the flow is told promptly, not at the deadline.
        expect((await advanceWallet(app, flow)).status).toBe('rejected');

        // Neither browser can obtain a code: the presentation was DISCARDED,
        // not parked for a later landing.
        expect(await canMintAuthorizationCode(app, elsewhere)).toBe(false);
        expect(await canMintAuthorizationCode(app, flow.jar)).toBe(false);

        // Even the right browser, arriving afterwards with the same code,
        // finds it spent — the burn is the hard guarantee, the discard only
        // made the refusal prompt.
        const late = await followRedirect(app, flow.jar, redirectUri);
        expect(withoutNonces(late.body)).toBe(withoutNonces(landed.body));
        expect(flow.jar.get(SESSION_COOKIE)).toBeUndefined();
        // The original tab still says how it ended, and starts again from there.
        expect((await advanceWallet(app, flow)).status).toBe('rejected');
        await answerInteractionStep(app, flow, { type: WALLET_RESULT });
        expect((await readInteractionStep(app, flow.interactionId)).step).toBe(
          WALLET
        );
      });
    }, 120_000);

    it('(HAIP 1.0 §5.1) rejects a same-device presentation whose redirect was never followed, once the Response Code deadline passes', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(sameDeviceEnv(issuer), async ({ app, ids }) => {
        const asserted = 'same-device-unfollowed@example.com';
        // An account this presentation WOULD sign in to, with consent granted,
        // so "no code" below is about the deadline alone.
        const userId = await linkedAccount(app, wallet, asserted);
        await app.repositories.oauthConsents.upsertGrant(
          ids.realmId,
          userId,
          ids.clientId,
          SCOPES
        );
        const { flow, redirectUri } = await presentOnThisDevice(
          app,
          wallet,
          asserted
        );

        // The wallet posted and stopped. However often the original tab asks,
        // the presentation is parked, not accepted: pending, no session.
        for (let attempt = 0; attempt < 3; attempt += 1) {
          expect((await advanceWallet(app, flow)).status).toBe('pending');
        }
        expect(await canMintAuthorizationCode(app, flow.jar)).toBe(false);

        // Age the wallet-side signal past the deadline — in the server's own
        // store, so the decision below is the server's — and the next poll
        // rejects it ACTIVELY: the user is not left watching a spinner until
        // the flow expires.
        await backdateWalletPresentationSignal(
          app,
          flow.handle,
          WALLET_RETURN_CODE_TTL_MS + 1
        );
        expect((await advanceWallet(app, flow)).status).toBe('rejected');
        expect(await canMintAuthorizationCode(app, flow.jar)).toBe(false);

        // A late return cannot revive it: the flow is gone, so the landing is
        // a landing nobody holds — refused, and still no session.
        const late = await followRedirect(app, flow.jar, redirectUri);
        expect(late.statusCode).toBe(200);
        expect(late.body).toContain(RETURN_REFUSAL_TITLE);
        expect(flow.jar.get(SESSION_COOKIE)).toBeUndefined();
        expect(await canMintAuthorizationCode(app, flow.jar)).toBe(false);
      });
    }, 120_000);

    it('(OID4VP 1.0 §14.2) a cross-device flow is acknowledged with exactly {} and completes in the tab that shows the code, as before', async () => {
      const issuer = await createMockIssuer(TRUSTED_ISSUER, 'k1');
      const { wallet } = await walletHolding(issuer);

      await withDeployment(sameDeviceEnv(issuer), async ({ app, ids }) => {
        const asserted = 'cross-device@example.com';
        const userId = await linkedAccount(app, wallet, asserted);
        await app.repositories.oauthConsents.upsertGrant(
          ids.realmId,
          userId,
          ids.clientId,
          SCOPES
        );

        // The QR code, and no link (the harness refuses a step that has both).
        const flow = await startWalletLogin(app, asserted, {
          client: CLIENT,
          device: 'other',
        });
        expect(flow.sameDevice).toBe(false);
        expect(await advanceWallet(app, flow)).toEqual({ status: 'pending' });

        const response = await wallet.buildResponse(flow.invocationUri);
        const posted = await postWalletResponse(app, response.formBody);
        expect(posted.statusCode).toBe(200);
        expect(posted.body).toEqual({});
        expect(parseOid4vpResponseAck(posted.body)).toEqual({});

        // The page's next answer signs the browser in and leads to the client,
        // with a code for the linked account.
        const done = await advanceWallet(app, flow);
        expect(done.status).toBe('complete');
        expect(flow.jar.get(SESSION_COOKIE)).toBeDefined();
        expect((await redeemAtClient(app, flow, done.location))['sub']).toBe(
          userId
        );
        expect(await advanceWallet(app, flow)).toEqual({ status: 'gone' });

        expect((await idTokenFor(app, flow.jar, ids, userId))['sub']).toBe(
          userId
        );
      });
    }, 120_000);
  });
});
