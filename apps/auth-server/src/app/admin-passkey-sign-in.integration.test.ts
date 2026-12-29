import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  dpopProof,
  type DpopTestKey,
  dpopTestKey,
} from '../testing/admin-dpop';
import {
  clientAssertionFields,
  type ClientAssertionKey,
  clientAssertionKey,
  clientJwks,
} from '../testing/client-assertion';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { formAnswerTarget, leavePageTarget } from '../testing/leave-page';
import { type SoftPasskey, softPasskey } from '../testing/soft-passkey';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * ADMIN SIGN-IN NEEDS A PASSKEY (#623; ADR-019 Decision 7), end to end
 * against real Postgres and Redis, with WEBAUTHN_ENABLED and DPOP_ENABLED
 * on.
 *
 * The admin console signs its admin in with the authorization-code flow and
 * PKCE, on the hosted pages; the passkey is a software authenticator
 * (`testing/soft-passkey.ts`) whose assertions the server's own WebAuthn
 * verifier checks, as it checks a browser's. A sign-in with the passkey,
 * the user verified, gets the admin scopes the account's grants allow, in a
 * DPoP-bound token, and its refresh asks for no passkey again. A sign-in
 * with a password alone gets none (`admin-authority.integration.test.ts`).
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const RP_ID = 'auth.example.com';
const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const CLIENT_ID = 'admin-console';
const REDIRECT_URI = 'https://console.example.com/callback';
const WEBAUTHN_GET = stepUrn('webauthn_get');
const RECOVERY_CODES = stepUrn('recovery_codes');
const CONSENT = stepUrn('consent');
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony page sends it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };

/** The step view the ceremony page reads. */
interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly params?: Record<string, Record<string, unknown>>;
}

/** A sign-in in progress: its browser, its interaction and its PKCE verifier. */
interface SignIn {
  readonly jar: CookieJar;
  readonly id: string;
  readonly verifier: string;
}

describe('admin sign-in with a passkey (#623, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let consoleKey: ClientAssertionKey | undefined;
  let realm = { id: '', issuer: '' };

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    consoleKey = await clientAssertionKey();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      WEBAUTHN_ENABLED: 'true',
      // An admin token is issued only with a DPoP proof (#520).
      DPOP_ENABLED: 'true',
    });
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  beforeEach(async (ctx) => {
    if (!dockerUp || booted === undefined || consoleKey === undefined) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    const row = await booted.app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!row?.issuer) throw new Error('default realm missing');
    realm = { id: row.id, issuer: row.issuer };
    // Only a private_key_jwt client may hold the admin audience (#522).
    await booted.app.repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-private-key-jwt-client',
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: clientJwks(consoleKey),
      name: 'Admin console',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', ...ADMIN_SCOPE_LIST],
      grantTypes: ['authorization_code', 'refresh_token'],
      audience: [ADMIN],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
  }, 120_000);

  /** An admin account with a viewer grant on every realm, its passkey bound. */
  async function admin(email: string, passkey: SoftPasskey): Promise<string> {
    const userId = await registerPasswordAccount(server(), email);
    await server().repositories.userCredentials.create({
      userId,
      realmId: realm.id,
      providerType: 'webauthn',
      externalSub: passkey.credentialId,
      credentialData: passkey.credentialData,
    });
    await server().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: 'viewer' },
      targetRealmId: null,
      createdBy: null,
    });
    return userId;
  }

  /** The path of a redirect, without the realm origin. */
  function locationOf(response: LightMyRequestResponse): string {
    expect([302, 303], response.body).toContain(response.statusCode);
    const location = String(response.headers['location']);
    return location.startsWith(`${ORIGIN}/`)
      ? location.slice(ORIGIN.length)
      : location;
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  async function read(id: string): Promise<StepView> {
    const response = await server().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json();
  }

  /** Answer with a form post from the ceremony page. */
  async function answer(
    signIn: SignIn,
    type: string,
    fields: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(signIn.id);
    const response = await server().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${signIn.id}/answer`,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: signIn.jar.header() ?? '' },
      payload: new URLSearchParams({ type, csrf, ...fields }).toString(),
    });
    signIn.jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** A new sign-in of the admin console at /oauth/authorize, for the admin API. */
  async function authorize(): Promise<SignIn> {
    const jar = new CookieJar();
    const { verifier, challenge } = pkcePair();
    const authorized = await server().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: `openid ${ALL_ADMIN_SCOPES}`,
        resource: ADMIN,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: 'admin-state',
      }).toString()}`,
    });
    jar.absorb(authorized.headers['set-cookie']);
    const path = locationOf(authorized);
    expect(path.startsWith(CEREMONY_PAGE_PREFIX), path).toBe(true);
    return { jar, id: path.slice(CEREMONY_PAGE_PREFIX.length), verifier };
  }

  /** The passkey's answer to the interaction's current `webauthn_get` step. */
  async function assertion(
    signIn: SignIn,
    passkey: SoftPasskey,
    options: Parameters<SoftPasskey['assert']>[1] = {}
  ): Promise<string> {
    const view = await read(signIn.id);
    expect(view.step).toBe(WEBAUTHN_GET);
    const request = view.params?.[WEBAUTHN_GET];
    if (request === undefined)
      throw new Error('the webauthn_get step carries no options');
    return passkey.assert(
      {
        challenge: String(request['challenge']),
        rpId: String(request['rpId']),
      },
      options
    );
  }

  /** The code a finished interaction's redirect carries, through the recovery set and consent. */
  async function codeOf(
    signIn: SignIn,
    response: LightMyRequestResponse
  ): Promise<string> {
    let current = response;
    let location = formAnswerTarget(current);
    // The first sign-in that proves the passkey shows the account its recovery set.
    if (
      !location.startsWith(REDIRECT_URI) &&
      (await read(signIn.id)).step === RECOVERY_CODES
    ) {
      current = await answer(signIn, RECOVERY_CODES, { acknowledged: 'true' });
      location = formAnswerTarget(current);
    }
    if (!location.startsWith(REDIRECT_URI)) {
      const path = locationOf(current);
      const consentId = path.slice(CEREMONY_PAGE_PREFIX.length);
      expect((await read(consentId)).step).toBe(CONSENT);
      // Remembered: a refresh token is issued only beside a stored consent.
      const allowed = await answer({ ...signIn, id: consentId }, CONSENT, {
        decision: 'allow',
        remember: 'true',
      });
      location = leavePageTarget(allowed);
    }
    const callback = new URL(location);
    expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT_URI);
    const code = callback.searchParams.get('code');
    if (code === null) throw new Error(`no code at ${location}`);
    return code;
  }

  /** A token request of the admin console, with a DPoP proof of `key`. */
  async function tokenRequest(
    form: Record<string, string>,
    key: DpopTestKey
  ): Promise<LightMyRequestResponse> {
    if (consoleKey === undefined) throw new Error('no client key');
    const proof = await dpopProof(key, {
      method: 'POST',
      url: `${realm.issuer}/oauth/token`,
    });
    return server().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { ...FORM, dpop: proof },
      payload: new URLSearchParams({
        ...form,
        client_id: CLIENT_ID,
        ...(await clientAssertionFields(consoleKey, CLIENT_ID, realm.issuer)),
      }).toString(),
    });
  }

  it('gives a passkey sign-in that verified the user the admin scopes its grants allow, and refreshes them without a new passkey', async () => {
    const passkey = softPasskey(RP_ID);
    const userId = await admin('passkey-admin@example.test', passkey);
    const signIn = await authorize();
    const signedIn = await answer(signIn, WEBAUTHN_GET, {
      webauthn_response: await assertion(signIn, passkey),
    });
    expect(signedIn.statusCode, signedIn.body).toBe(303);
    const code = await codeOf(signIn, signedIn);
    const key = await dpopTestKey();

    const issued = await tokenRequest(
      {
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: signIn.verifier,
      },
      key
    );
    expect(issued.statusCode, issued.body).toBe(200);
    const body = issued.json<{
      access_token: string;
      id_token: string;
      refresh_token: string;
      scope: string;
      token_type: string;
    }>();
    // A viewer grant reaches the read class only: the write scopes are withheld.
    expect(body).toMatchObject({
      scope: 'openid qauth:admin:read',
      token_type: 'DPoP',
    });
    expect(decodeJwtClaims(body.access_token)).toMatchObject({
      sub: userId,
      aud: ADMIN,
      scope: 'openid qauth:admin:read',
      cnf: { jkt: key.thumbprint },
    });
    expect(decodeJwtClaims(body.id_token)['amr']).toEqual(['pop', 'mfa']);

    // The refresh asks for no passkey: the family carries the sign-in's amr.
    const refreshed = await tokenRequest(
      { grant_type: 'refresh_token', refresh_token: body.refresh_token },
      key
    );
    expect(refreshed.statusCode, refreshed.body).toBe(200);
    expect(refreshed.json()).toMatchObject({
      scope: 'openid qauth:admin:read',
    });
  });

  it('signs in no one with a passkey that did not verify the user', async () => {
    const passkey = softPasskey(RP_ID);
    await admin('unverified-admin@example.test', passkey);
    const signIn = await authorize();
    const refused = await answer(signIn, WEBAUTHN_GET, {
      webauthn_response: await assertion(signIn, passkey, {
        userVerified: false,
      }),
    });
    // The step stays: no code, so no token of any scope.
    expect(refused.statusCode, refused.body).toBe(303);
    expect(locationOf(refused).startsWith(REDIRECT_URI)).toBe(false);
    expect((await read(signIn.id)).step).toBe(WEBAUTHN_GET);
  });
});
