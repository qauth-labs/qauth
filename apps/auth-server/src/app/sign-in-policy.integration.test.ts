import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ADMIN_LISTENER_ENVIRONMENT,
  adminCallHeaders,
  signBoundAccessToken,
} from '../testing/admin-dpop';
import type { TestApprovalFactor } from '../testing/approval-factor';
import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  pkcePair,
  provisionRealmKeys,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { leavePageTarget } from '../testing/leave-page';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * THE SIGN-IN POLICY AND THE SELF-REGISTRATION SETTINGS OF A REALM (#696,
 * ADR-020 §2 B and §3), saved through the admin API and read by the server,
 * against a real Postgres and Redis:
 *
 * - A brute-force value past the floor (#1603), and a password minimum below 8, are
 *   refused (422) before any approval is asked, and nothing is stored.
 * - The sign-in engine reads the realm's MFA policy (`signIn.mfa`) on every
 *   round: a change saved between two rounds of one sign-in decides the
 *   next one.
 * - The operator realm keeps passkeys among its sign-in methods (#1504): its
 *   admins sign in with nothing else. Every other realm may turn them off.
 *   How the sign-in follows the methods, passkey-first and the step-up window
 *   is `realm-sign-in-methods.integration.test.ts`'s.
 * - The CIMD lists and the dynamic registration scope ceiling are stored on
 *   the realm row, never in the environment; the denylist refuses a host
 *   the trust policy accepts, and a realm that switched dynamic
 *   registration off refuses it and stops advertising it.
 *
 * The suite boots the real app with the admin listener, the hosted pages and
 * no MFA test policy, so the engines read the realm's.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const MERGE_PATCH = 'application/merge-patch+json';

const ORIGIN = 'https://auth.example.com';
const CLIENT_ID = 'sign-in-policy-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email'];
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const TOTP_SETUP = stepUrn('totp_setup');
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
const IP_A = '203.0.113.10';
const IP_B = '198.51.100.20';

const DISCOVERY_DOCUMENTS = [
  '/.well-known/oauth-authorization-server',
  '/.well-known/openid-configuration',
] as const;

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

interface SignIn {
  readonly jar: CookieJar;
  readonly ip: string;
  readonly id: string;
}

describe('the sign-in policy and the self-registration settings of a realm (#696, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, jwt),
        ...ADMIN_LISTENER_ENVIRONMENT,
        REGISTER_CLIENT_RATE_LIMIT: '1000',
      },
      // The server's own operation registry and admin routes; no MFA test
      // policy, so the engines read the realm's.
      { adminListener: async () => ({}) }
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
  }, 120_000);

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  async function operatorRealm(): Promise<{ id: string; issuer: string }> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm?.issuer) throw new Error('default realm missing');
    return { id: realm.id, issuer: realm.issuer };
  }

  /** A realm of the test's own on `<name>.example.com`, with its keys. */
  async function tenant(name: string): Promise<{ id: string; host: string }> {
    const host = `${name}.example.com`;
    const { realm } = await app().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${host}`, enabled: true },
      host
    );
    await provisionRealmKeys(app(), name);
    return { id: realm.id, host };
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An operator-realm admin with `role` on `realmId`: its token and its account as an approver. */
  async function adminWith(realmId: string, role: 'editor' | 'security-admin') {
    const operator = await operatorRealm();
    const userId = (
      await app().repositories.users.create(
        { realmId: operator.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realmId,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), operator, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope: ALL_ADMIN_SCOPES,
    });
    return {
      userId,
      token,
      approver: { realmId: operator.id, accountId: userId },
    };
  }

  const realmPath = (realmId: string) => `/admin/v1-rc.0/realms/${realmId}`;

  async function send(
    method: 'GET' | 'POST' | 'PATCH',
    url: string,
    token: string,
    payload?: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return admin().inject({
      method,
      url,
      headers: { ...(await adminCallHeaders(token, method, url)), ...headers },
      ...(payload === undefined
        ? {}
        : { payload: payload as Record<string, unknown> }),
    });
  }

  async function etagOf(realmId: string, token: string): Promise<string> {
    const response = await send('GET', realmPath(realmId), token);
    expect(response.statusCode, response.body).toBe(200);
    return response.headers['etag'] as string;
  }

  /** A policy patch, a JSON Merge Patch against the realm's current ETag. */
  async function patch(
    realmId: string,
    token: string,
    body: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    return send(
      'PATCH',
      `${realmPath(realmId)}/policies`,
      token,
      JSON.stringify(body),
      {
        'content-type': MERGE_PATCH,
        'if-match': await etagOf(realmId, token),
        ...headers,
      }
    );
  }

  /** A security patch end to end: filed, approved by the requester's passkey, and sent. */
  async function approvedPatch(
    realmId: string,
    requester: Admin,
    body: unknown
  ) {
    const filed = await send(
      'POST',
      `${realmPath(realmId)}/approvals`,
      requester.token,
      {
        operation: 'realms.policies.update',
        body,
      }
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId,
      approvalId,
      approver: requester.approver,
      sessionIssuedAtMs: Date.now(),
    };
    const { challenge } = await engine.startApproval(
      app(),
      test.factor,
      decision
    );
    await engine.completeApproval(app(), test.factor, {
      ...decision,
      response: test.answer(challenge, requester.approver),
    });
    return patch(realmId, requester.token, body, {
      'qauth-approval': approvalId,
    });
  }

  /** The realm row as stored: its policy document, its scope ceiling and its counter. */
  async function row(realmId: string) {
    const { rows } = await app().dbPool.query<{
      policies: {
        registration?: Record<string, unknown>;
        signIn?: Record<string, unknown>;
      };
      dynamic_registration_allowed_scopes: string[];
      policies_version: number;
    }>(
      `SELECT policies, dynamic_registration_allowed_scopes, policies_version
         FROM realms WHERE id = $1`,
      [realmId]
    );
    const found = rows[0];
    if (found === undefined) throw new Error(`no realm ${realmId}`);
    return found;
  }

  function pointers(response: LightMyRequestResponse): string[] {
    return response
      .json<{ errors: { pointer: string }[] }>()
      .errors.map((error) => error.pointer)
      .sort();
  }

  // ── The floors ───────────────────────────────────────────────────────────

  it('refuses a brute-force value past the floor and a password minimum below 8, before any approval, and stores nothing', async () => {
    const realm = await tenant('alpha');
    const security = await adminWith(realm.id, 'security-admin');
    const before = await row(realm.id);

    const bruteForce = await patch(realm.id, security.token, {
      bruteForce: { maxAttempts: 6, lockoutSeconds: 899 },
    });
    expect(bruteForce.statusCode, bruteForce.body).toBe(422);
    expect(bruteForce.json()).toMatchObject({ code: 'unprocessable_content' });
    expect(pointers(bruteForce)).toEqual([
      '/bruteForce/lockoutSeconds',
      '/bruteForce/maxAttempts',
    ]);
    // The two settings that mean nothing on the ladder are no settings any more.
    for (const removed of [{ enabled: false }, { windowSeconds: 900 }]) {
      const refused = await patch(realm.id, security.token, {
        bruteForce: removed,
      });
      expect(refused.statusCode, refused.body).toBe(400);
    }

    const password = await patch(realm.id, security.token, {
      password: { minLength: 7 },
    });
    expect(password.statusCode, password.body).toBe(422);
    expect(pointers(password)).toEqual(['/password/minLength']);

    // The preview refuses them the same way.
    const previewed = await send(
      'POST',
      `${realmPath(realm.id)}/policies/preview`,
      security.token,
      JSON.stringify({ password: { minLength: 7 } }),
      { 'content-type': MERGE_PATCH }
    );
    expect(previewed.statusCode, previewed.body).toBe(422);
    expect(await row(realm.id)).toEqual(before);

    // A stricter ladder saves at once. The floor itself is a value: going back
    // to it is a loosening, saved once approved.
    const stricter = { bruteForce: { maxAttempts: 3, lockoutSeconds: 3_600 } };
    const tightened = await patch(realm.id, security.token, stricter);
    expect(tightened.statusCode, tightened.body).toBe(200);
    expect((await row(realm.id)).policies).toMatchObject(stricter);
    const floor = {
      bruteForce: { maxAttempts: 5, lockoutSeconds: 900 },
      password: { minLength: 8 },
    };
    const unapproved = await patch(realm.id, security.token, floor);
    expect(unapproved.statusCode, unapproved.body).toBeGreaterThanOrEqual(400);
    expect((await row(realm.id)).policies).toMatchObject(stricter);
    const atFloor = await approvedPatch(realm.id, security, floor);
    expect(atFloor.statusCode, atFloor.body).toBe(200);
    expect((await row(realm.id)).policies).toMatchObject(floor);
  });

  // ── The sign-in methods (#1504) ──────────────────────────────────────────

  it('keeps passkeys in the operator realm, and lets any other realm turn them off', async () => {
    const operator = await operatorRealm();
    const withoutPasskeys = {
      signIn: { methods: ['password', 'wallet', 'upstream'] },
    };
    const operatorSecurity = await adminWith(operator.id, 'security-admin');
    const before = await row(operator.id);

    // Its admins sign in and approve with passkeys only: refused before any
    // approval, and by the preview, with nothing stored.
    const refused = await patch(
      operator.id,
      operatorSecurity.token,
      withoutPasskeys
    );
    expect(refused.statusCode, refused.body).toBe(422);
    expect(refused.json()).toMatchObject({ code: 'unprocessable_content' });
    expect(pointers(refused)).toEqual(['/signIn/methods']);
    const previewed = await send(
      'POST',
      `${realmPath(operator.id)}/policies/preview`,
      operatorSecurity.token,
      JSON.stringify(withoutPasskeys),
      { 'content-type': MERGE_PATCH }
    );
    expect(previewed.statusCode, previewed.body).toBe(422);
    expect(pointers(previewed)).toEqual(['/signIn/methods']);
    expect(await row(operator.id)).toEqual(before);

    const realm = await tenant('gamma');
    const editor = await adminWith(realm.id, 'editor');
    const saved = await patch(realm.id, editor.token, withoutPasskeys);
    expect(saved.statusCode, saved.body).toBe(200);
    expect((await row(realm.id)).policies.signIn?.['methods']).toEqual(
      expect.arrayContaining(['password', 'wallet', 'upstream'])
    );
    expect((await row(realm.id)).policies.signIn?.['methods']).not.toContain(
      'passkey'
    );
  });

  // ── The MFA policy, read on every round ──────────────────────────────────

  describe('the MFA policy', () => {
    const EMAIL = 'mfa-policy-owner@example.test';
    let realmId = '';

    beforeEach(async () => {
      realmId = (await operatorRealm()).id;
      const client = await app().repositories.oauthClients.create({
        realmId,
        clientId: CLIENT_ID,
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name: 'Sign-in policy app',
        redirectUris: [REDIRECT_URI],
        scopes: SCOPES,
        grantTypes: ['authorization_code', 'refresh_token'],
        enabled: true,
        requirePkce: true,
        provisionedByOperator: true,
      });
      const userId = await registerPasswordAccount(app(), EMAIL);
      await app().repositories.oauthConsents.upsertGrant(
        realmId,
        userId,
        client.id,
        SCOPES
      );
    });

    function locationOf(response: LightMyRequestResponse): string {
      expect([302, 303], response.body).toContain(response.statusCode);
      const location = String(response.headers['location']);
      return location.startsWith(`${ORIGIN}/`)
        ? location.slice(ORIGIN.length)
        : location;
    }

    async function stepOf(id: string): Promise<{ step: string; csrf: string }> {
      const response = await app().inject({
        method: 'GET',
        url: `${INTERACTION_API_PREFIX}/${id}`,
      });
      expect(response.statusCode, response.body).toBe(200);
      return response.json();
    }

    async function answer(
      signIn: SignIn,
      type: string,
      fields: Record<string, string>
    ): Promise<LightMyRequestResponse> {
      const { csrf } = await stepOf(signIn.id);
      const response = await app().inject({
        method: 'POST',
        remoteAddress: signIn.ip,
        url: `${INTERACTION_API_PREFIX}/${signIn.id}/answer`,
        headers: { ...FORM, ...SAME_ORIGIN, cookie: signIn.jar.header() ?? '' },
        payload: new URLSearchParams({ type, csrf, ...fields }).toString(),
      });
      signIn.jar.absorb(response.headers['set-cookie']);
      return response;
    }

    /** A new sign-in, answered as far as the identifier: the password is its next round. */
    async function identified(ip: string): Promise<SignIn> {
      const jar = new CookieJar();
      const authorized = await app().inject({
        method: 'GET',
        remoteAddress: ip,
        url: `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: CLIENT_ID,
          redirect_uri: REDIRECT_URI,
          scope: SCOPES.join(' '),
          code_challenge: pkcePair().challenge,
          code_challenge_method: 'S256',
          state: 'mfa-policy-state',
        }).toString()}`,
      });
      jar.absorb(authorized.headers['set-cookie']);
      const path = locationOf(authorized);
      expect(path.startsWith(CEREMONY_PAGE_PREFIX), path).toBe(true);
      const signIn: SignIn = {
        jar,
        ip,
        id: path.slice(CEREMONY_PAGE_PREFIX.length),
      };
      const answered = await answer(signIn, IDENTIFIER, { login_hint: EMAIL });
      expect(answered.statusCode, answered.body).toBe(303);
      expect((await stepOf(signIn.id)).step).toBe(PASSWORD);
      return signIn;
    }

    // Acceptance criterion of #696: the engine reads a changed MFA policy
    // on the next round.
    it('reads a policy an admin saved between two rounds of one sign-in on the next round', async () => {
      const editor = await adminWith(realmId, 'editor');
      const security = await adminWith(realmId, 'security-admin');

      // Tightened while the sign-in waits for its password: a write.
      const first = await identified(IP_A);
      const tightened = await patch(realmId, editor.token, {
        signIn: { mfa: 'required' },
      });
      expect(tightened.statusCode, tightened.body).toBe(200);
      const asked = await answer(first, PASSWORD, { password: E2E_PASSWORD });
      expect(asked.statusCode, asked.body).toBe(303);
      // The account has no second factor: the round asks it to set one up.
      expect((await stepOf(first.id)).step).toBe(TOTP_SETUP);

      // Loosened back while another sign-in waits: approved, then read.
      const second = await identified(IP_B);
      const loosened = await approvedPatch(realmId, security, {
        signIn: { mfa: 'off' },
      });
      expect(loosened.statusCode, loosened.body).toBe(200);
      const done = await answer(second, PASSWORD, { password: E2E_PASSWORD });
      // The consent is stored: the sign-in leaves for the client at once.
      expect(leavePageTarget(done).startsWith(REDIRECT_URI)).toBe(true);
    });
  });

  // ── Self-registration ────────────────────────────────────────────────────

  describe('self-registration', () => {
    function register(host: string, scope: string) {
      return app().inject({
        method: 'POST',
        url: '/oauth/register',
        headers: { host, 'content-type': 'application/json' },
        payload: {
          client_name: 'Self-registration client',
          redirect_uris: [REDIRECT_URI],
          grant_types: ['authorization_code'],
          response_types: ['code'],
          token_endpoint_auth_method: 'none',
          scope,
        },
      });
    }

    async function discovery(host: string): Promise<Record<string, unknown>[]> {
      return Promise.all(
        DISCOVERY_DOCUMENTS.map(async (url) => {
          const response = await app().inject({
            method: 'GET',
            url,
            headers: { host },
          });
          expect(response.statusCode, response.body).toBe(200);
          return response.json<Record<string, unknown>>();
        })
      );
    }

    // Acceptance criterion of #696: the CIMD lists and the DCR scope ceiling
    // are saved to the realm row, not to the environment.
    it('stores the CIMD lists and the scope ceiling on the realm row, never in the environment', async () => {
      const realm = await tenant('beta');
      const security = await adminWith(realm.id, 'security-admin');
      const environment = { ...process.env };

      const saved = await approvedPatch(realm.id, security, {
        registration: {
          dynamicRegistrationAllowedScopes: ['openid'],
          cimd: {
            trustPolicy: 'allowlist',
            trustedDomains: ['*.example.org'],
            deniedDomains: ['bad.example.org'],
          },
        },
      });
      expect(saved.statusCode, saved.body).toBe(200);

      const stored = await row(realm.id);
      expect(stored.dynamic_registration_allowed_scopes).toEqual(['openid']);
      expect(stored.policies.registration).toMatchObject({
        cimd: {
          trustPolicy: 'allowlist',
          trustedDomains: ['*.example.org'],
          deniedDomains: ['bad.example.org'],
        },
      });
      expect(process.env).toEqual(environment);

      // The server reads them from the row: the ceiling caps a registration.
      app().realmHostCache.clear();
      const registered = await register(realm.host, 'openid email');
      expect(registered.statusCode, registered.body).toBe(201);
      expect(registered.json<{ scope?: string }>().scope).toBe('openid');

      // Another realm of the deployment keeps the environment's seeds.
      const other = await tenant('gamma');
      expect((await row(other.id)).policies.registration).toMatchObject({
        cimd: { deniedDomains: [] },
      });
    });

    it('refuses a registration and leaves the endpoint out of discovery while a realm switched it off', async () => {
      const realm = await tenant('delta');
      const editor = await adminWith(realm.id, 'editor');
      for (const document of await discovery(realm.host)) {
        expect(document['registration_endpoint']).toBe(
          `https://${realm.host}/oauth/register`
        );
      }

      // Switching it off is a tightening: a write, saved at once.
      const off = await patch(realm.id, editor.token, {
        registration: { dynamicRegistrationEnabled: false },
      });
      expect(off.statusCode, off.body).toBe(200);
      expect((await row(realm.id)).policies.registration).toMatchObject({
        dynamicRegistrationEnabled: false,
      });

      // The endpoint reads the row it loads: refused at once.
      const refused = await register(realm.host, 'openid');
      expect(refused.statusCode, refused.body).toBe(403);
      const { rows } = await app().dbPool.query<{ count: string }>(
        'SELECT count(*) FROM oauth_clients WHERE realm_id = $1',
        [realm.id]
      );
      expect(Number(rows[0]?.count)).toBe(0);

      // Discovery reads the resolver's row, once it is read again.
      app().realmHostCache.clear();
      for (const document of await discovery(realm.host)) {
        expect(document).not.toHaveProperty('registration_endpoint');
      }
      // The default realm is untouched.
      for (const document of await discovery('auth.example.com')) {
        expect(document['registration_endpoint']).toBe(
          'https://auth.example.com/oauth/register'
        );
      }
    });
  });
});
