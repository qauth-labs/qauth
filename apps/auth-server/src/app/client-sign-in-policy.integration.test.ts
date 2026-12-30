import { stepUrn } from '@qauth-labs/shared-interaction-contract';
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
  answerPasswordSignIn,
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
  type PemKeyPair,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';
import { ADMIN_SCOPE_LIST } from './helpers/admin-scopes';

/**
 * A CLIENT'S OWN SIGN-IN POLICY (#1511, ADR-020 §2 B), set through the admin
 * API and read by the server, against a real Postgres and Redis:
 *
 * - A client that requires MFA, in a realm where it is optional, gets MFA;
 *   another client of the realm does not.
 * - A value looser than the realm's is refused, by the save, its preview and
 *   its approval, and nothing is stored.
 * - A stricter value is a write; loosening the client's policy needs
 *   `qauth:admin:security` and an approval.
 * - A realm tightened later still bounds the client.
 * - A browser session that did not meet the client's own policy gives it no
 *   code: the person signs in again, under that policy.
 *
 * How the two policies combine, member by member, is `effective-policy.test.ts`'s
 * and `client-sign-in.test.ts`'s.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ADMIN = API_FAMILY_AUDIENCES.admin;
const ALL_ADMIN_SCOPES = ADMIN_SCOPE_LIST.join(' ');
const MERGE_PATCH = 'application/merge-patch+json';
const STRICT = 'strict-app';
const PLAIN = 'plain-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email'];
const EMAIL = 'client-policy-owner@example.test';
const TOTP_SETUP = stepUrn('totp_setup');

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

describe('the sign-in policy of a client (#1511, real containers)', () => {
  let booted: BootedAuthServer | undefined;
  let test: TestApprovalFactor;
  let realm = { id: '', issuer: '' };
  /** The row id of the client whose policy the tests set. */
  let strictId = '';

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer(
      { ...baseEnvironment(infra, jwt), ...ADMIN_LISTENER_ENVIRONMENT },
      // The server's own operation registry and admin routes.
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
    // Imported once the boot reset the modules, as the engine is.
    const { createTestApprovalFactor } =
      await import('../testing/approval-factor');
    test = createTestApprovalFactor();
    const found = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!found?.issuer) throw new Error('default realm missing');
    realm = { id: found.id, issuer: found.issuer };
    const userId = await registerPasswordAccount(app(), EMAIL);
    for (const clientId of [STRICT, PLAIN]) {
      const client = await app().repositories.oauthClients.create({
        realmId: realm.id,
        clientId,
        clientSecretHash: 'unused-public-client',
        tokenEndpointAuthMethod: 'none',
        name: clientId,
        redirectUris: [REDIRECT_URI],
        scopes: SCOPES,
        grantTypes: ['authorization_code', 'refresh_token'],
        enabled: true,
        requirePkce: true,
        // Its redirect URI receives authorization errors.
        provisionedByOperator: true,
      });
      await app().repositories.oauthConsents.upsertGrant(
        realm.id,
        userId,
        client.id,
        SCOPES
      );
      if (clientId === STRICT) strictId = client.id;
    }
  }, 120_000);

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  function admin(): FastifyInstance {
    if (!booted?.admin) throw new Error('admin listener not booted');
    return booted.admin;
  }

  type Admin = Awaited<ReturnType<typeof adminWith>>;

  /** An admin of the default realm with `role` on it: its token and its account as an approver. */
  async function adminWith(
    role: 'viewer' | 'editor' | 'security-admin',
    scope = ALL_ADMIN_SCOPES
  ) {
    const userId = (
      await app().repositories.users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      )
    ).id;
    await app().repositories.adminGrants.create({
      userId,
      role: { kind: 'built-in', name: role },
      targetRealmId: realm.id,
      createdBy: null,
    });
    const token = await signBoundAccessToken(app(), realm, {
      sub: userId,
      clientId: 'admin-console',
      aud: ADMIN,
      scope,
    });
    return {
      userId,
      token,
      approver: { realmId: realm.id, accountId: userId },
    };
  }

  const realmPath = () => `/admin/v1-rc.0/realms/${realm.id}`;

  /** A call with `token` under the `DPoP` scheme and a fresh proof of its key (#520). */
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

  /** File an approval for `operation` and approve it with the requester's passkey. */
  async function approved(
    requester: Admin,
    operation: string,
    params: Record<string, string>,
    body?: unknown
  ): Promise<string> {
    const filed = await send(
      'POST',
      `${realmPath()}/approvals`,
      requester.token,
      {
        operation,
        params,
        ...(body === undefined ? {} : { body }),
        reason: 'The operator asked for it in ticket OPS-1511.',
      }
    );
    expect(filed.statusCode, filed.body).toBe(201);
    const approvalId = filed.json<{ id: string }>().id;
    const engine = await import('./admin/approvals/engine');
    const decision = {
      realmId: realm.id,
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
    return approvalId;
  }

  /** A JSON Merge Patch of `path`, naming the ETag `versionOf` answers now. */
  async function patch(
    path: string,
    versionOf: string,
    token: string,
    body: unknown,
    headers: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const read = await send('GET', versionOf, token);
    expect(read.statusCode, read.body).toBe(200);
    return send('PATCH', path, token, JSON.stringify(body), {
      'content-type': MERGE_PATCH,
      'if-match': String(read.headers['etag']),
      ...headers,
    });
  }

  const clientPath = () => `${realmPath()}/clients/${strictId}`;
  const patchClient = (
    by: Admin,
    signInPolicy: unknown,
    headers?: Record<string, string>
  ) => patch(clientPath(), clientPath(), by.token, { signInPolicy }, headers);

  /** Tighten the realm's own sign-in policy: a write, saved at once. */
  async function tightenRealm(by: Admin, signIn: unknown): Promise<void> {
    const saved = await patch(
      `${realmPath()}/policies`,
      realmPath(),
      by.token,
      { signIn }
    );
    expect(saved.statusCode, saved.body).toBe(200);
  }

  async function storedPolicy(): Promise<unknown> {
    const { rows } = await app().dbPool.query<{ sign_in_policy: unknown }>(
      'SELECT sign_in_policy FROM oauth_clients WHERE id = $1',
      [strictId]
    );
    return rows[0]?.sign_in_policy;
  }

  /** `/oauth/authorize` for `clientId`, from the browser holding `jar`. */
  async function authorize(
    clientId: string,
    jar: CookieJar,
    extra: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const cookie = jar.header();
    const response = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        state: 'client-policy-state',
        ...extra,
      }).toString()}`,
      headers: cookie === undefined ? {} : { cookie },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Where a new sign-in to `clientId` with the right password leads: a step, or the client. */
  async function afterPassword(
    clientId: string,
    jar = new CookieJar()
  ): Promise<string> {
    const opened = await authorize(clientId, jar);
    const browser = {
      jar,
      interactionId: interactionIdOf(opened, 'the authorization request'),
    };
    const signedIn = await answerPasswordSignIn(app(), browser, EMAIL);
    expect(signedIn.statusCode, signedIn.body).toBe(200);
    const answer = signedIn.json<InteractionAnswerResult>();
    return answer.result === 'step' ? answer.interaction.step : 'signed in';
  }

  /** What an authorization request on a live session got: `code`, or the error. */
  function callbackOf(response: LightMyRequestResponse): string {
    const callback = new URL(String(response.headers['location']));
    expect(`${callback.origin}${callback.pathname}`).toBe(REDIRECT_URI);
    return (
      callback.searchParams.get('error') ??
      (callback.searchParams.has('code') ? 'code' : '')
    );
  }

  // Acceptance criterion of #1511: a client that requires MFA in a realm where
  // it is optional gets MFA.
  it('asks MFA for a client that requires it in a realm where it is optional, and not for another client', async () => {
    const editor = await adminWith('editor');
    await tightenRealm(editor, { mfa: 'optional' });
    expect(await afterPassword(STRICT)).toBe('signed in');

    // Asking for more is a write: an editor saves it with no approval.
    const saved = await patchClient(editor, { mfa: 'required' });
    expect(saved.statusCode, saved.body).toBe(200);
    expect(saved.json()).toMatchObject({
      signInPolicy: {
        methods: null,
        mfa: 'required',
        passkeyFirst: null,
        stepUp: { freshSignInSeconds: null },
      },
    });

    // The account has no second factor: the sign-in asks it to set one up.
    expect(await afterPassword(STRICT)).toBe(TOTP_SETUP);
    expect(await afterPassword(PLAIN)).toBe('signed in');
  });

  // Acceptance criterion of #1511: a client value looser than the realm's is
  // refused.
  it('refuses a value looser than the realm’s, in the save, the preview and the approval, and stores nothing', async () => {
    const security = await adminWith('security-admin');
    await tightenRealm(security, {
      methods: ['password', 'passkey'],
      mfa: 'required',
      stepUp: { freshSignInSeconds: 60 },
    });
    const looser = {
      methods: ['password', 'wallet'],
      mfa: 'optional',
      stepUp: { freshSignInSeconds: 120 },
    };
    const body = { signInPolicy: looser };

    const answers = [
      await patchClient(security, looser),
      await send(
        'POST',
        `${clientPath()}/preview`,
        security.token,
        JSON.stringify(body),
        {
          'content-type': MERGE_PATCH,
        }
      ),
      await send('POST', `${realmPath()}/approvals`, security.token, {
        operation: 'clients.update',
        params: { clientId: strictId },
        body,
        reason: 'The operator asked for it in ticket OPS-1511.',
      }),
    ];
    for (const refused of answers) {
      expect(refused.statusCode, refused.body).toBe(422);
      expect(refused.json()).toMatchObject({ code: 'unprocessable_content' });
    }
    expect(
      answers[0]
        ?.json<{ errors: { pointer: string }[] }>()
        .errors.map(({ pointer }) => pointer)
        .sort()
    ).toEqual([
      '/signInPolicy/methods',
      '/signInPolicy/mfa',
      '/signInPolicy/stepUp/freshSignInSeconds',
    ]);
    expect(await storedPolicy()).toBeNull();
  });

  // Acceptance criterion of #1511: loosening a client's policy needs
  // qauth:admin:security.
  it('loosens a client’s policy only with qauth:admin:security and an approval', async () => {
    // A security admin's role holds every permission; its token's scopes stop at write.
    const writer = await adminWith(
      'security-admin',
      'qauth:admin:read qauth:admin:write'
    );
    const security = await adminWith('security-admin');
    expect((await patchClient(writer, { mfa: 'required' })).statusCode).toBe(
      200
    );
    const strict = await storedPolicy();

    for (const looser of [null, { mfa: null }, { mfa: 'optional' }]) {
      const refused = await patchClient(writer, looser);
      expect(refused.statusCode, refused.body).toBe(403);
      expect(refused.headers['www-authenticate']).toContain(
        'error="insufficient_scope"'
      );
      expect(refused.headers['www-authenticate']).toContain(
        'qauth:admin:security'
      );
    }
    const unapproved = await patchClient(security, { mfa: null });
    expect(unapproved.statusCode, unapproved.body).toBe(403);
    expect(unapproved.json()).toMatchObject({ code: 'approval_required' });
    expect(await storedPolicy()).toEqual(strict);

    const approvalId = await approved(
      security,
      'clients.update',
      { clientId: strictId },
      { signInPolicy: { mfa: null } }
    );
    const loosened = await patchClient(
      security,
      { mfa: null },
      { 'qauth-approval': approvalId }
    );
    expect(loosened.statusCode, loosened.body).toBe(200);
    expect(await storedPolicy()).toBeNull();
    expect(await afterPassword(STRICT)).toBe('signed in');
  });

  it('holds a client to a realm that was tightened after it', async () => {
    const editor = await adminWith('editor');
    expect((await patchClient(editor, { mfa: 'optional' })).statusCode).toBe(
      200
    );
    expect(await afterPassword(STRICT)).toBe('signed in');
    await tightenRealm(editor, { mfa: 'required' });
    expect(await afterPassword(STRICT)).toBe(TOTP_SETUP);
  });

  it('gives no code on a browser session that does not meet the client’s own policy', async () => {
    const editor = await adminWith('editor');
    expect((await patchClient(editor, { mfa: 'required' })).statusCode).toBe(
      200
    );
    // Signed in with the password alone, as the realm allows.
    const jar = await signInWithPassword(app(), EMAIL);

    expect(callbackOf(await authorize(PLAIN, jar))).toBe('code');
    expect(callbackOf(await authorize(STRICT, jar, { prompt: 'none' }))).toBe(
      'login_required'
    );
    expect(leadsToCeremonyPage(await authorize(STRICT, jar))).toBe(true);
    const { rows } = await app().dbPool.query<{ reason: string }>(
      `SELECT data->>'reason' AS reason FROM events
        WHERE type = 'urn:qauth:event:step_up.required:v1-rc.0' ORDER BY seq`
    );
    expect(new Set(rows.map(({ reason }) => reason))).toEqual(
      new Set(['client_mfa_required'])
    );
    expect(rows.length).toBeGreaterThan(0);

    // Allowing a passkey alone refuses the password session the same way.
    const passkeyOnly = await patchClient(editor, { methods: ['passkey'] });
    expect(passkeyOnly.statusCode, passkeyOnly.body).toBe(200);
    expect(callbackOf(await authorize(STRICT, jar, { prompt: 'none' }))).toBe(
      'login_required'
    );
    expect(callbackOf(await authorize(PLAIN, jar, { prompt: 'none' }))).toBe(
      'code'
    );
  });
});
