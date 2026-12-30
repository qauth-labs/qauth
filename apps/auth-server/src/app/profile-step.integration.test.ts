import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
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
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { leavePageTarget } from '../testing/leave-page';
import { API_FAMILY_AUDIENCES } from './api-conventions/families';

/**
 * THE PERSON'S PROFILE DETAILS (#1506; ADR-020 fork E, §3 and its appendix's
 * "Profile completion"; `graphs/flows/core/profile-completion`), end to end
 * against real Postgres and Redis. One case per acceptance criterion:
 *
 * - an account that lacks a required field is asked once, and the next
 *   sign-in does not ask;
 * - a value the validators refuse is refused by the server, with the field
 *   named;
 * - a field only an admin edits never appears in the step, and an answer for
 *   it is refused;
 * - an admin's `complete_profile` is served at the next sign-in, and refused
 *   while the realm's schema has no field the person edits;
 * - a sign-up asks for a required and an optional field, and an optional one
 *   may stay empty.
 *
 * A first sign-in through an upstream provider is in
 * `upstream-sign-in.integration.test.ts`, beside the provider it needs.
 *
 * Every answer here is a plain form post, as a page without JavaScript sends
 * it, but where a case says JSON.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const CLIENT_ID = 'profile-notes-app';
const REDIRECT_URI = 'https://client.example.com/callback';
/** A public key the client authenticates with; no test here reaches the token endpoint. */
const CLIENT_JWKS = {
  keys: [
    {
      kty: 'OKP',
      crv: 'Ed25519',
      x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
    },
  ],
};
const EMAIL = 'profile-person@example.test';
const NEW_EMAIL = 'new-profile-person@example.test';
/** The new account's password: long and unusual, so the realm's policy takes it. */
const NEW_PASSWORD_VALUE = 'Quiet-Lantern-Orbit-Meadow-73';
const WRITE_SCOPES = 'qauth:admin:read qauth:admin:write';

const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');
const PROFILE = stepUrn('profile');

/** A required field with a length rule, an optional one, and one only an admin edits. */
const DEPARTMENT = {
  name: 'department',
  label: 'Department',
  help: 'The team you work in.',
  type: 'text',
  required: true,
  editor: 'user',
  validators: [{ kind: 'length', min: 2, max: 16 }],
};
const NICKNAME = {
  name: 'nickname',
  label: 'Nickname',
  help: null,
  type: 'text',
  required: false,
  editor: 'user',
  validators: [],
};
const BADGE = {
  name: 'badge',
  label: 'Badge',
  help: null,
  type: 'text',
  required: true,
  editor: 'admin',
  validators: [],
};

interface ProfileParams {
  readonly purpose: string;
  readonly fields: readonly {
    readonly name: string;
    readonly required: boolean;
  }[];
  readonly rejected?: readonly {
    readonly field: string;
    readonly code: string;
  }[];
}

describe('the person’s profile details (#1506, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  /** The codes mailed to each address, in order. */
  const codes = new Map<string, string[]>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        ...ADMIN_LISTENER_ENVIRONMENT,
        REGISTRATION_RATE_LIMIT: '10000',
      },
      // The server's own operation registry and admin routes.
      { adminListener: async () => ({}) }
    );
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realm,
      to,
      mail: EngineMail,
      context
    ) => {
      if (mail.template === 'code')
        codes.set(to, [...(codes.get(to) ?? []), mail.code]);
      return original(realm, to, mail, context);
    };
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
    const { app } = booted;
    await resetE2eState(app);
    codes.clear();
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
    await app.repositories.oauthClients.create({
      realmId,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused',
      // A first-party client authenticates with a private key (ADR-017 Decision 2).
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: CLIENT_JWKS,
      name: 'Profile notes app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid', 'email'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    // First-party, so a sign-in that owes nothing more ends in its code with
    // no consent screen, and allowed to start a registration (#640).
    await app.dbPool.query(
      `UPDATE oauth_clients
          SET first_party_profile = 'web_redirect', first_party_reason = 'The profile tests.',
              hosted_flows = '["register"]'::jsonb
        WHERE client_id = $1`,
      [CLIENT_ID]
    );
  }, 120_000);

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /** Set the realm's policies `update`, as an admin does (#516). */
  async function realmPolicies(
    update: Record<string, Record<string, unknown>>
  ): Promise<void> {
    const current = await server().policyStore.get(realmId);
    if (current === undefined) throw new Error('no policies for the realm');
    await server().policyStore.update(realmId, update, {
      expectedVersion: current.version,
    });
    server().realmHostCache.clear();
  }

  const profileFields = (...fields: readonly object[]) =>
    realmPolicies({ userProfile: { fields: [...fields] } });

  /** `/oauth/authorize` from the browser holding `jar`, to the ceremony page it starts. */
  async function authorize(
    jar: CookieJar,
    extra: Record<string, string> = {}
  ): Promise<string> {
    const response = await server().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: 'openid email',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        state: 'profile-state',
        ...extra,
      }).toString()}`,
      headers:
        jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(response.headers['set-cookie']);
    expect(response.statusCode, response.body).toBe(302);
    const { pathname } = new URL(String(response.headers['location']), ORIGIN);
    expect(pathname.startsWith(CEREMONY_PAGE_PREFIX), pathname).toBe(true);
    return pathname.slice(CEREMONY_PAGE_PREFIX.length);
  }

  /** The step read, as the ceremony app's server makes it: the id alone, no cookie. */
  async function read(id: string) {
    const response = await server().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}`,
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<{
      step: string;
      csrf: string;
      params: Record<string, ProfileParams>;
      error?: string;
    }>();
  }

  /** The profile step of the interaction `id`, which must be at it. */
  async function profileStep(
    id: string
  ): Promise<ProfileParams & { readonly error?: string }> {
    const { step, params, error } = await read(id);
    expect(step).toBe(PROFILE);
    return {
      ...(params[PROFILE] as ProfileParams),
      ...(error === undefined ? {} : { error }),
    };
  }

  /** The step's personal data, as the page's script reads it. */
  async function personal(
    jar: CookieJar,
    id: string
  ): Promise<Record<string, unknown>> {
    const response = await server().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${id}/personal`,
      headers: { cookie: jar.header() ?? '' },
    });
    expect(response.statusCode, response.body).toBe(200);
    return (
      response.json<{ data: Record<string, Record<string, unknown>> }>().data[
        PROFILE
      ] ?? {}
    );
  }

  /** Answer the current step from the ceremony page: a form post, or JSON when `values` is given. */
  async function answer(
    jar: CookieJar,
    id: string,
    type: string,
    fields: Record<string, string>,
    values?: Record<string, unknown>
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(id);
    const json = values !== undefined;
    const response = await server().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${id}/answer`,
      headers: {
        'content-type': json
          ? 'application/json'
          : 'application/x-www-form-urlencoded',
        ...(json ? { accept: 'application/json' } : {}),
        origin: ORIGIN,
        'sec-fetch-site': 'same-origin',
        cookie: jar.header() ?? '',
      },
      payload: json
        ? JSON.stringify({ type, csrf, values })
        : new URLSearchParams({ type, csrf, ...fields }).toString(),
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** The profile answer as a page without JavaScript posts it: one `values.<name>` per field. */
  const profileForm = (values: Record<string, string>) =>
    Object.fromEntries(
      Object.entries(values).map(([name, value]) => [`values.${name}`, value])
    );

  /** Assert that an answer completed the sign-in: the leave page, on to the client with a code. */
  function expectCompleted(response: LightMyRequestResponse): void {
    const location = new URL(leavePageTarget(response));
    expect(`${location.origin}${location.pathname}`).toBe(REDIRECT_URI);
    expect(location.searchParams.get('code')).toMatch(/.+/);
  }

  /** Assert that an answer left the browser at the interaction's ceremony page. */
  function expectStays(response: LightMyRequestResponse, id: string): void {
    expect(response.statusCode, response.body).toBe(303);
    const location = new URL(String(response.headers['location']), ORIGIN);
    expect(`${location.origin}${location.pathname}`).toBe(
      `${ORIGIN}${CEREMONY_PAGE_PREFIX}${id}`
    );
  }

  /** A new browser signs in as `email`, up to and including the password. */
  async function signIn(email = EMAIL) {
    const jar = new CookieJar();
    const id = await authorize(jar);
    expectStays(await answer(jar, id, IDENTIFIER, { login_hint: email }), id);
    return {
      jar,
      id,
      response: await answer(jar, id, PASSWORD, { password: E2E_PASSWORD }),
    };
  }

  /** The account's stored values of the schema's fields, with who said them. */
  async function storedValues(userId: string) {
    const { rows } = await server().dbPool.query<{
      attr_key: string;
      source: string;
      attr_value: string;
      verified: boolean;
    }>(
      `SELECT attr_key, source, attr_value, verified FROM user_attributes
        WHERE user_id = $1 AND attr_key <> 'email' ORDER BY attr_key, source`,
      [userId]
    );
    return rows;
  }

  const said = (name: string, value: string) => ({
    attr_key: name,
    source: 'self_reported',
    attr_value: value,
    verified: false,
  });

  /** Wait until a code went to `to`, and return it. */
  async function mailedCode(to: string): Promise<string> {
    const deadline = performance.now() + 5_000;
    while ((codes.get(to)?.length ?? 0) === 0 && performance.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    expect(codes.get(to)).toHaveLength(1);
    return codes.get(to)?.[0] as string;
  }

  it('asks an account that lacks a required field once, and not at the next sign-in', async () => {
    const userId = await registerPasswordAccount(server(), EMAIL, E2E_PASSWORD);
    // A realm with no schema asks nothing.
    expectCompleted((await signIn()).response);
    await profileFields(DEPARTMENT, NICKNAME);

    const { jar, id, response } = await signIn();
    expectStays(response, id);
    const step = await profileStep(id);
    expect(step.purpose).toBe('missing');
    expect(step.fields.map(({ name }) => name)).toEqual([
      'department',
      'nickname',
    ]);
    // Not signed in yet: no session before the details are given.
    expect(await sessionsOf(userId)).toBe(1);

    expectCompleted(
      await answer(jar, id, PROFILE, profileForm({ department: 'Sales' }))
    );
    expect(await storedValues(userId)).toEqual([said('department', 'Sales')]);
    expect(await sessionsOf(userId)).toBe(2);

    expectCompleted((await signIn()).response);
  });

  async function sessionsOf(userId: string): Promise<number> {
    const { rows } = await server().dbPool.query<{ count: string }>(
      'SELECT count(*) AS count FROM sessions WHERE user_id = $1',
      [userId]
    );
    return Number(rows[0]?.count ?? 0);
  }

  it('refuses a value the validators refuse, with the field named, and stores nothing', async () => {
    const userId = await registerPasswordAccount(server(), EMAIL, E2E_PASSWORD);
    await profileFields(DEPARTMENT, NICKNAME);
    const { jar, id } = await signIn();

    expectStays(
      await answer(
        jar,
        id,
        PROFILE,
        profileForm({ department: 'x', nickname: 'Ali' })
      ),
      id
    );
    expect(await profileStep(id)).toMatchObject({
      error: 'profile_rejected',
      rejected: [{ field: 'department', code: 'too_short' }],
    });
    expect(await storedValues(userId)).toEqual([]);
    // What the person typed is theirs alone to read: in the personal read, never in the step's.
    expect(await personal(jar, id)).toMatchObject({
      values: { department: 'x', nickname: 'Ali' },
    });
    expect(JSON.stringify(await read(id))).not.toContain('"Ali"');

    // A required field left empty is refused by its name too.
    expectStays(
      await answer(jar, id, PROFILE, profileForm({ nickname: 'Ali' })),
      id
    );
    expect((await profileStep(id)).rejected).toEqual([
      { field: 'department', code: 'required' },
    ]);
    expect(await storedValues(userId)).toEqual([]);

    expectCompleted(
      await answer(jar, id, PROFILE, profileForm({ department: 'Sales' }))
    );
  });

  it('never shows a field only an admin edits, and refuses an answer for it', async () => {
    const userId = await registerPasswordAccount(server(), EMAIL, E2E_PASSWORD);
    // A field the admin edits is required and missing: that asks the person nothing.
    await profileFields(BADGE, NICKNAME);
    expectCompleted((await signIn()).response);

    await profileFields(DEPARTMENT, BADGE);
    const { jar, id } = await signIn();
    expect((await profileStep(id)).fields.map(({ name }) => name)).toEqual([
      'department',
    ]);
    expect(JSON.stringify(await read(id))).not.toContain('badge');

    expectStays(
      await answer(
        jar,
        id,
        PROFILE,
        profileForm({ department: 'Sales', badge: 'gold' })
      ),
      id
    );
    expect((await profileStep(id)).rejected).toEqual([
      { field: 'badge', code: 'read_only' },
    ]);
    expect(await storedValues(userId)).toEqual([]);
  });

  it('asks for the details an admin asked for at the next sign-in, and clears the action', async () => {
    const userId = await registerPasswordAccount(server(), EMAIL, E2E_PASSWORD);
    const adminId = (
      await server().repositories.users.create(
        { realmId },
        testPrimaryCredential()
      )
    ).id;
    await server().repositories.adminGrants.create({
      userId: adminId,
      role: { kind: 'built-in', name: 'editor' },
      targetRealmId: realmId,
      createdBy: null,
    });
    const token = await signBoundAccessToken(
      server(),
      { id: realmId },
      {
        sub: adminId,
        clientId: 'admin-console',
        aud: API_FAMILY_AUDIENCES.admin,
        scope: WRITE_SCOPES,
      }
    );
    const url = `/admin/v1-rc.0/realms/${realmId}/users/${userId}/required-actions`;
    async function call(method: 'GET' | 'POST', payload?: object) {
      if (!booted?.admin) throw new Error('admin listener not booted');
      return booted.admin.inject({
        method,
        url,
        headers: await adminCallHeaders(token, method, url),
        ...(payload === undefined ? {} : { payload }),
      });
    }

    // No schema, then one the person edits nothing of: no sign-in could ask.
    for (const fields of [[], [BADGE]]) {
      await profileFields(...fields);
      const refused = await call('POST', { action: 'complete_profile' });
      expect(refused.statusCode, refused.body).toBe(409);
    }

    // The account has every required value: only the admin's word asks.
    await profileFields(NICKNAME);
    expectCompleted((await signIn()).response);
    const asked = await call('POST', { action: 'complete_profile' });
    expect(asked.statusCode, asked.body).toBe(200);
    expect(asked.json()).toMatchObject({
      action: 'complete_profile',
      changed: true,
    });

    const { jar, id, response } = await signIn();
    expectStays(response, id);
    expect((await profileStep(id)).purpose).toBe('requested');
    expectCompleted(
      await answer(jar, id, PROFILE, profileForm({ nickname: 'Ali' }))
    );
    expect(await storedValues(userId)).toEqual([said('nickname', 'Ali')]);
    expect((await call('GET')).json()).toMatchObject({ items: [] });
    expectCompleted((await signIn()).response);

    // A JSON answer may empty a field; a form's blank one keeps what the account has.
    await call('POST', { action: 'complete_profile' });
    const form = await signIn();
    expect(await personal(form.jar, form.id)).toMatchObject({
      values: { nickname: 'Ali' },
    });
    expectCompleted(
      await answer(form.jar, form.id, PROFILE, profileForm({ nickname: '' }))
    );
    expect(await storedValues(userId)).toEqual([said('nickname', 'Ali')]);
    await call('POST', { action: 'complete_profile' });
    const json = await signIn();
    const emptied = await answer(
      json.jar,
      json.id,
      PROFILE,
      {},
      { nickname: '' }
    );
    expect(emptied.statusCode, emptied.body).toBe(200);
    expect(await storedValues(userId)).toEqual([]);
  });

  it('asks a new account for a required and an optional field, and takes the optional one empty', async () => {
    await realmPolicies({ accounts: { allowSignUp: true } });
    await profileFields(DEPARTMENT, NICKNAME, BADGE);
    const jar = new CookieJar();
    const id = await authorize(jar, { prompt: 'create' });
    expectStays(
      await answer(jar, id, IDENTIFIER, { login_hint: NEW_EMAIL }),
      id
    );
    expectStays(
      await answer(jar, id, EMAIL_CODE, { otp: await mailedCode(NEW_EMAIL) }),
      id
    );
    expectStays(
      await answer(jar, id, NEW_PASSWORD, { new_password: NEW_PASSWORD_VALUE }),
      id
    );

    const step = await profileStep(id);
    expect(step.purpose).toBe('sign_up');
    expect(step.fields.map(({ name, required }) => [name, required])).toEqual([
      ['department', true],
      ['nickname', false],
    ]);

    expectCompleted(
      await answer(
        jar,
        id,
        PROFILE,
        profileForm({ department: 'Sales', nickname: '' })
      )
    );
    const { rows } = await server().dbPool.query<{ user_id: string }>(
      "SELECT user_id FROM user_credentials WHERE provider_type = 'password' AND external_sub = $1",
      [NEW_EMAIL]
    );
    expect(await storedValues(String(rows[0]?.user_id))).toEqual([
      said('department', 'Sales'),
    ]);
  });
});
