import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import * as account from '@qauth-labs/shared-account-contract';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { DEFAULT_DISPLAY_NAME_FIELD } from '@qauth-labs/shared-user-profile';
import type { FastifyInstance } from 'fastify';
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
  interactionIdOf,
  pkcePair,
  readInteractionStep,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * A PERSON'S DISPLAY NAME, FROM THE FORM TO THE `name` CLAIM (#1094; ADR-020
 * fork E), against a real Postgres and Redis, one case per acceptance
 * criterion:
 *
 * - a password sign-up with a name has `name` in the ID token and at userinfo
 *   under `profile`, and one without a name has no such claim;
 * - a name changed through the account API, as the account console changes it,
 *   is in the next ID token and userinfo response, and the change is an event;
 * - in a realm that requires a name, an account with none is asked once, at
 *   its next sign-in, before the browser goes back to the client; one an
 *   admin named is not asked.
 *
 * The realm is as its creation leaves it: no case but the last sets its
 * profile schema. The refusals of a name are unit tests of every entry point.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const CLIENT_ID = 'display-name-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'profile'];
const EMAIL = 'ada@example.test';
const PROFILE_CHANGED = 'urn:qauth:event:user.profile_changed:v1-rc.0';

const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');
const PROFILE = stepUrn('profile');
const CONSENT = stepUrn('consent');

/** What the two release points said of one grant, and the steps the person answered for it. */
interface Released {
  readonly steps: readonly string[];
  readonly idToken: Record<string, unknown>;
  readonly userinfo: Record<string, unknown>;
  readonly userId: string;
}

describe('a person’s display name (#1094, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  /** The codes mailed, in order. */
  const codes: string[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer({
      ...baseEnvironment(infra, await generateJwtPem()),
      REGISTRATION_RATE_LIMIT: '10000',
    });
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (
      realm,
      to,
      mail: EngineMail,
      context
    ) => {
      if (mail.template === 'code') codes.push(mail.code);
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
    codes.length = 0;
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
    const client = await app.repositories.oauthClients.create({
      realmId,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Display name app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    await app.dbPool.query(
      `UPDATE oauth_clients SET hosted_flows = '["register"]'::jsonb WHERE id = $1`,
      [client.id]
    );
  }, 120_000);

  function server(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  /** The answer to each step; the profile step's is `values`. */
  async function answerTo(
    step: string,
    values: Record<string, string>
  ): Promise<Record<string, string | boolean | Record<string, string>>> {
    switch (step) {
      case IDENTIFIER:
        return { login_hint: EMAIL };
      case PASSWORD:
        return { password: E2E_PASSWORD };
      case EMAIL_CODE:
        await vi.waitFor(() => expect(codes).toHaveLength(1), {
          timeout: 5_000,
        });
        return { otp: codes[0] as string };
      case NEW_PASSWORD:
        return { new_password: E2E_PASSWORD };
      case PROFILE:
        return { values };
      case CONSENT:
        return { decision: 'allow', remember: true };
      default:
        throw new Error(`no answer for the step ${step}`);
    }
  }

  /**
   * The code flow in a new browser: every step answered, `values` for the
   * profile step, then the code redeemed and the access token presented to
   * userinfo. `prompt: 'create'` signs the person up.
   */
  async function through(
    values: Record<string, string> = {},
    extra: Record<string, string> = {}
  ): Promise<Released> {
    const app = server();
    const jar = new CookieJar();
    const pkce = pkcePair();
    const steps: string[] = [];
    let next = await app.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'display-name-state',
        ...extra,
      }).toString()}`,
    });
    jar.absorb(next.headers['set-cookie']);
    let location = String(next.headers['location']);
    // The consent is an interaction of its own, which the last answer of the
    // sign-in leads to.
    while (!location.startsWith(REDIRECT_URI)) {
      const interactionId = interactionIdOf(
        { statusCode: 302, headers: { location } } as typeof next,
        'the authorization request'
      );
      let { step } = await readInteractionStep(app, interactionId);
      for (;;) {
        steps.push(step);
        // A step asked twice is a refused answer.
        if (steps.length > 6)
          throw new Error(`too many steps: ${steps.join(', ')}`);
        next = await answerInteractionStep(
          app,
          { jar, interactionId },
          { type: step, ...(await answerTo(step, values)) }
        );
        expect(next.statusCode, next.body).toBe(200);
        const answer = next.json<InteractionAnswerResult>();
        if (answer.result === 'redirect') {
          ({ location } = answer);
          break;
        }
        ({ step } = answer.interaction);
      }
    }
    const code = new URL(location).searchParams.get('code');
    if (code === null) throw new Error(`no code: ${location}`);

    const token = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
        client_id: CLIENT_ID,
        code_verifier: pkce.verifier,
      }).toString(),
    });
    expect(token.statusCode, token.body).toBe(200);
    const tokens = token.json<{ access_token: string; id_token: string }>();
    const userinfo = await app.inject({
      method: 'GET',
      url: '/oauth/userinfo',
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(userinfo.statusCode, userinfo.body).toBe(200);
    const idToken = decodeJwtClaims(tokens.id_token);
    // An access token never carries the name.
    expect('name' in decodeJwtClaims(tokens.access_token)).toBe(false);
    return {
      steps,
      idToken,
      userinfo: userinfo.json(),
      userId: String(idToken['sub']),
    };
  }

  /** Change the name as the account console does: against the profile's current `ETag`. */
  async function changeName(userId: string, name: string): Promise<void> {
    const app = server();
    const authorization = `Bearer ${await signTestAccessToken(
      app,
      { id: realmId },
      {
        sub: userId,
        clientId: 'account-console',
        aud: account.ACCOUNT_API_AUDIENCE,
        scope: 'qauth:account:read qauth:account:write',
      }
    )}`;
    const url = `${account.ACCOUNT_API_PREFIX}/profile`;
    const read = await app.inject({
      method: 'GET',
      url,
      headers: { authorization },
    });
    expect(read.statusCode, read.body).toBe(200);
    const changed = await app.inject({
      method: 'PATCH',
      url,
      headers: {
        authorization,
        'content-type': 'application/merge-patch+json',
        'if-match': String(read.headers['etag']),
      },
      payload: JSON.stringify({ fields: { name } }),
    });
    expect(changed.statusCode, changed.body).toBe(200);
    expect(changed.json()).toMatchObject({
      fields: [{ name: 'name', value: name }],
    });
  }

  /** The recorded changes of the account's profile, oldest first. */
  async function profileEvents(
    userId: string
  ): Promise<Record<string, unknown>[]> {
    const { rows } = await server().dbPool.query<Record<string, unknown>>(
      'SELECT actor_id, data FROM events WHERE type = $1 AND subject_id = $2 ORDER BY seq',
      [PROFILE_CHANGED, userId]
    );
    return rows;
  }

  const SIGN_UP_STEPS = [
    IDENTIFIER,
    EMAIL_CODE,
    NEW_PASSWORD,
    PROFILE,
    CONSENT,
  ];

  it('is asked at sign-up, and is the name claim of the ID token and userinfo', async () => {
    const signedUp = await through(
      { name: 'Ada Lovelace' },
      { prompt: 'create' }
    );

    expect(signedUp.steps).toEqual(SIGN_UP_STEPS);
    expect(signedUp.idToken['name']).toBe('Ada Lovelace');
    expect(signedUp.userinfo).toEqual({
      sub: signedUp.userId,
      name: 'Ada Lovelace',
    });
    // Who follows the realm's events hears of it, without the name.
    expect(await profileEvents(signedUp.userId)).toEqual([
      { actor_id: signedUp.userId, data: { fields: ['name'] } },
    ]);
  });

  it('may be left out at sign-up: the claim is then omitted, and no sign-in asks', async () => {
    const signedUp = await through({}, { prompt: 'create' });

    expect(signedUp.steps).toEqual(SIGN_UP_STEPS);
    // Absent, not null or empty.
    expect('name' in signedUp.idToken).toBe(false);
    expect(signedUp.userinfo).toEqual({ sub: signedUp.userId });
    expect(await profileEvents(signedUp.userId)).toEqual([]);

    const again = await through();
    expect(again.steps).toEqual([IDENTIFIER, PASSWORD]);
    expect(again.userinfo).toEqual({ sub: signedUp.userId });
  });

  it('is in the next ID token and userinfo response once it is changed in the account console', async () => {
    const userId = await registerPasswordAccount(server(), EMAIL, E2E_PASSWORD);
    // The name an admin gave is the claim until the person gives their own.
    await server().repositories.users.update(realmId, userId, {
      firstName: 'Augusta',
      lastName: 'King',
    });
    expect((await through()).idToken['name']).toBe('Augusta King');

    await changeName(userId, 'Ada Lovelace');

    const next = await through();
    expect(next.idToken['name']).toBe('Ada Lovelace');
    expect(next.userinfo['name']).toBe('Ada Lovelace');
    expect(await profileEvents(userId)).toEqual([
      { actor_id: userId, data: { fields: ['name'] } },
    ]);
  });

  it('is asked once of an account with none, before the client, in a realm that requires it', async () => {
    const app = server();
    const userId = await registerPasswordAccount(app, EMAIL, E2E_PASSWORD);
    expect((await through()).steps).toEqual([IDENTIFIER, PASSWORD, CONSENT]);

    const current = await app.policyStore.get(realmId);
    if (current === undefined) throw new Error('no policies for the realm');
    const [field] = current.policies.userProfile.fields;
    expect(field).toEqual(DEFAULT_DISPLAY_NAME_FIELD);
    await app.policyStore.update(
      realmId,
      { userProfile: { fields: [{ ...field, required: true }] } } as never,
      { expectedVersion: current.version }
    );
    app.realmHostCache.clear();

    const asked = await through({ name: 'Ada Lovelace' });
    expect(asked.steps).toEqual([IDENTIFIER, PASSWORD, PROFILE]);
    expect(asked.idToken['name']).toBe('Ada Lovelace');
    expect(asked.userinfo['name']).toBe('Ada Lovelace');
    expect((await through()).steps).toEqual([IDENTIFIER, PASSWORD]);

    // An account an admin named has a name: it is not asked for one.
    await forgetName(userId);
    await app.repositories.users.update(realmId, userId, {
      firstName: 'Augusta',
      lastName: 'King',
    });
    const named = await through();
    expect(named.steps).toEqual([IDENTIFIER, PASSWORD]);
    expect(named.idToken['name']).toBe('Augusta King');
  });

  /** Take the account's own name away, which the account API refuses while it is required. */
  async function forgetName(userId: string): Promise<void> {
    await server().dbPool.query(
      "DELETE FROM user_attributes WHERE user_id = $1 AND attr_key = 'name'",
      [userId]
    );
  }
});
