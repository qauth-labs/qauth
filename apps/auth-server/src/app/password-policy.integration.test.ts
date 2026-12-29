import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  answerInteractionStep,
  answerPasswordSignIn,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  interactionIdOf,
  pkcePair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
  withoutProfileFields,
} from '../testing/e2e-harness';

/**
 * THE ONE PASSWORD POLICY, AND ITS NORMALISATION MARKER, ON REAL CONTAINERS
 * (#634, ADR-017 Decision 8).
 *
 * The hosted registration checks a new password against the realm's policy and
 * answers a refusal with its reasons; it hashes the password in NFC and
 * records the marker, so either spelling of the same text signs in. A
 * credential stored before the policy has no marker, and the sign-in checks it
 * on the password as typed, so existing passwords keep working, for an account
 * whose address the sign-in still has to verify too.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const CLIENT_ID = 'password-policy-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const IDENTIFIER = stepUrn('identifier');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');

/** A password as composed (U+00E9) and as decomposed (e + U+0301): one text, two spellings. */
const COMPOSED = 'café-terrace-at-night';
const DECOMPOSED = 'café-terrace-at-night';

describe('the one password policy (real containers, #634)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let accounts = 0;
  /** The last code mailed to each address. */
  const codes = new Map<string, string>();

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
    await resetE2eState(booted.app);
    await withoutProfileFields(booted.app);

    const { emailService, repositories } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (realm, to, mail, context) => {
      if ('code' in mail && typeof mail.code === 'string')
        codes.set(to, mail.code);
      return original(realm, to, mail, context);
    };
    // A client whose sign-in may register an account (#640).
    const realm = await repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    const client = await repositories.oauthClients.create({
      realmId: realm.id,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Password policy app',
      redirectUris: [REDIRECT_URI],
      scopes: ['openid'],
      grantTypes: ['authorization_code'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
    // Operator-set: no create or update of the repository writes it.
    await booted.app.dbPool.query(
      `UPDATE oauth_clients SET hosted_flows = '["register"]'::jsonb WHERE id = $1`,
      [client.id]
    );
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  function app(): FastifyInstance {
    if (booted === undefined) throw new Error('server not booted');
    return booted.app;
  }

  function address(): string {
    accounts += 1;
    return `policy-${accounts}-${Date.now()}@example.com`;
  }

  async function passwordCredential(email: string) {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    const credential =
      await app().repositories.userCredentials.findByRealmProviderSub(
        realm.id,
        'password',
        email
      );
    if (!credential) throw new Error(`no password credential for ${email}`);
    return credential;
  }

  /** Sign in on the hosted pages, in a new browser: the browser, and the password step's answer. */
  async function signIn(email: string, password: string) {
    const jar = new CookieJar();
    const opened = await app().inject({ method: 'GET', url: '/device' });
    jar.absorb(opened.headers['set-cookie']);
    const browser = {
      jar,
      interactionId: interactionIdOf(opened, 'the device page'),
    };
    const answer = await answerPasswordSignIn(app(), browser, email, password);
    expect(answer.statusCode, answer.body).toBe(200);
    return { browser, answer };
  }

  /** The last code mailed to `email`; the mail goes out off the request path. */
  async function mailedCode(email: string): Promise<string> {
    const deadline = Date.now() + 5_000;
    while (!codes.has(email) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    const code = codes.get(email);
    if (code === undefined) throw new Error(`no code was mailed to ${email}`);
    return code;
  }

  /** Register `email` on the hosted pages, up to the step that asks for its new password. */
  async function atNewPassword(email: string) {
    const jar = new CookieJar();
    const authorized = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: 'openid',
        state: 'policy-state',
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        prompt: 'create',
      }).toString()}`,
    });
    jar.absorb(authorized.headers['set-cookie']);
    const browser = {
      jar,
      interactionId: interactionIdOf(authorized, 'the registration'),
    };
    await answerInteractionStep(app(), browser, {
      type: IDENTIFIER,
      login_hint: email,
    });
    const coded = await answerInteractionStep(app(), browser, {
      type: EMAIL_CODE,
      otp: await mailedCode(email),
    });
    expect(coded.json()).toMatchObject({
      result: 'step',
      interaction: { step: NEW_PASSWORD },
    });
    return browser;
  }

  /** Replace the credential's data with what a release before #634 stored: no marker, hashed as typed. */
  async function storeWithoutMarker(
    email: string,
    typed: string,
    emailVerified: boolean
  ) {
    const credential = await passwordCredential(email);
    await app().repositories.userCredentials.updateCredentialData(
      credential.id,
      {
        password_hash: await app().passwordHasher.hashPassword(typed),
        email_verified: emailVerified,
      }
    );
  }

  describe('the hosted registration', () => {
    it('refuses a password with every reason found, in the order checked, and accepts one that contains the address', async () => {
      const email = address();
      const browser = await atNewPassword(email);

      // Each refusal is the step again, with its reasons; the address itself
      // is on the blocklist of its own registration.
      for (const [password, reasons] of [
        ['Kx9#mQ2$vL7!pR', ['too_short']],
        ['password', ['too_short', 'blocklisted', 'too_weak']],
        [email, expect.arrayContaining(['blocklisted'])],
      ] as const) {
        const refused = await answerInteractionStep(app(), browser, {
          type: NEW_PASSWORD,
          new_password: password,
        });
        expect(refused.statusCode, refused.body).toBe(200);
        expect(refused.json(), password).toMatchObject({
          result: 'step',
          interaction: {
            step: NEW_PASSWORD,
            error: 'password_rejected',
            params: { [NEW_PASSWORD]: { reasons } },
          },
        });
      }

      const accepted = await answerInteractionStep(app(), browser, {
        type: NEW_PASSWORD,
        new_password: `${email} rides the night ferry 1987`,
      });
      expect(accepted.statusCode, accepted.body).toBe(200);
      expect(accepted.json()).toMatchObject({ result: 'redirect' });
    });

    it('records the NFC marker, and either spelling of the password signs in', async () => {
      const email = address();
      const registered = await answerInteractionStep(
        app(),
        await atNewPassword(email),
        {
          type: NEW_PASSWORD,
          new_password: DECOMPOSED,
        }
      );
      expect(registered.json()).toMatchObject({ result: 'redirect' });

      const credential = await passwordCredential(email);
      expect(credential.credentialData).toMatchObject({
        password_normalization: 'nfc',
      });

      for (const password of [COMPOSED, DECOMPOSED]) {
        const { answer } = await signIn(email, password);
        expect(answer.json()).toMatchObject({ result: 'redirect' });
      }
    });
  });

  describe('a credential without the marker, as stored before #634', () => {
    it('still signs in, verified on the password as typed (acceptance criterion)', async () => {
      const email = address();
      await registerPasswordAccount(app(), email);
      await storeWithoutMarker(email, DECOMPOSED, true);

      expect((await signIn(email, DECOMPOSED)).answer.json()).toMatchObject({
        result: 'redirect',
      });
      // Not normalised: the other spelling is another password for it.
      expect((await signIn(email, COMPOSED)).answer.json()).toMatchObject({
        result: 'step',
        interaction: { error: 'invalid_credentials' },
      });
    });

    it('still verifies its address with the mailed code, and keeps signing in', async () => {
      const email = address();
      await registerPasswordAccount(app(), email, E2E_PASSWORD, {
        emailVerified: false,
      });
      await storeWithoutMarker(email, DECOMPOSED, false);

      const { browser, answer } = await signIn(email, DECOMPOSED);
      expect(answer.json()).toMatchObject({
        result: 'step',
        interaction: { step: EMAIL_CODE },
      });
      const verified = await answerInteractionStep(app(), browser, {
        type: EMAIL_CODE,
        otp: await mailedCode(email),
      });
      expect(verified.json(), verified.body).toMatchObject({
        result: 'redirect',
      });
      const { credentialData } = await passwordCredential(email);
      expect(credentialData).toMatchObject({ email_verified: true });
      expect(credentialData).not.toHaveProperty('password_normalization');

      expect((await signIn(email, DECOMPOSED)).answer.json()).toMatchObject({
        result: 'redirect',
      });
    });
  });
});
