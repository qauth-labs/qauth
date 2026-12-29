import {
  FLOW_COOKIE_NAME,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance } from 'fastify';

import {
  answerInteractionStep,
  answerPasswordSignIn,
  type CookieJar,
  E2E_REALM_NAME,
  type InteractionAnswerResult,
  interactionIdOf,
  type InteractionInBrowser,
  pkcePair,
  readInteractionStep,
} from './e2e-harness';

/**
 * TEST SUPPORT: signing in to one more account in a browser that may already
 * hold others (#548), as a person does: an app asks which account to use
 * (`prompt=select_account`), and they pick "Use another account". The app is
 * one of its own, so a suite that counts its client's codes and grants counts
 * none of these sign-ins.
 */

const SIGN_IN_APP = 'browser-sign-in-app';
const REDIRECT_URI = 'https://sign-in-app.example.com/callback';
const SELECT_ACCOUNT = stepUrn('select_account');
const IDENTIFIER = stepUrn('identifier');

/** The app that asks for the sign-in, in the default realm, made at its first use. */
async function ensureSignInApp(app: FastifyInstance): Promise<void> {
  const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
  if (!realm) throw new Error('default realm missing');
  const { oauthClients } = app.repositories;
  if ((await oauthClients.findByClientId(realm.id, SIGN_IN_APP)) !== undefined)
    return;
  await oauthClients.create({
    realmId: realm.id,
    clientId: SIGN_IN_APP,
    clientSecretHash: 'unused-public-client',
    tokenEndpointAuthMethod: 'none',
    name: 'Browser sign-in app',
    redirectUris: [REDIRECT_URI],
    scopes: ['openid'],
    grantTypes: ['authorization_code'],
    enabled: true,
    requirePkce: true,
    provisionedByOperator: true,
  });
}

/**
 * Sign the password account `email` in, in the browser holding `jar`, beside
 * the accounts it holds. The browser is left with its sessions: the app's
 * consent, which the sign-in goes on to, is never answered, and its flow
 * cookie is dropped with every other flow the browser held.
 *
 * @throws Error when a step of the sign-in is refused.
 */
export async function signInInBrowser(
  app: FastifyInstance,
  jar: CookieJar,
  email: string,
  password?: string
): Promise<void> {
  await ensureSignInApp(app);
  const asked = await app.inject({
    method: 'GET',
    url: `/oauth/authorize?${new URLSearchParams({
      response_type: 'code',
      client_id: SIGN_IN_APP,
      redirect_uri: REDIRECT_URI,
      scope: 'openid',
      code_challenge: pkcePair().challenge,
      code_challenge_method: 'S256',
      prompt: 'select_account',
    }).toString()}`,
    headers:
      jar.header() === undefined ? {} : { cookie: jar.header() as string },
  });
  jar.absorb(asked.headers['set-cookie']);
  let browser: InteractionInBrowser = {
    jar,
    interactionId: interactionIdOf(asked, 'the account chooser'),
  };
  if (
    (await readInteractionStep(app, browser.interactionId)).step ===
    SELECT_ACCOUNT
  ) {
    const other = await answerInteractionStep(app, browser, {
      type: IDENTIFIER,
    });
    const answer = other.json<InteractionAnswerResult>();
    if (other.statusCode !== 200 || answer.result !== 'redirect') {
      throw new Error(
        `"Use another account" answered ${other.statusCode}: ${other.body}`
      );
    }
    browser = {
      jar,
      interactionId: new URL(answer.location).pathname
        .split('/')
        .at(-1) as string,
    };
  }
  const signedIn = await answerPasswordSignIn(app, browser, email, password);
  if (signedIn.statusCode !== 200) {
    throw new Error(
      `the sign-in of ${email} answered ${signedIn.statusCode}: ${signedIn.body}`
    );
  }
  const answer = signedIn.json<InteractionAnswerResult>();
  if (answer.result !== 'redirect') {
    throw new Error(`the sign-in of ${email} did not finish: ${signedIn.body}`);
  }
  jar.drop(FLOW_COOKIE_NAME);
}
