import type { EngineMail } from '@qauth-labs/fastify-plugin-email';
import { ladderCounterKey } from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  type ProofOfWorkParams,
  solveProofOfWork,
} from '@qauth-labs/shared-interaction-client';
import {
  ACCOUNT_STATUS_PATH,
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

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
  withoutProfileFields,
} from '../testing/e2e-harness';
import { NOT_VALID_BEFORE_MARGIN_MS } from './helpers/account-validity';
import { createServerDigests } from './helpers/password-attempts';

/**
 * THE START A MAILED PASS CARRIES, ON THE PAGE ITS LINK OPENS (#637; ADR-017
 * Decisions 5 and 7), end to end against real Postgres and Redis.
 *
 * A third party who keeps an address at its per-address send ceiling (30
 * codes a day) stops every code to it, the owner's reset code too. The owner
 * then meets a 429, never a quiet drop, and gets the send-ceiling notice,
 * whose link carries a single-use pass bound to the address. The link opens
 * an interaction of purpose `mailed_pass` in the owner's browser; this suite
 * proves that its page answers:
 *
 * - The owner's reset runs on the sign-in engine through the Interaction API:
 *   its code goes out past the ceiling with the pass, the password is
 *   replaced, nobody is signed in by it, and the browser goes on to a sign-in
 *   to the account with the address, where the new password signs in.
 * - A send never spends the pass: another interaction its link opened takes
 *   its code past the ceiling too, as a new code after a lost mail would.
 *   The start it carries spends it once it finishes, and its link then opens
 *   nothing.
 * - The page mails only the address the pass is bound to: another address is
 *   answered alike and mailed nothing, and the pass is not spent by it.
 * - A cancel ends at the account status page and spends nothing.
 * - A registration pass registers its address while the realm offers sign-up,
 *   and nothing once it stops; an address an account holds by then is handed
 *   over to a sign-in to that account, and nothing is created.
 * - The failure ladder's hard action (ADR-017 Decision 7): the 100th
 *   consecutive wrong password disables the password and mails the owner the password-disabled notice, whose pass
 *   takes the owner's reset through the same page, and the reset ends the
 *   disable.
 *
 * The third party's sends are spent through the app's own engine mailer from
 * a stand-in route (`send-caps.integration.test.ts` proves the caps on it);
 * everything the owner does goes through the real pages' routes.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const ORIGIN = 'https://auth.example.com';
const CLIENT_ID = 'mailed-pass-notes-app';
const REDIRECT_URI = 'https://client.example.com/callback';
const SCOPES = ['openid', 'email'];
const OWNER = 'pass-owner@example.test';
const NEIGHBOUR = 'pass-neighbour@example.test';
const NEWCOMER = 'pass-newcomer@example.test';
/** The owner's browser: an address the account has never signed in from. */
const OWNER_IP = '203.0.113.40';
/** The per-address send ceiling: codes per address a day. */
const CEILING = 30;
const IDENTIFIER = stepUrn('identifier');
const PASSWORD = stepUrn('password');
const PASSWORD_RESET = stepUrn('password_reset');
const EMAIL_CODE = stepUrn('email_code');
const NEW_PASSWORD = stepUrn('new_password');
const CAPTCHA = stepUrn('captcha');
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
/** A post from a page of the realm origin, as the ceremony page sends it. */
const SAME_ORIGIN = { origin: ORIGIN, 'sec-fetch-site': 'same-origin' };
/** An interaction id: 43 base64url characters. */
const INTERACTION_ID = /^[A-Za-z0-9_-]{43}$/;
/** The new password: long and unusual, so the realm's policy takes it. */
const NEW_PASSWORD_VALUE = 'Copper-Heron-Lattice-Orchard-81';

/** One mail the engine mailer handed the realm's mail service. */
interface SentMail {
  readonly to: string;
  readonly mail: EngineMail;
}

/** The step view the ceremony page reads. */
interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly revision: number;
  readonly params?: Record<string, unknown>;
  readonly error?: string;
}

/** A browser at an interaction. */
interface Flow {
  readonly jar: CookieJar;
  readonly id: string;
}

/**
 * The third party's sends: one code request for `address`, counted by the
 * app's own engine mailer as a start counts it, mailing nothing.
 */
async function spendRoute(app: FastifyInstance): Promise<void> {
  // Imported here, after the boot reset the module registry, so these are the
  // instances the app loaded.
  const { createEngineMailer } = await import('./helpers/engine-mail');
  const { requestRealm } = await import('./helpers/request-realm');
  const mailer = createEngineMailer(app);
  app.post(
    '/test/spend-send',
    { config: { surface: 'browser' } },
    async (request, reply) => {
      const { address, flow } = request.body as {
        address: string;
        flow: 'reset' | 'register';
      };
      const outcome = await mailer.sendCode(request, {
        realm: requestRealm(request),
        address,
        flow,
      });
      return reply.code(outcome.kind === 'capped' ? 429 : 200).send({});
    }
  );
}

describe('the start a mailed pass carries, on the page its link opens (#637, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;
  let realmId = '';
  const sent: SentMail[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      {
        ...baseEnvironment(infra, await generateJwtPem()),
        // Several registrations start from one address.
        REGISTRATION_RATE_LIMIT: '10000',
      },
      { routes: spendRoute }
    );
    const { emailService } = booted.app;
    const original = emailService.sendEngineMail.bind(emailService);
    emailService.sendEngineMail = async (realm, to, mail, context) => {
      sent.push({ to, mail });
      return original(realm, to, mail, context);
    };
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
    if (!dockerUp || booted === undefined) {
      ctx.skip();
      return;
    }
    const app = booted.app;
    await resetE2eState(app);
    await withoutProfileFields(app);
    sent.length = 0;
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    realmId = realm.id;
    await app.repositories.oauthClients.create({
      realmId,
      clientId: CLIENT_ID,
      clientSecretHash: 'unused-public-client',
      tokenEndpointAuthMethod: 'none',
      name: 'Mailed pass notes app',
      redirectUris: [REDIRECT_URI],
      scopes: SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
      provisionedByOperator: true,
    });
  }, 120_000);

  /** The realm's `accounts.allowSignUp` policy (#640). */
  async function realmAllowsSignUp(allowed: boolean): Promise<void> {
    const current = await server().policyStore.get(realmId);
    if (current === undefined)
      throw new Error(`no policies for realm ${realmId}`);
    await server().policyStore.update(
      realmId,
      { accounts: { allowSignUp: allowed } },
      { expectedVersion: current.version }
    );
    server().realmHostCache.clear();
  }

  async function query<Row extends Record<string, unknown>>(
    sql: string,
    params: unknown[] = []
  ): Promise<Row[]> {
    const { rows } = await server().dbPool.query<Row>(sql, params);
    return rows;
  }

  /** The third party fills `address`'s ceiling, one send from each of 30 IPs. */
  async function spend(
    address: string,
    flow: 'reset' | 'register',
    net: number
  ): Promise<void> {
    for (let i = 1; i <= CEILING; i++) {
      const response = await server().inject({
        method: 'POST',
        url: '/test/spend-send',
        remoteAddress: `198.51.${net}.${i}`,
        payload: { address, flow },
      });
      expect(response.statusCode, response.body).toBe(200);
    }
  }

  /** The mails of `template` sent to `to` so far. */
  const mailsTo = (to: string, template: EngineMail['template']) =>
    sent.filter((entry) => entry.to === to && entry.mail.template === template);

  /** Wait until `count` mails of `template` went to `to`, then a moment for any more. */
  async function settle(
    to: string,
    template: EngineMail['template'],
    count: number
  ) {
    const deadline = Date.now() + 5_000;
    while (mailsTo(to, template).length < count && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
    return mailsTo(to, template);
  }

  /** The pass the send-ceiling notice to `to` carried, for `flow`. */
  async function noticedPass(
    to: string,
    flow: 'reset' | 'register'
  ): Promise<string> {
    const notices = await settle(to, 'send_ceiling', 1);
    expect(notices).toHaveLength(1);
    const [notice] = notices;
    if (notice?.mail.template !== 'send_ceiling')
      throw new Error(`no notice went to ${to}`);
    expect(notice.mail.flow).toBe(flow);
    return notice.mail.pass;
  }

  /** The code the `index`th code mail to `to` carried. */
  async function codeTo(to: string, index: number): Promise<string> {
    const codes = await settle(to, 'code', index + 1);
    const mail = codes[index]?.mail;
    if (mail?.template !== 'code') throw new Error(`no code went to ${to}`);
    return mail.code;
  }

  /** The path of a redirect, without the realm origin. */
  function locationOf(response: LightMyRequestResponse): string {
    expect([302, 303], response.body).toContain(response.statusCode);
    const location = String(response.headers['location']);
    return location.startsWith(`${ORIGIN}/`)
      ? location.slice(ORIGIN.length)
      : location;
  }

  /** The interaction id of a redirect to a ceremony page. */
  function interactionIdOf(response: LightMyRequestResponse): string {
    const path = locationOf(response);
    expect(path.startsWith(CEREMONY_PAGE_PREFIX), path).toBe(true);
    const id = path.slice(CEREMONY_PAGE_PREFIX.length);
    expect(id).toMatch(INTERACTION_ID);
    return id;
  }

  /** Open the notice's link in a browser. */
  async function openLink(
    pass: string,
    jar = new CookieJar()
  ): Promise<LightMyRequestResponse> {
    const response = await server().inject({
      method: 'GET',
      url: `/auth/pass?pass=${pass}`,
      remoteAddress: OWNER_IP,
      headers:
        jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** Open the notice's link and follow it to the interaction it started. */
  async function openPass(pass: string): Promise<Flow> {
    const jar = new CookieJar();
    const response = await openLink(pass, jar);
    expect(response.statusCode, response.body).toBe(303);
    return { jar, id: interactionIdOf(response) };
  }

  /** `/oauth/authorize` for the client, from the owner's browser. */
  async function authorize(jar: CookieJar): Promise<LightMyRequestResponse> {
    const response = await server().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        scope: SCOPES.join(' '),
        code_challenge: pkcePair().challenge,
        code_challenge_method: 'S256',
        state: 'mailed-pass-state',
      }).toString()}`,
      remoteAddress: OWNER_IP,
      headers:
        jar.header() === undefined ? {} : { cookie: jar.header() as string },
    });
    jar.absorb(response.headers['set-cookie']);
    return response;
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

  /** The browser's personal data of `step`, as the ceremony page reads it. */
  async function personalOf(
    flow: Flow,
    step: string
  ): Promise<Record<string, unknown>> {
    const response = await server().inject({
      method: 'GET',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/personal`,
      headers: { cookie: flow.jar.header() ?? '' },
    });
    expect(response.statusCode, response.body).toBe(200);
    return (
      response.json<{ data: Record<string, Record<string, unknown>> }>().data[
        step
      ] ?? {}
    );
  }

  /** Answer the current step with a form post from the ceremony page. */
  async function answer(
    flow: Flow,
    type: string,
    fields: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(flow.id);
    const response = await server().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/answer`,
      remoteAddress: OWNER_IP,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: flow.jar.header() ?? '' },
      payload: new URLSearchParams({ type, csrf, ...fields }).toString(),
    });
    flow.jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /**
   * Answer the current step with JSON, as a script on the page would: a
   * refusal is the status itself, not a `303` back to the page.
   */
  async function answerJson(
    flow: Flow,
    type: string,
    fields: Record<string, string> = {}
  ): Promise<LightMyRequestResponse> {
    const { csrf } = await read(flow.id);
    const response = await server().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/answer`,
      remoteAddress: OWNER_IP,
      headers: {
        'content-type': 'application/json',
        ...SAME_ORIGIN,
        cookie: flow.jar.header() ?? '',
      },
      payload: { type, csrf, ...fields },
    });
    flow.jar.absorb(response.headers['set-cookie']);
    return response;
  }

  /** The password hash of `email`'s password credential. */
  async function passwordHashOf(email: string): Promise<unknown> {
    const [row] = await query<{ credential_data: Record<string, unknown> }>(
      "SELECT credential_data FROM user_credentials WHERE provider_type = 'password' AND external_sub = $1",
      [email]
    );
    if (row === undefined)
      throw new Error(`no password credential for ${email}`);
    return row.credential_data['password_hash'];
  }

  /**
   * Answer `type`; when the answer brings the bot challenge, as an account
   * past its free failures meets it, the page's solver answers it, and `type`
   * is answered again once it resumes.
   */
  async function answerPastChallenge(
    flow: Flow,
    type: string,
    fields: Record<string, string>
  ): Promise<LightMyRequestResponse> {
    const first = await answer(flow, type, fields);
    // An answer that went on to another page brought no challenge.
    if (locationOf(first) !== `${CEREMONY_PAGE_PREFIX}${flow.id}`) return first;
    const offered = await read(flow.id);
    if (offered.step !== CAPTCHA) return first;
    const solution = await solveProofOfWork(
      offered.params?.[CAPTCHA] as unknown as ProofOfWorkParams
    );
    const solved = await answer(flow, CAPTCHA, { captcha_token: solution });
    expect(solved.statusCode, solved.body).toBe(303);
    expect((await read(flow.id)).step).toBe(type);
    return answer(flow, type, fields);
  }

  /** The `disabled_at` of `email`'s password credential: the failure ladder's mark. */
  async function disabledAtOf(email: string): Promise<unknown> {
    const [row] = await query<{ disabled_at: unknown }>(
      "SELECT disabled_at FROM user_credentials WHERE provider_type = 'password' AND external_sub = $1",
      [email]
    );
    if (row === undefined)
      throw new Error(`no password credential for ${email}`);
    return row.disabled_at;
  }

  /** The client each event of `type` for `userId` names. */
  async function eventClientsOf(
    type: string,
    userId: string
  ): Promise<(string | null)[]> {
    const rows = await query<{ client_id: string | null }>(
      'SELECT client_id FROM events WHERE type = $1 AND subject_id = $2',
      [`urn:qauth:event:${type}:v1-rc.0`, userId]
    );
    return rows.map((row) => row.client_id);
  }

  it('takes the owner’s reset past the ceiling a third party holds, on the page the notice’s link opens, and signs nobody in', async () => {
    const userId = await registerPasswordAccount(server(), OWNER);
    const oldHash = await passwordHashOf(OWNER);
    await spend(OWNER, 'reset', 100);

    // The owner's reset on the hosted pages meets the ceiling: 429, never a
    // quiet drop, and the notice with its pass.
    const jar = new CookieJar();
    const atSignIn: Flow = { jar, id: interactionIdOf(await authorize(jar)) };
    expect(
      (await answer(atSignIn, IDENTIFIER, { login_hint: OWNER })).statusCode
    ).toBe(303);
    expect((await read(atSignIn.id)).step).toBe(PASSWORD);
    const capped = await answerJson(atSignIn, PASSWORD_RESET);
    expect(capped.statusCode, capped.body).toBe(429);
    expect(Number(capped.headers['retry-after'])).toBeGreaterThan(0);
    const pass = await noticedPass(OWNER, 'reset');
    expect(mailsTo(OWNER, 'code')).toHaveLength(0);

    // The link opens an interaction at the reset's start; opened twice, two.
    const flow = await openPass(pass);
    const second = await openPass(pass);
    expect((await read(flow.id)).step).toBe(PASSWORD_RESET);

    // The start goes past the ceiling with the pass, and the code is mailed.
    const started = await answer(flow, PASSWORD_RESET, { login_hint: OWNER });
    expect(started.statusCode, started.body).toBe(303);
    expect(await read(flow.id)).toMatchObject({
      step: EMAIL_CODE,
      params: { [EMAIL_CODE]: { purpose: 'recovery' } },
    });
    const code = await codeTo(OWNER, 0);

    // A send spends nothing: the other interaction the link opened takes its
    // code past the ceiling too, as a new code after a lost mail would.
    const again = await answer(second, PASSWORD_RESET, { login_hint: OWNER });
    expect(again.statusCode, again.body).toBe(303);
    expect((await read(second.id)).step).toBe(EMAIL_CODE);
    expect(await settle(OWNER, 'code', 2)).toHaveLength(2);

    const coded = await answer(flow, EMAIL_CODE, { otp: code });
    expect(coded.statusCode, coded.body).toBe(303);
    expect(await read(flow.id)).toMatchObject({
      step: NEW_PASSWORD,
      params: { [NEW_PASSWORD]: { purpose: 'reset' } },
    });
    const done = await answer(flow, NEW_PASSWORD, {
      new_password: NEW_PASSWORD_VALUE,
    });
    const next: Flow = { jar: flow.jar, id: interactionIdOf(done) };
    expect(next.id).not.toBe(flow.id);

    // The password is replaced, for no client, and the reset signed nobody in.
    expect(await passwordHashOf(OWNER)).not.toEqual(oldHash);
    expect(await eventClientsOf('user.password_reset', userId)).toEqual([null]);
    expect(await settle(OWNER, 'password_changed', 1)).toHaveLength(1);
    expect(flow.jar.header() ?? '').not.toContain('__Host-qauth_session=');
    expect(await eventClientsOf('user.signed_in', userId)).toEqual([]);

    // The next page is a sign-in to the account, the address its prefill,
    // where the new password signs in. A session created within the margin
    // after the reset counts as older than it, so the sign-in waits it out,
    // as a person does.
    expect((await read(next.id)).step).toBe(IDENTIFIER);
    expect(await personalOf(next, IDENTIFIER)).toMatchObject({
      login_hint: OWNER,
    });
    await new Promise((resolve) =>
      setTimeout(resolve, NOT_VALID_BEFORE_MARGIN_MS + 100)
    );
    expect(
      (await answer(next, IDENTIFIER, { login_hint: OWNER })).statusCode
    ).toBe(303);
    expect((await read(next.id)).step).toBe(PASSWORD);
    const signedIn = await answer(next, PASSWORD, {
      password: NEW_PASSWORD_VALUE,
    });
    expect(locationOf(signedIn)).toBe(
      `${ACCOUNT_STATUS_PATH}?result=signed_in`
    );
    expect(next.jar.header() ?? '').toContain('__Host-qauth_session=');

    // The finished reset spent the pass: the link opens nothing now.
    expect((await openLink(pass)).statusCode).toBe(400);
  }, 180_000);

  it('disables the password at its 100th consecutive failure, and the pass the owner is mailed takes the reset that ends it', async () => {
    const userId = await registerPasswordAccount(server(), OWNER);
    // A run of 99 counted failures, its wait over, as a slow campaign leaves
    // one: the next is the 100th.
    const counter = ladderCounterKey(
      realmId,
      await createServerDigests(server()).identifierDigest({
        realmId,
        identifier: OWNER,
      }),
      'password'
    );
    await server().redis.hset(counter, {
      n: '99',
      until: '0',
      run: 'a-slow-campaign',
    });

    const jar = new CookieJar();
    const atSignIn: Flow = { jar, id: interactionIdOf(await authorize(jar)) };
    // Past its free failures, the account meets the bot challenge.
    const identified = await answerPastChallenge(atSignIn, IDENTIFIER, {
      login_hint: OWNER,
    });
    expect(identified.statusCode, identified.body).toBe(303);
    expect((await read(atSignIn.id)).step).toBe(PASSWORD);
    const wrong = await answerPastChallenge(atSignIn, PASSWORD, {
      password: 'not-the-password',
    });
    expect(wrong.statusCode, wrong.body).toBe(303);
    expect(await read(atSignIn.id)).toMatchObject({
      step: PASSWORD,
      error: 'invalid_credentials',
    });

    // The hard action: the password is disabled and the owner is mailed the
    // notice with its pass.
    expect(await disabledAtOf(OWNER)).not.toBeNull();
    const [notice] = await settle(OWNER, 'password_disabled', 1);
    if (notice?.mail.template !== 'password_disabled')
      throw new Error('no notice went to the owner');
    const pass = notice.mail.pass;
    // The security log has it too, whatever became of the mail (#693): one
    // event, committed with the mark, naming the credential and no actor.
    expect(
      await query(
        `SELECT e.actor_id, e.client_id, e.data, c.id::text AS credential_id
           FROM events e JOIN user_credentials c ON c.user_id::text = e.subject_id
          WHERE e.type = 'urn:qauth:event:user.credential_disabled:v1-rc.0' AND e.subject_id = $1
            AND c.provider_type = 'password'`,
        [userId]
      )
    ).toEqual([
      {
        actor_id: null,
        client_id: null,
        credential_id: expect.any(String),
        data: { type: 'password', credentialId: expect.any(String) },
      },
    ]);

    // Past the wait, the right password is refused as a wrong one, and a
    // failure past the ceiling sends no second notice.
    await server().redis.hset(counter, { until: '0' });
    const refused = await answerPastChallenge(atSignIn, PASSWORD, {
      password: E2E_PASSWORD,
    });
    expect(refused.statusCode, refused.body).toBe(303);
    expect(await read(atSignIn.id)).toMatchObject({
      step: PASSWORD,
      error: 'invalid_credentials',
    });
    expect(atSignIn.jar.header() ?? '').not.toContain('__Host-qauth_session=');
    expect(await settle(OWNER, 'password_disabled', 2)).toHaveLength(1);

    // The notice's link opens the reset, and the reset ends the disable.
    const flow = await openPass(pass);
    expect((await read(flow.id)).step).toBe(PASSWORD_RESET);
    const started = await answerPastChallenge(flow, PASSWORD_RESET, {
      login_hint: OWNER,
    });
    expect(started.statusCode, started.body).toBe(303);
    expect((await read(flow.id)).step).toBe(EMAIL_CODE);
    const coded = await answer(flow, EMAIL_CODE, {
      otp: await codeTo(OWNER, 0),
    });
    expect(coded.statusCode, coded.body).toBe(303);
    expect((await read(flow.id)).step).toBe(NEW_PASSWORD);
    // The new password is a round on the account's run of failures too, so
    // it may meet the challenge in this interaction.
    const done = await answerPastChallenge(flow, NEW_PASSWORD, {
      new_password: NEW_PASSWORD_VALUE,
    });
    const next: Flow = { jar: flow.jar, id: interactionIdOf(done) };
    if (next.id === flow.id) {
      throw new Error(
        `the reset did not finish: ${JSON.stringify(await read(flow.id))}`
      );
    }
    expect(await disabledAtOf(OWNER)).toBeNull();
    expect(await eventClientsOf('user.password_reset', userId)).toEqual([null]);

    // The new password signs in, once the reset's margin has passed.
    await new Promise((resolve) =>
      setTimeout(resolve, NOT_VALID_BEFORE_MARGIN_MS + 100)
    );
    expect(
      (await answer(next, IDENTIFIER, { login_hint: OWNER })).statusCode
    ).toBe(303);
    expect((await read(next.id)).step).toBe(PASSWORD);
    const signedIn = await answer(next, PASSWORD, {
      password: NEW_PASSWORD_VALUE,
    });
    expect(locationOf(signedIn)).toBe(
      `${ACCOUNT_STATUS_PATH}?result=signed_in`
    );
    expect(next.jar.header() ?? '').toContain('__Host-qauth_session=');
  }, 180_000);

  it('mails only the address its pass is bound to, and is not spent by another', async () => {
    await registerPasswordAccount(server(), OWNER);
    await registerPasswordAccount(server(), NEIGHBOUR);
    await spend(OWNER, 'reset', 100);
    expect(
      (
        await server().inject({
          method: 'POST',
          url: '/test/spend-send',
          remoteAddress: OWNER_IP,
          payload: { address: OWNER, flow: 'reset' },
        })
      ).statusCode
    ).toBe(429);
    const pass = await noticedPass(OWNER, 'reset');

    // Another address, under no cap of its own: answered as any address is,
    // and mailed nothing from this page.
    const flow = await openPass(pass);
    const other = await answer(flow, PASSWORD_RESET, { login_hint: NEIGHBOUR });
    expect(other.statusCode, other.body).toBe(303);
    expect((await read(flow.id)).step).toBe(EMAIL_CODE);
    await new Promise((resolve) => setTimeout(resolve, 500));
    expect(mailsTo(NEIGHBOUR, 'code')).toHaveLength(0);

    // Not spent: the link opens the start again, and it takes the owner's address.
    const own = await openPass(pass);
    const started = await answer(own, PASSWORD_RESET, { login_hint: OWNER });
    expect(started.statusCode, started.body).toBe(303);
    expect((await read(own.id)).step).toBe(EMAIL_CODE);
    expect(await settle(OWNER, 'code', 1)).toHaveLength(1);
    expect(mailsTo(NEIGHBOUR, 'code')).toHaveLength(0);
  }, 180_000);

  it('cancels to the account status page, and spends nothing', async () => {
    await registerPasswordAccount(server(), OWNER);
    await spend(OWNER, 'reset', 100);
    expect(
      (
        await server().inject({
          method: 'POST',
          url: '/test/spend-send',
          remoteAddress: OWNER_IP,
          payload: { address: OWNER, flow: 'reset' },
        })
      ).statusCode
    ).toBe(429);
    const pass = await noticedPass(OWNER, 'reset');

    const flow = await openPass(pass);
    const { csrf } = await read(flow.id);
    const cancelled = await server().inject({
      method: 'POST',
      url: `${INTERACTION_API_PREFIX}/${flow.id}/cancel`,
      remoteAddress: OWNER_IP,
      headers: { ...FORM, ...SAME_ORIGIN, cookie: flow.jar.header() ?? '' },
      payload: new URLSearchParams({ csrf }).toString(),
    });
    expect(locationOf(cancelled)).toBe(
      `${ACCOUNT_STATUS_PATH}?result=cancelled`
    );
    expect(
      (
        await server().inject({
          method: 'GET',
          url: `${INTERACTION_API_PREFIX}/${flow.id}`,
        })
      ).statusCode
    ).toBe(410);
    // The pass is not spent: the link still opens the start.
    expect((await openLink(pass)).statusCode).toBe(303);
  }, 180_000);

  describe('a registration pass', () => {
    /** The pass of the registration notice to {@link NEWCOMER}, whose ceiling a third party holds. */
    async function registrationPass(): Promise<string> {
      await spend(NEWCOMER, 'register', 102);
      const capped = await server().inject({
        method: 'POST',
        url: '/test/spend-send',
        remoteAddress: OWNER_IP,
        payload: { address: NEWCOMER, flow: 'register' },
      });
      expect(capped.statusCode).toBe(429);
      return noticedPass(NEWCOMER, 'register');
    }

    it('registers its address past the ceiling while the realm offers sign-up, and signs nobody in', async () => {
      await realmAllowsSignUp(true);
      const pass = await registrationPass();
      const flow = await openPass(pass);
      expect((await read(flow.id)).step).toBe(IDENTIFIER);

      const identified = await answer(flow, IDENTIFIER, {
        login_hint: NEWCOMER,
      });
      expect(identified.statusCode, identified.body).toBe(303);
      expect((await read(flow.id)).step).toBe(EMAIL_CODE);
      const coded = await answer(flow, EMAIL_CODE, {
        otp: await codeTo(NEWCOMER, 0),
      });
      expect(coded.statusCode, coded.body).toBe(303);
      expect((await read(flow.id)).step).toBe(NEW_PASSWORD);
      const done = await answer(flow, NEW_PASSWORD, {
        new_password: NEW_PASSWORD_VALUE,
      });
      const next: Flow = { jar: flow.jar, id: interactionIdOf(done) };

      // The account exists, registered for no client, and nobody signed in.
      const [account] = await query<{ user_id: string }>(
        "SELECT user_id FROM user_credentials WHERE provider_type = 'password' AND external_sub = $1",
        [NEWCOMER]
      );
      if (account === undefined)
        throw new Error('the registration made no account');
      expect(await eventClientsOf('user.registered', account.user_id)).toEqual([
        null,
      ]);
      expect(flow.jar.header() ?? '').not.toContain('__Host-qauth_session=');
      expect((await read(next.id)).step).toBe(IDENTIFIER);
      expect(await personalOf(next, IDENTIFIER)).toMatchObject({
        login_hint: NEWCOMER,
      });
      // The finished registration spent the pass.
      expect((await openLink(pass)).statusCode).toBe(400);
    }, 180_000);

    it('hands over to a sign-in when an account holds the address by then, and creates nothing', async () => {
      await realmAllowsSignUp(true);
      const pass = await registrationPass();
      // The person registered meanwhile, elsewhere.
      const userId = await registerPasswordAccount(server(), NEWCOMER);
      const flow = await openPass(pass);

      expect(
        (await answer(flow, IDENTIFIER, { login_hint: NEWCOMER })).statusCode
      ).toBe(303);
      expect((await read(flow.id)).step).toBe(EMAIL_CODE);
      // The code goes past the ceiling, with the notice that the account exists.
      const [exists] = await settle(NEWCOMER, 'account_exists', 1);
      if (
        exists?.mail.template !== 'account_exists' ||
        exists.mail.code === undefined
      ) {
        throw new Error('no account_exists mail with a code');
      }

      // The mailbox is proved; the registration offers no sign-in of its own,
      // and hands over to one to the account, the address its prefill.
      const proved = await answer(flow, EMAIL_CODE, { otp: exists.mail.code });
      const next: Flow = { jar: flow.jar, id: interactionIdOf(proved) };
      expect(next.id).not.toBe(flow.id);
      expect((await read(next.id)).step).toBe(IDENTIFIER);
      expect(await personalOf(next, IDENTIFIER)).toMatchObject({
        login_hint: NEWCOMER,
      });

      // Nothing was created or changed, and nobody signed in.
      expect(
        await query(
          "SELECT user_id FROM user_credentials WHERE provider_type = 'password' AND external_sub = $1",
          [NEWCOMER]
        )
      ).toEqual([{ user_id: userId }]);
      expect(flow.jar.header() ?? '').not.toContain('__Host-qauth_session=');
      expect(await eventClientsOf('user.signed_in', userId)).toEqual([]);
      // The start is done: the pass is spent.
      expect((await openLink(pass)).statusCode).toBe(400);
    }, 180_000);

    it('registers nothing once the realm stops offering sign-up', async () => {
      await realmAllowsSignUp(true);
      const flow = await openPass(await registrationPass());
      await realmAllowsSignUp(false);

      const refused = await answerJson(flow, IDENTIFIER, {
        login_hint: NEWCOMER,
      });
      expect(refused.statusCode, refused.body).toBe(410);
      expect(refused.json()).toMatchObject({ code: 'interaction_expired' });
      expect(mailsTo(NEWCOMER, 'code')).toHaveLength(0);
      expect(
        await query(
          "SELECT 1 FROM user_credentials WHERE provider_type = 'password' AND external_sub = $1",
          [NEWCOMER]
        )
      ).toEqual([]);
    }, 180_000);
  });
});
