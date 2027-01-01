import { wireConfig } from '../config';
import { type AuthorizationResponse, Browser } from '../helpers/browser';
import {
  answerStep,
  interactionIdOf,
  readStep,
  STEPS,
  type StepView,
} from '../helpers/interaction';
import { waitForMailedCode } from '../helpers/mail';
import { followRedirects } from '../helpers/redirects';
import {
  type AuthorizationRequest,
  authorizationRequest,
  authorizeAs,
} from './authorization';
import { CLI_CLIENT_ID, CLI_REDIRECT_URI } from './clients';
import { newUser, type WireUser } from './users';

/**
 * Hosted sign-up over the wire (ADR-017): an authorization request with
 * `prompt=create`, then the address, the code mailed to it and the new
 * password, each a step of the Interaction API. Only a client whose
 * operator-set `hosted_flows` names `register` may start one, on a realm that
 * allows sign-up; `wire-cli` of `seed/clients.json` is that client.
 */

/** An authorization request that asks to register an account. */
export function signUpRequest(): AuthorizationRequest {
  return authorizationRequest({
    client_id: CLI_CLIENT_ID,
    redirect_uri: CLI_REDIRECT_URI,
    scope: 'openid',
    prompt: 'create',
  });
}

/** An interaction and the step it is at. */
export interface OpenInteraction {
  readonly browser: Browser;
  readonly origin: string;
  readonly id: string;
  readonly view: StepView;
}

/**
 * Start a sign-up in a new browser: the interaction, at its identifier step.
 *
 * @throws when the request leads to no ceremony page, naming the switches that decide it
 */
export async function openSignUp(): Promise<OpenInteraction> {
  const browser = new Browser();
  const request = signUpRequest();
  const { stoppedAt, hops } = await followRedirects(browser.jar, request.url, {
    stopAt: (url) =>
      interactionIdOf(url) !== undefined ||
      url.href.startsWith(request.redirectUri),
  });
  const id = stoppedAt === undefined ? undefined : interactionIdOf(stoppedAt);
  if (stoppedAt === undefined || id === undefined) {
    throw new Error(
      `prompt=create opened no sign-up: the realm must allow sign-up (ALLOW_SIGN_UP=true) and ` +
        `the client ${CLI_CLIENT_ID} must come from seed/clients.json — ` +
        `${hops.at(-1)?.location ?? `answered ${hops.at(-1)?.status}`}`
    );
  }
  const { origin } = stoppedAt;
  return { browser, origin, id, view: await readStep(origin, id) };
}

/**
 * A sign-up of `email` up to the step that asks for its new password: the
 * address given, and the code mailed to it entered.
 */
export async function signUpAtNewPassword(
  email: string,
  mailUrl: string
): Promise<OpenInteraction> {
  let open = await openSignUp();
  for (const [step, fields] of [
    [STEPS.identifier, async () => ({ login_hint: email })],
    [
      STEPS.emailCode,
      async () => ({ otp: await waitForMailedCode(mailUrl, email) }),
    ],
  ] as const) {
    if (open.view.step !== step) {
      throw new Error(`the sign-up shows ${open.view.step}, expected ${step}`);
    }
    const answered = await answerStep(
      open.browser.jar,
      open.origin,
      open.id,
      open.view,
      await fields()
    );
    if (answered.result !== 'step') {
      throw new Error(
        `the sign-up left at ${step}, for ${answered.location.href}`
      );
    }
    open = { ...open, view: answered.interaction };
  }
  if (open.view.step !== STEPS.newPassword) {
    throw new Error(
      `the sign-up shows ${open.view.step}, expected ${STEPS.newPassword}`
    );
  }
  return open;
}

/**
 * Sign an account up through the hosted steps, to the code of the request that
 * started it: {@link signUpRequest}, unless `request` is another client's.
 */
export async function signUp(
  mailUrl: string,
  user: WireUser = newUser(),
  request: AuthorizationRequest = signUpRequest()
): Promise<{ user: WireUser; response: AuthorizationResponse }> {
  const response = await new Browser().authorize(
    request.url,
    request.redirectUri,
    {
      credentials: user,
      mailedCode: () => waitForMailedCode(mailUrl, user.email),
    }
  );
  if (!response.params.get('code')) {
    throw new Error(`the sign-up returned no code: ${response.url.href}`);
  }
  return { user, response };
}

/**
 * The run's account: signed up, then signed in once to allow the seeded
 * confidential client. Test files that run at the same time then find its
 * consent stored, instead of each storing the first one.
 *
 * @throws when the target cannot deliver the code, or refuses a step
 */
export async function signUpRunAccount(): Promise<WireUser> {
  const { mailUrl } = wireConfig();
  if (mailUrl === undefined) {
    throw new Error(
      'QAUTH_WIRE_MAIL_URL is not set, and an account needs the code the server mails to it'
    );
  }
  const { user } = await signUp(mailUrl);
  const allowed = await authorizeAs(
    { browser: new Browser(), credentials: user },
    authorizationRequest()
  );
  if (!allowed.params.get('code')) {
    throw new Error(
      `the first authorization returned no code: ${allowed.url.href}`
    );
  }
  return user;
}
