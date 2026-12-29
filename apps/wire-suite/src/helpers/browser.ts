import { CookieJar } from './cookie-jar';
import {
  answerStep,
  interactionIdOf,
  readStep,
  STEPS,
  type StepView,
} from './interaction';
import { followRedirects, type Hop } from './redirects';

/**
 * One browser: a cookie jar and the redirects it follows. Where the server
 * sends it to a ceremony page (`/ui/interaction/<id>`), it acts as that page
 * and the person before it: it reads the step from the Interaction API and
 * answers it, until the server sends it to the client's redirect URI. No page
 * is requested, for the suite's target may have no ceremony app before it.
 */

/** The account a browser signs in with. */
export interface BrowserCredentials {
  readonly email: string;
  readonly password: string;
}

/**
 * What the person was asked on the way to the redirect URI: to sign in
 * (identifier, then password), to sign up (the mailed code, a new password,
 * then the profile details a realm asks a new account for), or to consent.
 */
export type Page = 'sign-in' | 'sign-up' | 'consent';

export interface AuthorizationResponse {
  /** The redirect URI with the response parameters, as the browser was sent to it. */
  readonly url: URL;
  /** Its query: `code`, `state`, `iss`, or `error`, `error_description`, `state`, `iss`. */
  readonly params: URLSearchParams;
  /** What the person was asked, in order. */
  readonly pages: readonly Page[];
  /** Every step the person was shown, in order, as the API described it. */
  readonly steps: readonly StepView[];
  /** Every redirect on the way, in order; the API's own requests are not among them. */
  readonly hops: readonly Hop[];
}

export interface AuthorizeOptions {
  /** The account to sign in with, should the server ask. */
  readonly credentials: BrowserCredentials;
  /** The answer to the consent step. Default `allow`. */
  readonly decision?: 'allow' | 'deny';
  /** Whether "Remember this decision" is ticked. Default true, as the step says it starts. */
  readonly rememberConsent?: boolean;
  /**
   * The code mailed to the account's address, for a request that registers it
   * (`prompt=create`). Its new password is the one in {@link credentials}.
   * Without this, a step that asks for either is refused.
   */
  readonly mailedCode?: () => Promise<string>;
}

/**
 * The most steps one authorization may show: identifier, mailed code, new
 * password, profile details and consent for a sign-up; fewer for a sign-in.
 */
const MAX_STEPS = 5;

/** Whether `url` is the redirect URI, whatever query the server added. */
function isRedirectTarget(url: URL, redirectUri: URL): boolean {
  return (
    url.origin === redirectUri.origin && url.pathname === redirectUri.pathname
  );
}

export class Browser {
  readonly jar = new CookieJar();

  /**
   * Open an authorization URL and act as the user until the server sends the
   * browser to `redirectUri`: sign in with `credentials`, or sign them up, when
   * the server asks who the user is, and answer `decision` when it asks for consent. The
   * redirect URI itself is never requested.
   *
   * @throws when the server answers with anything but a redirect, shows a step
   *   of another kind, asks for something again after it was given, or shows more
   *   than five steps
   */
  async authorize(
    authorizationUrl: URL,
    redirectUri: string,
    options: AuthorizeOptions
  ): Promise<AuthorizationResponse> {
    const target = new URL(redirectUri);
    const hops: Hop[] = [];
    const pages: Page[] = [];
    const steps: StepView[] = [];

    let next = authorizationUrl;
    for (;;) {
      if (isRedirectTarget(next, target)) {
        return { url: next, params: next.searchParams, pages, steps, hops };
      }

      const id =
        next.origin === authorizationUrl.origin
          ? interactionIdOf(next)
          : undefined;
      if (id !== undefined) {
        next = await this.#answerInteraction(
          id,
          next.origin,
          options,
          pages,
          steps
        );
        continue;
      }

      const result = await followRedirects(this.jar, next, {
        stopAt: (url) =>
          isRedirectTarget(url, target) ||
          (url.origin === authorizationUrl.origin &&
            interactionIdOf(url) !== undefined),
      });
      hops.push(...result.hops);
      if (result.stoppedAt === undefined) {
        const last = result.hops[result.hops.length - 1];
        const text = await result.response.text();
        throw new Error(
          `expected a redirect to a ceremony page or to the redirect URI — ${last?.method} ` +
            `${last?.url} answered ${result.response.status}: ${text.slice(0, 300)}`
        );
      }
      next = result.stoppedAt;
    }
  }

  /** Answer every step of one interaction, and return the URL its last answer leads to. */
  async #answerInteraction(
    id: string,
    origin: string,
    options: AuthorizeOptions,
    pages: Page[],
    steps: StepView[]
  ): Promise<URL> {
    let view = await readStep(origin, id);
    for (;;) {
      const context = `the step ${view.step}, error ${JSON.stringify(view.error ?? null)}`;
      if (steps.some((shown) => shown.step === view.step)) {
        if (view.step === STEPS.consent) {
          throw new Error(
            `the server asked for consent a second time — ${context}`
          );
        }
        throw new Error(
          `the server refused the answer of ${options.credentials.email} and asked again — ${context}`
        );
      }
      if (steps.length >= MAX_STEPS) {
        throw new Error(
          `more than ${MAX_STEPS} steps before the redirect URI — ${context}`
        );
      }
      steps.push(view);

      let fields: Record<string, unknown>;
      switch (view.step) {
        case STEPS.identifier:
          pages.push('sign-in');
          fields = { login_hint: options.credentials.email };
          break;
        case STEPS.password:
          // With the identifier it is one sign-in; alone, the server knew who.
          if (!pages.includes('sign-in')) pages.push('sign-in');
          fields = { password: options.credentials.password };
          break;
        case STEPS.consent:
          pages.push('consent');
          fields = {
            decision: options.decision ?? 'allow',
            remember: options.rememberConsent ?? true,
          };
          break;
        case STEPS.emailCode:
        case STEPS.newPassword:
        case STEPS.profile: {
          const { mailedCode } = options;
          if (mailedCode === undefined) {
            throw new Error(
              `the server asked a sign-in to sign up — ${context}`
            );
          }
          if (!pages.includes('sign-up')) pages.push('sign-up');
          // A new realm asks for a display name, which may stay empty.
          if (view.step === STEPS.profile) fields = {};
          else if (view.step === STEPS.emailCode)
            fields = { otp: await mailedCode() };
          else fields = { new_password: options.credentials.password };
          break;
        }
        default:
          throw new Error(
            `expected the identifier, password or consent step — ${context}`
          );
      }

      const answered = await answerStep(this.jar, origin, id, view, fields);
      if (answered.result === 'redirect') return answered.location;
      view = answered.interaction;
    }
  }
}
