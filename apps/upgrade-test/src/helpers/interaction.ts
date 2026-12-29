import type { CookieJar } from './browser';

/**
 * A sign-in at a server whose authorization endpoint leads to a ceremony page
 * (`/ui/interaction/<id>`, #709). The test starts no ceremony app, so it does
 * what that page does: it reads the interaction's step from the Interaction
 * API and answers it from the server's own origin, until the server says where
 * the browser goes. Earlier releases render the pages themselves; see
 * `browser.ts`.
 */

const CEREMONY_PAGE = /^\/ui\/interaction\/([A-Za-z0-9_-]{43})$/;
const API_PREFIX = '/interaction/v1-rc.0/';

/** The id of the interaction a ceremony page's URL names, or undefined for any other URL. */
export function interactionIdOf(url: URL): string | undefined {
  return CEREMONY_PAGE.exec(url.pathname)?.[1];
}

/** What answering an interaction led to. */
export interface InteractionOutcome {
  /** Where the browser goes: the client's redirect URI, or another ceremony page. */
  readonly location: URL;
  /** The kinds of the steps answered, in order, e.g. `identifier`. */
  readonly steps: readonly string[];
}

interface StepView {
  readonly step: string;
  readonly csrf: string;
  readonly error?: unknown;
}

async function readJson(
  label: string,
  response: Response
): Promise<Record<string, unknown>> {
  const text = await response.text();
  if (response.status !== 200) {
    throw new Error(
      `${label} answered ${response.status}: ${text.slice(0, 600)}`
    );
  }
  return JSON.parse(text) as Record<string, unknown>;
}

/** `password` of `urn:qauth:ia:password:v1-rc.0`. */
function kindOf(step: string): string {
  return /^urn:qauth:ia:([a-z_]+):/.exec(step)?.[1] ?? step;
}

/** Who answers an interaction. */
export interface InteractionAccount {
  readonly email: string;
  readonly password: string;
  /**
   * The code mailed to the address, for a sign-up (`prompt=create`), whose new
   * password is {@link password}. Without it, a step that asks for either
   * fails the test.
   */
  readonly mailedCode?: () => Promise<string>;
}

/**
 * Answer the interaction `page` names, step by step: the identifier, the
 * password, and the consent, allowed for good. A sign-up asks for the mailed
 * code and a new password instead of the password and, in a realm whose new
 * accounts are asked for profile details, for those, which stay empty.
 *
 * @throws when a request is refused, a step comes a second time (a refused
 *   password: submitting it again would only count towards the account's
 *   lockout), or a step is of another kind
 */
export async function answerInteraction(
  jar: CookieJar,
  page: URL,
  account: InteractionAccount
): Promise<InteractionOutcome> {
  const id = interactionIdOf(page);
  if (id === undefined) throw new Error(`${page.href} is no ceremony page`);
  const url = `${page.origin}${API_PREFIX}${id}`;
  const steps: string[] = [];

  let view = (await readJson(
    `GET ${API_PREFIX}${id}`,
    await fetch(url, { redirect: 'manual' })
  )) as unknown as StepView;
  for (;;) {
    const kind = kindOf(view.step);
    if (steps.includes(kind)) {
      throw new Error(
        `the server asked for the ${kind} step again (error ${JSON.stringify(view.error ?? null)}) after ${steps.join(' → ')}`
      );
    }
    steps.push(kind);
    let fields: Record<string, unknown>;
    if (kind === 'identifier') fields = { login_hint: account.email };
    else if (kind === 'password') fields = { password: account.password };
    else if (kind === 'consent') fields = { decision: 'allow', remember: true };
    else if (kind === 'email_code' && account.mailedCode !== undefined) {
      fields = { otp: await account.mailedCode() };
    } else if (kind === 'new_password' && account.mailedCode !== undefined) {
      fields = { new_password: account.password };
    } else if (kind === 'profile' && account.mailedCode !== undefined)
      fields = {};
    else throw new Error(`the test has no answer for the step ${view.step}`);

    const label = `POST ${API_PREFIX}${id}/answer (${kind})`;
    const cookie = jar.header();
    const response = await fetch(`${url}/answer`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/json',
        origin: page.origin,
        'sec-fetch-site': 'same-origin',
        ...(cookie ? { cookie } : {}),
      },
      body: JSON.stringify({ type: view.step, csrf: view.csrf, ...fields }),
    });
    jar.storeFrom(response);
    const answer = await readJson(label, response);
    if (
      answer['result'] === 'redirect' &&
      typeof answer['location'] === 'string'
    ) {
      return { location: new URL(answer['location'], page.origin), steps };
    }
    if (answer['result'] !== 'step') {
      throw new Error(
        `${label} answered neither a step nor a redirect: ${JSON.stringify(answer).slice(0, 600)}`
      );
    }
    view = answer['interaction'] as StepView;
  }
}
