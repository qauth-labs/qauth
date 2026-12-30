import type { CookieJar } from './cookie-jar';

/**
 * A client of the Interaction API (ADR-019 Decision 6), as the ceremony app's
 * page is one: it reads the current step of an interaction and posts its
 * answer from the realm's own origin, with the browser's cookies.
 *
 * The suite runs against an auth server with no ceremony app before it, so no
 * page is ever requested: the redirect to `/ui/interaction/<id>` names the
 * interaction, and the API does the rest. The names below are the suite's own
 * copy of the contract, so a server that renames one fails here.
 */

/** The path prefix of the API's operations. */
const API_PREFIX = '/interaction/v1-rc.0/';

/** The path of a ceremony page; the capture is the interaction id. */
const CEREMONY_PAGE = /^\/ui\/interaction\/([A-Za-z0-9_-]{43})$/;

/** The step names (URNs) the suite answers. */
export const STEPS = {
  identifier: 'urn:qauth:ia:identifier:v1-rc.0',
  password: 'urn:qauth:ia:password:v1-rc.0',
  emailCode: 'urn:qauth:ia:email_code:v1-rc.0',
  newPassword: 'urn:qauth:ia:new_password:v1-rc.0',
  profile: 'urn:qauth:ia:profile:v1-rc.0',
  consent: 'urn:qauth:ia:consent:v1-rc.0',
  logoutConfirm: 'urn:qauth:ia:logout_confirm:v1-rc.0',
} as const;

/** What the step read answers: the current step, with everything a page needs to draw it. */
export interface StepView {
  /** The step's URN. */
  readonly step: string;
  /** The value the next answer must carry. */
  readonly csrf: string;
  /** Each step's parameters, by its URN. */
  readonly params: Record<string, Record<string, unknown>>;
  /** Why the last answer was refused, on the step that asks again. */
  readonly error?: unknown;
}

/** What an answer led to: the next step of the interaction, or a URL to go to. */
export type AnswerResult =
  | { readonly result: 'step'; readonly interaction: StepView }
  | { readonly result: 'redirect'; readonly location: URL };

/** The interaction a ceremony page's URL names, or undefined for any other URL. */
export function interactionIdOf(url: URL): string | undefined {
  return CEREMONY_PAGE.exec(url.pathname)?.[1];
}

/** The body of a 200 JSON answer; anything else throws with what came instead. */
async function readJson(
  request: string,
  response: Response
): Promise<Record<string, unknown>> {
  const text = await response.text();
  const type = response.headers.get('content-type') ?? '';
  if (response.status !== 200 || !/^application\/json\b/i.test(type)) {
    throw new Error(
      `${request} answered ${response.status}: ${text.slice(0, 300)}`
    );
  }
  return JSON.parse(text) as Record<string, unknown>;
}

/** The step view in `value`, or a throw naming the member that is missing. */
function stepView(request: string, value: unknown): StepView {
  const view = value as Partial<StepView> | null | undefined;
  if (
    typeof view?.step !== 'string' ||
    typeof view.csrf !== 'string' ||
    typeof view.params !== 'object' ||
    view.params === null
  ) {
    throw new Error(
      `${request} answered no step (step, csrf, params): ${JSON.stringify(value)?.slice(0, 300)}`
    );
  }
  return view as StepView;
}

/** Read the current step of `id`, at the server of `origin`. */
export async function readStep(origin: string, id: string): Promise<StepView> {
  const url = new URL(`${API_PREFIX}${id}`, origin);
  const request = `GET ${url.href}`;
  return stepView(
    request,
    await readJson(request, await fetch(url, { redirect: 'manual' }))
  );
}

/**
 * Post `body` to an operation of `id` as the realm's own page does: same
 * origin, with the cookies of `jar`, which stores the ones the answer sets.
 */
export async function postAsPage(
  jar: CookieJar,
  origin: string,
  id: string,
  operation: 'answer' | 'cancel',
  body: Record<string, unknown>,
  encoding: 'json' | 'form' = 'json'
): Promise<Response> {
  const url = new URL(`${API_PREFIX}${id}/${operation}`, origin);
  const cookie = jar.headerFor(url);
  const response = await fetch(url, {
    method: 'POST',
    headers: {
      origin: url.origin,
      'sec-fetch-site': 'same-origin',
      'content-type':
        encoding === 'json'
          ? 'application/json'
          : 'application/x-www-form-urlencoded',
      ...(cookie === undefined ? {} : { cookie }),
    },
    body:
      encoding === 'json'
        ? JSON.stringify(body)
        : new URLSearchParams(
            Object.entries(body).map(([name, value]) => [name, String(value)])
          ).toString(),
    redirect: 'manual',
  });
  jar.storeFrom(url, response);
  return response;
}

/**
 * Answer the step `view` with `fields`, as the page's script does.
 *
 * @throws when the server refuses the answer or its body is not one of the two results
 */
export async function answerStep(
  jar: CookieJar,
  origin: string,
  id: string,
  view: StepView,
  fields: Record<string, unknown>
): Promise<AnswerResult> {
  const request = `POST ${API_PREFIX}${id}/answer (${view.step})`;
  const body = await readJson(
    request,
    await postAsPage(jar, origin, id, 'answer', {
      type: view.step,
      csrf: view.csrf,
      ...fields,
    })
  );
  if (body['result'] === 'redirect' && typeof body['location'] === 'string') {
    return { result: 'redirect', location: new URL(body['location'], origin) };
  }
  if (body['result'] === 'step') {
    return {
      result: 'step',
      interaction: stepView(request, body['interaction']),
    };
  }
  throw new Error(
    `${request} answered neither a step nor a redirect: ${JSON.stringify(body).slice(0, 300)}`
  );
}
