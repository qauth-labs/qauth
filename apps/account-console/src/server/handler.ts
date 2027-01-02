import { randomUUID } from 'node:crypto';

import {
  installedLocales,
  LANGUAGE_PICKER_FIELD,
  resolveLocale,
} from '@qauth-labs/ui/i18n';

import {
  type AccountActions,
  actionInputOf,
  type ActionResult,
  type ActionRunner,
  createActionRunner,
  type SignInFacts,
} from './account-actions';
import { accountApiOf } from './account-api';
import { ACCOUNT_ACTIONS } from './actions';
import {
  CALLBACK_PATH,
  type ConsoleAuth,
  LOGIN_PATH,
  LOGOUT_PATH,
  SIGNED_OUT_PATH,
  type SignedInPerson,
} from './console-auth';
import { isCsrfValue } from './csrf';
import { errorResponse } from './error-document';
import { newNonce, withHeaders, withSecurityHeaders } from './headers';
import { canonicalAddress } from './ip-address';
import {
  createLanguageChoices,
  LANGUAGE_PATH,
  type LanguageChoices,
} from './language';
import { consoleLogger, type Logger } from './log';
import { runInRequest } from './request-context';
import { createSignInLimit, type SignInLimit } from './sign-in-limit';

/** Where the client build's files are served: each one named by a hash of its content. */
export const ASSET_PREFIX = '/assets/';

/** The container's health route. */
export const HEALTH_PATH = '/health';

/**
 * Where TanStack Start answers server functions. The console's server code
 * runs in its route loaders, on the server, and in its own action route
 * below, so nothing there reaches Start.
 */
export const SERVER_FN_PREFIX = '/_serverFn';

/**
 * The route of the console's actions (`account-actions.ts`): a `POST` of JSON
 * from the console's own pages, with the page's check value.
 */
export const ACTIONS_PATH = '/actions/account';

/** The largest body the action route reads: an action's input. */
export const MAX_ACTION_BODY_BYTES = 64 * 1024;

/** One stretch of a path decoded as Start decodes it: `decodeURI`, escape by escape if that fails. */
function decodeStretch(stretch: string): string {
  try {
    return decodeURI(stretch);
  } catch {
    return stretch.replaceAll(/%[0-9A-F]{2}/gi, (escape) => {
      try {
        return decodeURI(escape);
      } catch {
        return escape;
      }
    });
  }
}

/**
 * Whether TanStack Start would answer `pathname` at its server-function
 * endpoint. Start routes a path only after decoding it (`decodePath` and
 * `getNormalizedURL` of @tanstack/router-core: `decodeURI` on each stretch
 * between the `%25` and `%5C` escapes, which stay as they are, then the
 * result read again as a URL), so `/%5FserverFn/…` reaches `/_serverFn/…`.
 * This decodes the same way, and takes a path whose raw or decoded form
 * starts with `/_serverFn`, or whose decoded form is no path of this origin.
 */
export function reachesServerFunctions(pathname: string): boolean {
  if (pathname.startsWith(SERVER_FN_PREFIX)) return true;
  const decoded = pathname
    .split(/(%25|%5C)/i)
    .map((part, index) => (index % 2 === 1 ? part : decodeStretch(part)))
    .join('')
    .replace(/^\/+/, '/');
  try {
    const url = new URL(decoded, 'http://console.invalid');
    // A decoded path the URL parser reads as another host (a tab, line feed or
    // carriage return dropped from `/%0A/host` leaves `//host`) is no page of
    // the console either.
    return (
      url.host !== 'console.invalid' ||
      url.pathname.startsWith(SERVER_FN_PREFIX)
    );
  } catch {
    // No URL has this path: no page of the console answers it.
    return true;
  }
}

/**
 * The largest request body the console accepts: 1 MiB. It reads three: the
 * sign-out form, the language picker's form and the action route's JSON,
 * which takes 64 KiB at most. A body declared larger gets `413` and the connection closes; a `POST`
 * anywhere else gets `405`, and a `GET`'s body is discarded unread.
 */
export const MAX_REQUEST_BODY_BYTES = 1024 * 1024;

type MaybePromise<T> = T | Promise<T>;

export interface ConsoleHandlerOptions {
  /** Renders a page: TanStack Start's fetch handler. */
  readonly render: (request: Request) => MaybePromise<Response>;
  /**
   * Serves a file of the client build for a path under `/assets/`, or calls
   * `next` when there is none (srvx's static middleware).
   */
  readonly assets: (
    request: Request,
    next: () => MaybePromise<Response>
  ) => MaybePromise<Response>;
  readonly log?: Logger;
  /** Makes each request's trace id. Defaults to a random UUID. */
  readonly newTraceId?: () => string;
  /** Makes each answer's script nonce. Defaults to {@link newNonce}. */
  readonly newNonce?: () => string;
  /**
   * The locales the pages can be shown in. Default: the catalogs libs/ui
   * ships (`installedLocales()`), English alone in 1.0.
   */
  readonly locales?: readonly string[];
  /**
   * The console's sign-in and sessions (`console-auth.ts`). Without it, no
   * request is signed in and the sign-in routes answer `404`: sign-in is not
   * set up, and a test of the signed-out pages leaves it out.
   */
  readonly auth?: ConsoleAuth;
  /** The sections' actions (`actions.ts`); a test names its own. */
  readonly actions?: AccountActions;
  /** The limit on the sign-ins a browser starts (`sign-in-limit.ts`); one of its own by default. */
  readonly signInLimit?: SignInLimit;
  /** The limit on the sign-ins a browser finishes, of the same size; one of its own by default. */
  readonly callbackLimit?: SignInLimit;
  /** The languages people chose (`language.ts`); kept in this handler's memory by default. */
  readonly languages?: LanguageChoices;
}

/** The client's address as srvx reports it: the TCP peer, or a trusted proxy's `X-Forwarded-For`. */
function clientAddress(request: Request): string | undefined {
  const ip = (request as Request & { ip?: unknown }).ip;
  return typeof ip === 'string' ? ip : undefined;
}

const json = (
  status: number,
  body: ActionResult,
  headers: Record<string, string> = {}
) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...headers,
    },
  });

/**
 * Whether `request` comes from the console's own pages, by the headers a
 * browser sets and a page cannot, as the auth server reads them
 * (`comesFromRealmOrigin`, ADR-019 Decision 6): when the browser sent
 * `Sec-Fetch-Site`, it decides, and must be `same-origin`; only when it did
 * not, `Origin` must be the console's. A post with neither is refused.
 * `Sec-Fetch-Site` decides alone because the sign-out's form post, from a page
 * whose referrer policy is `no-referrer`, carries `Origin: null` (Fetch,
 * "append a request Origin header"), and a sandboxed frame's says
 * `cross-site`.
 */
function fromOwnPages(request: Request, origin: string): boolean {
  const site = request.headers.get('sec-fetch-site');
  if (site !== null) return site === 'same-origin';
  return request.headers.get('origin') === origin;
}

/** A `303` to a page of the console, after a form post. */
const seeOther = (location: string) =>
  new Response(null, {
    status: 303,
    headers: { location, 'cache-control': 'no-store' },
  });

const plain = (
  status: number,
  body: string,
  headers: Record<string, string> = {}
) =>
  new Response(body, {
    status,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      ...headers,
    },
  });

/**
 * The account console's request handler: the rules every request meets, in
 * this order.
 *
 * 1. A body declared larger than 1 MiB gets `413`, before anything reads it
 *    (srvx also stops a body that streams past the limit).
 * 2. A `POST` is taken at the sign-out route, the action route and the
 *    language route only; any other method but `GET` and `HEAD` gets `405`.
 * 3. `GET /health` answers `200` for the container's health check.
 * 4. A path under `/assets/` is a file of the client build, served
 *    `immutable` by `assets`; a missing one gets a `404` page with
 *    `no-store`, never a cached miss.
 * 5. A path under `/_serverFn` gets the `404` page, percent-encoded or not:
 *    Start's endpoint for server functions is left unreached.
 * 6. The sign-in routes (`console-auth.ts`): `GET /auth/login`, which a
 *    browser may start 20 times a minute (`sign-in-limit.ts`), and
 *    `GET /auth/callback`, as often, and `POST /auth/logout`, which must come from the
 *    console's own pages (`Origin`) and carry the session's check value.
 * 7. `POST /actions/account`, the sections' actions (`account-actions.ts`):
 *    JSON of 64 KiB at most, from the console's own pages, with the
 *    session's check value; it answers JSON. One that ended the person's
 *    account ends the console's session with its answer.
 * 8. `POST /actions/language`, the profile page's language picker
 *    (`language.ts`), checked as the sign-out is: it keeps an installed
 *    language for the person and answers with the profile page again. It
 *    answers `404` while one language is installed.
 * 9. Everything else is a page: `render` answers it, `no-store`. A signed-in
 *    page redirects to the signed-out page while the request has no session.
 *    A page that fails gets a `500` error page and a log line.
 *
 * Every answer, whichever rule gave it, carries the security headers of
 * `headers.ts`, with a nonce made for it alone; a rule that throws gives the
 * `500` error page and a log line. Each request runs in its own
 * request context (`request-context.ts`) with that nonce, a fresh trace
 * id, which an error page shows and the log lines carry, the locale its
 * pages are shown in (the language the signed-in person chose, else the first
 * language of its `Accept-Language` the console has installed, else English), and the person its session cookie names,
 * found when a page first asks.
 */
export function createConsoleHandler(
  options: ConsoleHandlerOptions
): (request: Request) => Promise<Response> {
  const log = options.log ?? consoleLogger;
  const makeTraceId = options.newTraceId ?? randomUUID;
  const makeNonce = options.newNonce ?? newNonce;
  const locales = options.locales ?? installedLocales();
  const { auth } = options;
  const signInLimit = options.signInLimit ?? createSignInLimit();
  const callbackLimit = options.callbackLimit ?? createSignInLimit();
  const languages = options.languages ?? createLanguageChoices();
  // The realm's origin, where the sign-in and sign-out forms are redirected
  // to (`headers.ts`); none when the realm is the console's own origin.
  const realmOrigin =
    auth === undefined ? undefined : new URL(auth.settings.issuer).origin;
  const formTargets =
    realmOrigin === undefined || realmOrigin === auth?.settings.publicOrigin
      ? []
      : [realmOrigin];
  const runner: ActionRunner = createActionRunner({
    actions: options.actions ?? ACCOUNT_ACTIONS,
    ...(realmOrigin === undefined ? {} : { realmOrigin }),
  });

  /**
   * The language `person` chose, read only where there is a choice. A session
   * that cannot be read chooses none here: the page asks for it again, and
   * its failure is the page's.
   */
  async function chosenLanguage(
    signedIn: () => Promise<SignedInPerson | undefined>
  ): Promise<string | undefined> {
    if (locales.length < 2) return undefined;
    try {
      const person = await signedIn();
      return person === undefined ? undefined : languages.of(person);
    } catch {
      return undefined;
    }
  }

  return async (request) => {
    const traceId = makeTraceId();
    const nonce = makeNonce();
    let signedIn: Promise<SignedInPerson | undefined> | undefined;
    const signedInPerson = () => {
      signedIn ??=
        auth === undefined
          ? Promise.resolve(undefined)
          : auth.signedIn(request);
      return signedIn;
    };
    const locale = resolveLocale({
      chosen: await chosenLanguage(signedInPerson),
      acceptLanguage: request.headers.get('accept-language'),
      installed: locales,
    });
    const context = {
      traceId,
      locale,
      clientAddress: canonicalAddress(
        (clientAddress(request) ?? '').toLowerCase()
      ),
      locales,
      nonce,
      log,
      url: new URL(request.url),
      signedIn: signedInPerson,
      ...(auth === undefined ? {} : { settings: auth.settings }),
    };
    return runInRequest(context, async () => {
      let response: Response;
      try {
        response = await answer(request, traceId, locale, context.signedIn);
      } catch (error) {
        // A fault of a rule itself, not of a page: the request still gets the
        // error page, with the headers every answer carries.
        log('error', 'a request failed', {
          traceId,
          error:
            error instanceof Error
              ? `${error.name}: ${error.message}`
              : 'a non-error value',
        });
        response = errorResponse('unavailable', 500, traceId, locale);
      }
      return withSecurityHeaders(
        response,
        nonce,
        formTargets,
        auth?.settings.hstsMaxAge
      );
    });
  };

  async function answer(
    request: Request,
    traceId: string,
    locale: string,
    signedIn: () => Promise<SignedInPerson | undefined>
  ): Promise<Response> {
    const { pathname } = new URL(request.url);

    const declaredLength = Number(request.headers.get('content-length'));
    if (declaredLength > MAX_REQUEST_BODY_BYTES) {
      // `Connection: close` ends the connection after the answer, so the
      // server does not go on reading the body it refused.
      return plain(413, 'Request body too large.', { connection: 'close' });
    }

    const posts =
      pathname === LOGOUT_PATH ||
      pathname === ACTIONS_PATH ||
      pathname === LANGUAGE_PATH;
    if (request.method === 'POST' && posts) {
      if (pathname === LOGOUT_PATH)
        return signOut(request, traceId, locale, signedIn);
      if (pathname === LANGUAGE_PATH)
        return chooseLanguage(request, traceId, locale, signedIn);
      return runAction(request, traceId, signedIn);
    }
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return plain(405, 'Method not allowed.', {
        allow: posts ? 'POST' : 'GET, HEAD',
        connection: 'close',
      });
    }

    if (pathname === HEALTH_PATH) return plain(200, 'ok');

    if (pathname.startsWith(ASSET_PREFIX)) {
      return options.assets(request, () =>
        errorResponse('not-found', 404, traceId, locale)
      );
    }

    if (reachesServerFunctions(pathname)) {
      return errorResponse('not-found', 404, traceId, locale);
    }

    if (pathname === LOGIN_PATH || pathname === CALLBACK_PATH) {
      if (auth === undefined || request.method !== 'GET') {
        return errorResponse('not-found', 404, traceId, locale);
      }
      // Each start keeps a pending login, of which the store holds a bounded
      // number, and each callback makes a token request to the realm: a browser
      // may make only so many of either.
      const starts = pathname === LOGIN_PATH;
      const decision = (starts ? signInLimit : callbackLimit)(
        clientAddress(request)
      );
      if (!decision.allowed) {
        if (decision.firstRefusal) {
          log(
            'warn',
            `a browser ${starts ? 'started' : 'finished'} too many sign-ins`,
            {
              traceId,
            }
          );
        }
        return plain(429, 'Too many sign-ins. Try again in a minute.', {
          'retry-after': String(decision.retryAfterSeconds),
        });
      }
      if (starts) return auth.login(request);
      return auth.callback(request, {
        replaced: (from, to) => runner.moveKept(from, to),
        refused: (session) => runner.setUpReturn(session),
      });
    }

    let response: Response;
    try {
      response = await options.render(request);
    } catch (error) {
      log('error', 'a page failed to render', {
        traceId,
        path: pathname,
        error:
          error instanceof Error
            ? `${error.name}: ${error.message}`
            : 'a non-error value',
      });
      return errorResponse('unavailable', 500, traceId, locale);
    }
    if (response.status >= 500) {
      log('error', 'a page failed to render', {
        traceId,
        path: pathname,
        status: response.status,
      });
    }
    return withHeaders(response, { 'cache-control': 'no-store' });
  }

  /**
   * A form post of the console's own pages (`Origin`), with the check value of
   * the person's session: the person and the form, or the answer that refuses it.
   */
  async function ownForm(
    { settings }: ConsoleAuth,
    request: Request,
    signedIn: () => Promise<SignedInPerson | undefined>
  ): Promise<
    | Response
    | { readonly person: SignedInPerson; readonly form: URLSearchParams }
  > {
    if (!fromOwnPages(request, settings.publicOrigin)) {
      return plain(403, 'Forbidden.', { connection: 'close' });
    }
    const person = await signedIn();
    if (person === undefined) return seeOther(SIGNED_OUT_PATH);
    const form = new URLSearchParams(await request.text());
    if (
      !isCsrfValue(settings.sessionSecret, person.session.id, form.get('csrf'))
    ) {
      return plain(403, 'Forbidden.');
    }
    return { person, form };
  }

  /** `POST /auth/logout`: end the console's session and the realm's. */
  async function signOut(
    request: Request,
    traceId: string,
    locale: string,
    signedIn: () => Promise<SignedInPerson | undefined>
  ): Promise<Response> {
    if (auth === undefined)
      return errorResponse('not-found', 404, traceId, locale);
    const sent = await ownForm(auth, request, signedIn);
    return sent instanceof Response ? sent : auth.logout(sent.person);
  }

  /** `POST /actions/language`: keep an installed language for the person, and show the profile in it. */
  async function chooseLanguage(
    request: Request,
    traceId: string,
    locale: string,
    signedIn: () => Promise<SignedInPerson | undefined>
  ): Promise<Response> {
    if (auth === undefined || locales.length < 2) {
      return errorResponse('not-found', 404, traceId, locale);
    }
    const sent = await ownForm(auth, request, signedIn);
    if (sent instanceof Response) return sent;
    const chosen = sent.form.get(LANGUAGE_PICKER_FIELD);
    if (chosen === null || !locales.includes(chosen))
      return plain(400, 'Unknown language.');
    languages.choose(sent.person, chosen);
    return seeOther('/profile');
  }

  /** `POST /actions/account`: the sections' actions, for the console's own pages. */
  async function runAction(
    request: Request,
    traceId: string,
    signedIn: () => Promise<SignedInPerson | undefined>
  ): Promise<Response> {
    if (auth === undefined)
      return json(404, { kind: 'refused', status: 404, code: 'not_found' });
    if (!fromOwnPages(request, auth.settings.publicOrigin)) {
      return json(403, { kind: 'refused', status: 403, code: 'forbidden' });
    }
    if (
      !/^application\/json(?:\s*;|$)/i.test(
        request.headers.get('content-type') ?? ''
      )
    ) {
      return json(415, {
        kind: 'refused',
        status: 415,
        code: 'unsupported_media_type',
      });
    }
    if (Number(request.headers.get('content-length')) > MAX_ACTION_BODY_BYTES) {
      return json(413, {
        kind: 'refused',
        status: 413,
        code: 'payload_too_large',
      });
    }
    const person = await signedIn();
    if (person === undefined) return json(401, { kind: 'signedOut' });
    const text = await request.text();
    if (text.length > MAX_ACTION_BODY_BYTES) {
      return json(413, {
        kind: 'refused',
        status: 413,
        code: 'payload_too_large',
      });
    }
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      body = undefined;
    }
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return json(400, { kind: 'refused', status: 400, code: 'bad_request' });
    }
    const csrf = (body as Record<string, unknown>)['csrf'];
    if (!isCsrfValue(auth.settings.sessionSecret, person.session.id, csrf)) {
      return json(403, { kind: 'refused', status: 403, code: 'forbidden' });
    }
    const input = actionInputOf(body);
    if (input === undefined) {
      return json(400, { kind: 'refused', status: 400, code: 'bad_request' });
    }
    // The page sends its own path: it sends no Referer (`Referrer-Policy: no-referrer`).
    const returnTo = returnPathOf(
      (body as Record<string, unknown>)['returnTo']
    );
    const api = accountApiOf(person.session, auth.settings.accountApiUrl);
    // The action is the person's, and their browser's: only the session that
    // kept it, or the one its browser's new sign-in replaced it with, resumes it.
    const owner = {
      subject: person.session.sub ?? `session:${person.session.id}`,
      session: person.session.id,
    };
    let result: ActionResult;
    try {
      result = await runner.run(
        api,
        owner,
        input,
        returnTo,
        signInFactsOf(person)
      );
    } catch (error) {
      // The account API could not be reached, or answered nothing the console
      // reads: the page gets JSON, the cause goes to the log by its name.
      log('error', 'an account action could not reach the account API', {
        traceId,
        error: error instanceof Error ? error.name : 'a non-error value',
      });
      result = {
        kind: 'refused',
        status: 502,
        code: 'account_api_unavailable',
        traceId,
      };
    }
    if (result.kind === 'refused' && result.status >= 500) {
      log('error', 'an account action failed', {
        traceId,
        status: result.status,
        code: result.code,
        ...(result.traceId === undefined
          ? {}
          : { upstreamTraceId: result.traceId }),
      });
    }
    // The account is gone (#692): the console's session goes with this answer.
    if (result.kind === 'ended') {
      languages.forget(person);
      return json(200, result, { 'set-cookie': await auth.forget(person) });
    }
    return json(200, result);
  }
}

/**
 * What the session's ID token says of its sign-in (`auth_time`, `amr`), for
 * an action that asks for a recent one itself (`account-actions.ts`).
 */
function signInFactsOf(person: SignedInPerson): SignInFacts {
  const claims = person.session.claims as
    | Readonly<Record<string, unknown>>
    | undefined;
  const authTime = claims?.['auth_time'];
  const amr = claims?.['amr'];
  return {
    ...(typeof authTime === 'number' && Number.isFinite(authTime)
      ? { authTime }
      : {}),
    ...(Array.isArray(amr) && amr.every((value) => typeof value === 'string')
      ? { amr: amr as string[] }
      : {}),
  };
}

/**
 * The longest return address, in characters. Percent-encoded again with the
 * kept action's id added (`resumePath`), it is at most three times as long,
 * which stays under the node SDK's own limit of 2048.
 */
const MAX_RETURN_PATH_LENGTH = 512;

/**
 * Whether `value` is a path of the console: `/` and no second slash or
 * backslash after it, nothing but printable ASCII, and no backslash anywhere.
 */
const isConsolePath = (value: string): boolean =>
  value.length <= MAX_RETURN_PATH_LENGTH &&
  /^\/(?![/\\])[\x21-\x7e]*$/.test(value) &&
  !value.includes('\\');

/**
 * Where a new sign-in comes back to, from the address the page posted: the
 * address when it is a path of the console ({@link isConsolePath}), its path
 * alone when only its query makes it none (too long, or a character no
 * address has), else `/`. The node SDK checks it again when the sign-in
 * starts.
 */
export function returnPathOf(value: unknown): string {
  if (typeof value !== 'string') return '/';
  if (isConsolePath(value)) return value;
  const path = value.replace(/[?#].*$/s, '');
  return isConsolePath(path) ? path : '/';
}
