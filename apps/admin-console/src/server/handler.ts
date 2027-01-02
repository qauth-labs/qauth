import { randomUUID } from 'node:crypto';

import { installedLocales, resolveLocale } from '@qauth-labs/ui/i18n';

import { answerAgentAvatar } from './agent-avatar';
import { agentOfAvatarPath } from './agent-avatar-path';
import {
  clearArrivalCookie,
  comesFromAnotherSite,
  followsSignIn,
  onwardAddress,
  openedBy,
} from './arrival';
import {
  answerBrandLogoImage,
  brandLogoInputOf,
  runBrandLogoAction,
} from './brand-logo';
import { BRAND_LOGO_ACTION_PATH, brandLogoSchemeOf } from './brand-logo-path';
import {
  answerClientLogoImage,
  clientLogoInputOf,
  runClientLogoAction,
} from './client-logo';
import { CLIENT_LOGO_ACTION_PATH, clientOfLogoPath } from './client-logo-path';
import {
  BACKCHANNEL_LOGOUT_PATH,
  CALLBACK_PATH,
  type ConsoleAuth,
  LOGIN_PATH,
  LOGOUT_PATH,
  SIGNED_OUT_PATH,
  type SignedInAdmin,
} from './console-auth';
import { isCsrfValue } from './csrf';
import { arrivalResponse, errorResponse } from './error-document';
import { newNonce, withHeaders, withSecurityHeaders } from './headers';
import {
  MAX_PROVIDER_TEST_BODY_BYTES,
  PROVIDER_TEST_ACTION_PATH,
} from './identity-provider-path';
import { providerTestInputOf, runProviderTest } from './identity-providers';
import { canonicalAddress } from './ip-address';
import { consoleLogger, type Logger } from './log';
import {
  MAPPER_PREVIEW_ACTION_PATH,
  MAX_MAPPER_PREVIEW_BODY_BYTES,
} from './mapper-preview-path';
import { mapperPreviewInputOf, runMapperPreview } from './mappers';
import {
  answerRealmFileDownload,
  realmImportInputOf,
  runRealmImport,
} from './realm-file';
import {
  REALM_FILE_DOWNLOAD_PATH,
  REALM_IMPORT_ACTION_PATH,
} from './realm-file-path';
import { runInRequest } from './request-context';
import {
  inspectInputOf,
  runSearch,
  runTokenInspection,
  searchInputOf,
} from './search';
import {
  INSPECT_TOKEN_ACTION_PATH,
  MAX_INSPECT_TOKEN_BODY_BYTES,
  MAX_SEARCH_BODY_BYTES,
  SEARCH_ACTION_PATH,
} from './search-path';
import { createSignInLimit, type SignInLimit } from './sign-in-limit';
import {
  createStepUp,
  previewInputOf,
  type StepUp,
  stepUpInputOf,
} from './step-up';
import { answerUserExport } from './user-export';
import { exportedUserOf } from './user-export-path';

/** Where the client build's files are served: each one named by a hash of its content. */
export const ASSET_PREFIX = '/assets/';

/** The container's health route. */
export const HEALTH_PATH = '/health';

/**
 * Where TanStack Start answers server functions. The console's server code
 * runs in its route loaders, on the server, and in its own step-up route
 * below, so nothing there reaches Start.
 */
export const SERVER_FN_PREFIX = '/_serverFn';

/**
 * The step-up function's route (`step-up.ts`): a `POST` of JSON from the
 * console's own pages, with the page's check value.
 */
export const STEP_UP_PATH = '/actions/step-up';

/**
 * The largest body the step-up function reads: an operation's request, the largest of which is a
 * change of an identity provider with the base64 of a 64 KiB icon in it (#714).
 */
export const MAX_STEP_UP_BODY_BYTES = 128 * 1024;

/**
 * The largest body a logo's route reads, the brand logo's (`brand-logo.ts`) or a client's
 * (`client-logo.ts`): the base64 of a 256 KiB PNG, and the JSON around it.
 */
export const MAX_LOGO_BODY_BYTES = 352 * 1024;

/**
 * The largest body the realm-file import route reads (`realm-file.ts`, #707): a realm file and
 * the JSON around it, as the admin API's own limit on an import's body (1 MiB).
 */
export const MAX_REALM_IMPORT_BODY_BYTES = 1024 * 1024;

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
 * The largest request body the console accepts: 1 MiB. It reads nine: the
 * sign-out form, the step-up function's JSON, which takes 128 KiB at most,
 * the brand logo's and a client's logo's, 352 KiB at most, a realm-file import's, 1 MiB, the
 * search's and the token inspection's, 4 KiB and 20 KiB, the token mapper
 * preview's, 8 KiB, and the identity provider test's, 4 KiB.
 * A body declared larger gets `413` and the connection closes; a `POST`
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
   * request is signed in and the sign-in routes answer `404`: a test of the
   * signed-out pages leaves it out.
   */
  readonly auth?: ConsoleAuth;
  /** The step-up function; one of its own, in this process's memory, by default. */
  readonly stepUp?: StepUp;
  /** The limit on the sign-ins a browser starts (`sign-in-limit.ts`); one of its own by default. */
  readonly signInLimit?: SignInLimit;
  /** The limit on the sign-ins a browser finishes, of the same size; one of its own by default. */
  readonly callbackLimit?: SignInLimit;
}

/** The client's address as srvx reports it: the TCP peer, or a trusted proxy's `X-Forwarded-For`. */
function clientAddress(request: Request): string | undefined {
  const ip = (request as Request & { ip?: unknown }).ip;
  return typeof ip === 'string' ? ip : undefined;
}

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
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
 * The admin console's request handler: the rules every request meets, in
 * this order.
 *
 * 1. A body declared larger than 1 MiB gets `413`, before anything reads it
 *    (srvx also stops a body that streams past the limit).
 * 2. A `POST` is taken at the sign-out route, the step-up function's, the
 *    brand logo's, a client's logo's, the realm-file import's, the search's, the token
 *    inspection's and the token mapper preview's only; any other method but
 *    `GET` and `HEAD` gets `405`.
 * 3. `GET /health` answers `200` for the container's health check.
 * 4. A path under `/assets/` is a file of the client build, served
 *    `immutable` by `assets`; a missing one gets a `404` page with
 *    `no-store`, never a cached miss.
 * 5. A path under `/_serverFn` gets the `404` page, percent-encoded or not:
 *    Start's endpoint for server functions is left unreached.
 * 6. The sign-in routes (`console-auth.ts`): `GET /auth/login` and
 *    `GET /auth/callback`, and `POST /auth/logout`, which must come from the
 *    console's own pages and carry the session's check value.
 *    `POST /auth/backchannel-logout` comes from the realm's server instead:
 *    the signed logout token it carries is checked, and nothing else counts.
 * 7. `POST /actions/step-up`, the step-up function (`step-up.ts`): JSON of
 *    128 KiB at most, from the console's own pages, with the session's check
 *    value; it answers JSON. It starts and continues a security operation,
 *    and previews the change of one whose preview the admin API offers.
 * 8. `POST /actions/brand-logo` (`brand-logo.ts`, #695): the same rules as
 *    the step-up function's, with JSON of 352 KiB at most; it uploads or
 *    removes one of the realm's logos, and `POST /actions/client-logo`
 *    (`client-logo.ts`, #1511) does so with a client's, under the same rules
 *    and limit. `POST /actions/realm-import`
 *    (`realm-file.ts`, #707): the same rules, with JSON of 1 MiB at most; it
 *    plans the import of a realm file or a promotion, and applies one through
 *    the step-up function.
 *    `POST /actions/search` and `POST /actions/inspect-token` (`search.ts`,
 *    #607): the same rules, with JSON of 4 KiB and 20 KiB at most; the
 *    command palette's search and the token inspector's inspection, which
 *    neither logs nor answers the token. `POST /actions/mapper-preview`
 *    (`mappers.ts`, #704): the same rules, with JSON of 8 KiB at most; the
 *    token mapper preview's search of the realm's accounts and its dry run,
 *    which answers claims, never a token. `POST /actions/provider-test`
 *    (`identity-providers.ts`, #714): the same rules, with JSON of 4 KiB at
 *    most; it tests an identity provider as it is stored.
 * 9. `GET /users/<id>/export`, an account's data as a JSON file
 *    (`user-export.ts`, #699), `GET /realm-file/download`, the realm's file
 *    (`realm-file.ts`, #707), and `GET /settings/brand/logo/<scheme>`,
 *    `GET /clients/<id>/logo` and `GET /agents/<id>/avatar`, a stored logo's or
 *    picture's PNG (`brand-logo.ts`, #695; `client-logo.ts`, #1511;
 *    `agent-avatar.ts`, #1730), each made from the console's own pages or typed
 *    by the admin (`Sec-Fetch-Site`), for a signed-in admin.
 * 10. Everything else is a page: `render` answers it, `no-store`. When another
 *    site opened it (`Sec-Fetch-Site: cross-site` or `same-site`) and the request has a session,
 *    a page with a link to it comes first, which calls no API (`arrival.ts`); the
 *    page a sign-in returns to is let through. A signed-in
 *    page redirects to the signed-out page while the request has no session.
 *    A page that fails gets a `500` error page and a log line.
 *
 * Every answer, whichever rule gave it, carries the security headers of
 * `headers.ts`, with a nonce made for it alone; a rule that throws gives the
 * `500` error page and a log line. Each request runs in its own
 * request context (`request-context.ts`) with that nonce, a fresh trace
 * id, which an error page shows and the log lines carry, the locale its
 * pages are shown in (the first language of its `Accept-Language` the console
 * has installed, else English), and the admin its session cookie names,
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
  const stepUp = options.stepUp ?? createStepUp();
  const signInLimit = options.signInLimit ?? createSignInLimit();
  const callbackLimit = options.callbackLimit ?? createSignInLimit();
  // The realm's origin, where the sign-in and sign-out forms are redirected
  // to (`headers.ts`); none when the realm is the console's own origin.
  const realmOrigin =
    auth === undefined ? undefined : new URL(auth.settings.issuer).origin;
  const formTargets =
    realmOrigin === undefined || realmOrigin === auth?.settings.publicOrigin
      ? []
      : [realmOrigin];

  return (request) => {
    const traceId = makeTraceId();
    const nonce = makeNonce();
    const locale = resolveLocale({
      acceptLanguage: request.headers.get('accept-language'),
      installed: locales,
    });
    let signedIn: Promise<SignedInAdmin | undefined> | undefined;
    const context = {
      traceId,
      locale,
      clientAddress: canonicalAddress(
        (clientAddress(request) ?? '').toLowerCase()
      ),
      nonce,
      log,
      url: new URL(request.url),
      fetchSite: openedBy(request),
      signedIn: () => {
        signedIn ??=
          auth === undefined
            ? Promise.resolve(undefined)
            : auth.signedIn(request);
        return signedIn;
      },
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
    signedIn: () => Promise<SignedInAdmin | undefined>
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
      pathname === BACKCHANNEL_LOGOUT_PATH ||
      pathname === STEP_UP_PATH ||
      pathname === BRAND_LOGO_ACTION_PATH ||
      pathname === CLIENT_LOGO_ACTION_PATH ||
      pathname === REALM_IMPORT_ACTION_PATH ||
      pathname === SEARCH_ACTION_PATH ||
      pathname === INSPECT_TOKEN_ACTION_PATH ||
      pathname === MAPPER_PREVIEW_ACTION_PATH ||
      pathname === PROVIDER_TEST_ACTION_PATH;
    if (request.method === 'POST' && pathname === BACKCHANNEL_LOGOUT_PATH) {
      // The realm's own server posts it, not a page of the console: the signed
      // token decides, not the session's check value or the request's origin.
      if (auth === undefined)
        return errorResponse('not-found', 404, traceId, locale);
      return auth.backchannelLogout(request);
    }
    if (request.method === 'POST' && posts) {
      return pathname === LOGOUT_PATH
        ? signOut(request, traceId, locale, signedIn)
        : runStepUp(request, pathname, traceId, signedIn);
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
      if (
        starts &&
        comesFromAnotherSite(request) &&
        (await signedIn()) !== undefined
      ) {
        return arrivalAt(request, auth, locale);
      }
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
      return auth.callback(request);
    }

    const exported = exportedUserOf(pathname);
    if (exported !== undefined)
      return answerUserExport(request, exported, traceId, locale);

    if (pathname === REALM_FILE_DOWNLOAD_PATH) {
      return answerRealmFileDownload(request, traceId, locale);
    }

    const logo = brandLogoSchemeOf(pathname);
    if (logo !== undefined)
      return answerBrandLogoImage(request, logo, traceId, locale);

    const pictured = clientOfLogoPath(pathname);
    if (pictured !== undefined)
      return answerClientLogoImage(request, pictured, traceId, locale);

    const agent = agentOfAvatarPath(pathname);
    if (agent !== undefined)
      return answerAgentAvatar(request, agent, traceId, locale);

    // A signed-in page calls the admin API, so another site's link gets a page
    // that leads on to it instead; a sign-in's return goes through, once.
    const secure =
      auth !== undefined && auth.settings.publicOrigin.startsWith('https:');
    const arrives = auth !== undefined && followsSignIn(request, secure);
    if (
      auth !== undefined &&
      !arrives &&
      pathname !== SIGNED_OUT_PATH &&
      comesFromAnotherSite(request) &&
      (await signedIn()) !== undefined
    ) {
      return arrivalAt(request, auth, locale);
    }

    const page = await renderPage(request, pathname, traceId, locale);
    if (arrives) page.headers.append('set-cookie', clearArrivalCookie(secure));
    return page;
  }

  /** The page that leads on to the address of `request`, which another site opened. */
  function arrivalAt(
    request: Request,
    { settings }: ConsoleAuth,
    locale: string
  ): Response {
    const { pathname, search } = new URL(request.url);
    return arrivalResponse(
      onwardAddress(`${settings.publicOrigin}${pathname}${search}`),
      locale
    );
  }

  /** The page `render` answers, `no-store`; the `500` error page when it fails. */
  async function renderPage(
    request: Request,
    pathname: string,
    traceId: string,
    locale: string
  ): Promise<Response> {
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

  /** `POST /auth/logout`: from the console's own pages, with the session's check value. */
  async function signOut(
    request: Request,
    traceId: string,
    locale: string,
    signedIn: () => Promise<SignedInAdmin | undefined>
  ): Promise<Response> {
    if (auth === undefined)
      return errorResponse('not-found', 404, traceId, locale);
    if (!fromOwnPages(request, auth.settings.publicOrigin)) {
      return plain(403, 'Forbidden.', { connection: 'close' });
    }
    const admin = await signedIn();
    if (admin === undefined) {
      return new Response(null, {
        status: 303,
        headers: { location: SIGNED_OUT_PATH, 'cache-control': 'no-store' },
      });
    }
    const form = new URLSearchParams(await request.text());
    if (
      !isCsrfValue(
        auth.settings.sessionSecret,
        admin.session.id,
        form.get('csrf')
      )
    ) {
      return plain(403, 'Forbidden.');
    }
    return auth.logout(admin);
  }

  /**
   * `POST /actions/step-up`: the step-up function, for the console's own pages; and the other
   * JSON routes, such as `POST /actions/brand-logo` and `POST /actions/realm-import`, which the
   * same rules admit, each with its own body limit.
   */
  async function runStepUp(
    request: Request,
    pathname: string,
    traceId: string,
    signedIn: () => Promise<SignedInAdmin | undefined>
  ): Promise<Response> {
    const limit =
      pathname === BRAND_LOGO_ACTION_PATH ||
      pathname === CLIENT_LOGO_ACTION_PATH
        ? MAX_LOGO_BODY_BYTES
        : pathname === REALM_IMPORT_ACTION_PATH
          ? MAX_REALM_IMPORT_BODY_BYTES
          : pathname === SEARCH_ACTION_PATH
            ? MAX_SEARCH_BODY_BYTES
            : pathname === INSPECT_TOKEN_ACTION_PATH
              ? MAX_INSPECT_TOKEN_BODY_BYTES
              : pathname === MAPPER_PREVIEW_ACTION_PATH
                ? MAX_MAPPER_PREVIEW_BODY_BYTES
                : pathname === PROVIDER_TEST_ACTION_PATH
                  ? MAX_PROVIDER_TEST_BODY_BYTES
                  : MAX_STEP_UP_BODY_BYTES;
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
    if (Number(request.headers.get('content-length')) > limit) {
      return json(413, {
        kind: 'refused',
        status: 413,
        code: 'payload_too_large',
      });
    }
    const admin = await signedIn();
    if (admin === undefined) return json(401, { kind: 'signedOut' });
    const text = await request.text();
    if (text.length > limit) {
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
    if (!isCsrfValue(auth.settings.sessionSecret, admin.session.id, csrf)) {
      return json(403, { kind: 'refused', status: 403, code: 'forbidden' });
    }
    if (pathname === BRAND_LOGO_ACTION_PATH) {
      return logoChange(
        brandLogoInputOf(body),
        (input) => runBrandLogoAction(admin.admin, input),
        {
          traceId,
          failed: 'a brand logo change could not reach the admin API',
        }
      );
    }
    if (pathname === CLIENT_LOGO_ACTION_PATH) {
      return logoChange(
        clientLogoInputOf(body),
        (input) => runClientLogoAction(admin.admin, input),
        {
          traceId,
          failed: 'a client’s logo change could not reach the admin API',
        }
      );
    }
    if (
      pathname === SEARCH_ACTION_PATH ||
      pathname === INSPECT_TOKEN_ACTION_PATH
    ) {
      return search(pathname, body, admin, traceId);
    }
    if (pathname === MAPPER_PREVIEW_ACTION_PATH)
      return mapperPreview(body, admin, traceId);
    if (pathname === PROVIDER_TEST_ACTION_PATH)
      return providerTest(body, admin, traceId);
    // The page sends its own path: it sends no Referer (`Referrer-Policy: no-referrer`).
    const returnTo = returnPathOf(
      (body as Record<string, unknown>)['returnTo']
    );
    if (pathname === REALM_IMPORT_ACTION_PATH)
      return realmImport(body, admin, returnTo, traceId);
    if ((body as Record<string, unknown>)['action'] === 'preview') {
      const previewInput = previewInputOf(body);
      if (previewInput === undefined) {
        return json(400, { kind: 'refused', status: 400, code: 'bad_request' });
      }
      try {
        return json(
          200,
          await stepUp.preview(admin.admin, previewInput, returnTo)
        );
      } catch (error) {
        log('error', 'a preview could not reach the admin API', {
          traceId,
          error: error instanceof Error ? error.name : 'a non-error value',
        });
        return json(200, {
          kind: 'refused',
          status: 502,
          code: 'admin_api_unavailable',
        });
      }
    }
    const input = stepUpInputOf(body);
    if (input === undefined)
      return json(400, { kind: 'refused', status: 400, code: 'bad_request' });
    let result: Awaited<ReturnType<StepUp['run']>>;
    try {
      // The request is the admin's, whichever of their sessions continues it.
      const owner = admin.session.sub ?? `session:${admin.session.id}`;
      result = await stepUp.run(admin.admin, owner, input, returnTo);
    } catch (error) {
      // The admin API could not be reached, or answered nothing the SDK
      // reads: the page gets JSON, the cause goes to the log by its name.
      log('error', 'a security operation could not reach the admin API', {
        traceId,
        error: error instanceof Error ? error.name : 'a non-error value',
      });
      result = { kind: 'refused', status: 502, code: 'admin_api_unavailable' };
    }
    if (result.kind === 'refused' && result.status >= 500) {
      log('error', 'a security operation failed', {
        traceId,
        status: result.status,
        code: result.code,
        upstreamTraceId: result.traceId,
      });
    }
    return json(200, result);
  }

  /**
   * `POST /actions/realm-import`, its checks passed: the dry run of an import, or its apply
   * through the step-up function. It runs those two operations of the admin API and no other.
   */
  async function realmImport(
    body: object,
    admin: SignedInAdmin,
    returnTo: string,
    traceId: string
  ): Promise<Response> {
    const input = realmImportInputOf(body);
    if (input === undefined) {
      return json(400, { kind: 'refused', status: 400, code: 'bad_request' });
    }
    let result: Awaited<ReturnType<typeof runRealmImport>>;
    try {
      // The request is the admin's, whichever of their sessions continues it.
      const owner = admin.session.sub ?? `session:${admin.session.id}`;
      result = await runRealmImport(
        admin.admin,
        owner,
        input,
        returnTo,
        stepUp
      );
    } catch (error) {
      log('error', 'a realm-file import could not reach the admin API', {
        traceId,
        error: error instanceof Error ? error.name : 'a non-error value',
      });
      result = { kind: 'refused', status: 502, code: 'admin_api_unavailable' };
    }
    if (result.kind === 'refused' && result.status >= 500) {
      log('error', 'a realm-file import failed', {
        traceId,
        status: result.status,
        code: result.code,
        upstreamTraceId: result.traceId,
      });
    }
    return json(200, result);
  }

  /**
   * `POST /actions/search` and `POST /actions/inspect-token`, their checks passed: the palette's
   * search, and the token inspector's inspection. A failure is logged by its name alone: the body,
   * which holds the query or the token, is never logged.
   */
  async function search(
    pathname: string,
    body: object,
    admin: SignedInAdmin,
    traceId: string
  ): Promise<Response> {
    const inspecting = pathname === INSPECT_TOKEN_ACTION_PATH;
    const input = inspecting ? inspectInputOf(body) : searchInputOf(body);
    if (input === undefined) {
      return json(400, { kind: 'refused', status: 400, code: 'bad_request' });
    }
    try {
      return json(
        200,
        'token' in input
          ? await runTokenInspection(admin.admin, input)
          : await runSearch(admin.admin, input)
      );
    } catch (error) {
      log(
        'error',
        inspecting ? 'a token inspection failed' : 'a search failed',
        {
          traceId,
          error: error instanceof Error ? error.name : 'a non-error value',
        }
      );
      return json(200, { kind: 'failed' });
    }
  }

  /**
   * `POST /actions/mapper-preview`, its checks passed: the preview's search of the realm's
   * accounts, or its dry run of a mapper. A failure is logged by its name alone: the body, which
   * may hold a constant's value, is never logged.
   */
  async function mapperPreview(
    body: object,
    admin: SignedInAdmin,
    traceId: string
  ): Promise<Response> {
    const input = mapperPreviewInputOf(body);
    if (input === undefined) {
      return json(400, {
        kind: 'refused',
        status: 400,
        code: 'bad_request',
        errors: [],
      });
    }
    try {
      return json(200, await runMapperPreview(admin.admin, input));
    } catch (error) {
      log('error', 'a token mapper preview failed', {
        traceId,
        error: error instanceof Error ? error.name : 'a non-error value',
      });
      return json(200, { kind: 'failed' });
    }
  }

  /** `POST /actions/provider-test`, its checks passed: the test of a stored identity provider. */
  async function providerTest(
    body: object,
    admin: SignedInAdmin,
    traceId: string
  ): Promise<Response> {
    const input = providerTestInputOf(body);
    if (input === undefined) {
      return json(400, { kind: 'refused', status: 400, code: 'bad_request' });
    }
    try {
      return json(200, await runProviderTest(admin.admin, input));
    } catch (error) {
      log('error', 'a test of an identity provider failed', {
        traceId,
        error: error instanceof Error ? error.name : 'a non-error value',
      });
      return json(200, { kind: 'failed' });
    }
  }

  /**
   * `POST /actions/brand-logo` and `POST /actions/client-logo`, their checks passed: the upload or
   * the removal of a logo, `undefined` for a body that asks neither.
   */
  async function logoChange<Input>(
    input: Input | undefined,
    run: (input: Input) => Promise<unknown>,
    { traceId, failed }: { readonly traceId: string; readonly failed: string }
  ): Promise<Response> {
    if (input === undefined) {
      return json(400, { kind: 'refused', status: 400, code: 'bad_request' });
    }
    try {
      return json(200, await run(input));
    } catch (error) {
      log('error', failed, {
        traceId,
        error: error instanceof Error ? error.name : 'a non-error value',
      });
      return json(200, {
        kind: 'refused',
        status: 502,
        code: 'admin_api_unavailable',
      });
    }
  }
}

/**
 * `value` when it is a path of the console (`/` and no second slash or
 * backslash after it, nothing but printable ASCII), else `/`: where a new
 * sign-in comes back to. The node SDK checks it again when the sign-in starts.
 */
export function returnPathOf(value: unknown): string {
  if (typeof value !== 'string' || value.length > 512) return '/';
  return /^\/(?![/\\])[\x21-\x7e]*$/.test(value) && !value.includes('\\')
    ? value
    : '/';
}
