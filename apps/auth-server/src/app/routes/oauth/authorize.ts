import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import { ceremonyPagePath } from '@qauth-labs/shared-interaction-contract';
import { resolveFirstPartyProfile } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { ZodTypeProvider } from 'fastify-type-provider-zod';

import { env } from '../../../config/env';
import { API_FAMILY_AUDIENCES } from '../../api-conventions/families';
import { AUTHORIZE_BODY_LIMIT_BYTES } from '../../constants';
import { accountChoicesOf, accountChooserStep } from '../../helpers/account-chooser';
import { accountPoliciesOf } from '../../helpers/account-policies';
import {
  type AuthorizationAccount,
  authorizationAccount,
  hintedAccountUnavailable,
} from '../../helpers/authorization-account';
import { actionRefusal } from '../../helpers/authorization-actions';
import { authorizeErrorHandler } from '../../helpers/authorization-edge-refusal';
import { sendAuthorizationError } from '../../helpers/authorization-error';
import {
  authorizationInteractionStart,
  recordUnshowableConsent,
  registrationInteractionStart,
} from '../../helpers/authorization-interaction';
import {
  type AuthorizationOutcome,
  type AuthorizationTarget,
  checkAuthorizationRequest,
  type CheckedAuthorizationRequest,
  decideAuthorization,
} from '../../helpers/authorization-request';
import { createBackgroundTasks } from '../../helpers/background-tasks';
import { type BrowserAccounts, resolveBrowserSession } from '../../helpers/browser-session';
import { sendAuthorizationRefusal } from '../../helpers/ceremony-error-page';
import { unlistedReservedAudiences } from '../../helpers/client-auth';
import { startInteraction } from '../../helpers/interaction';
import { passkeyFirstStarter } from '../../helpers/passkey-first';
import {
  appendAuthorizeParams,
  redirectToLoginWithPendingAuthorization,
} from '../../helpers/pending-authorization';
import { realmRateLimitKey, resolveRealmRateLimitMax } from '../../helpers/realm-rate-limit';
import { createPromptRefusal } from '../../helpers/registration';
import {
  type RealmUpstreamProviderOf,
  upstreamProviderCatalog,
} from '../../helpers/upstream-providers';
import { emitUserEvent } from '../../helpers/user-events';
import { type AuthorizeQuery, authorizeQuerySchema } from '../../schemas/oauth';

/**
 * The authorize request expressed as a URL with its parameters in the query
 * string. On GET this is simply `request.url`. On POST (OIDC Core §3.1.2.1)
 * the parameters arrived form-encoded in the body, so we reconstruct an
 * equivalent authorize URL from the validated body: the /ui/login +
 * /ui/consent round-trips bounce the user back to the authorization endpoint
 * via a GET — so a POST request must round-trip through a query string all the
 * same.
 *
 * This string is ONLY ever forwarded, for the receiving route to parse and
 * validate again. Never read a parameter back out of it: a second parser does
 * not split every string the way Fastify's does, so it can find a value the
 * schema never saw. Parameters come from the validated `query`.
 *
 * Only scalars and flat lists of scalars are carried
 * ({@link appendAuthorizeParams}), which is all a query string can hold: the
 * body may be JSON.
 */
function buildAuthorizeUrlWithParams(request: FastifyRequest): string {
  if (request.method !== 'POST') {
    return request.url;
  }
  const path = request.url.split('?')[0];
  const body = (request.body ?? {}) as Record<string, unknown>;
  const usp = new URLSearchParams();
  appendAuthorizeParams(usp, body);
  const qs = usp.toString();
  return qs.length > 0 ? `${path}?${qs}` : path;
}

/**
 * The authorization request without its routing parameters (`qauth_upstream`,
 * #639, and `qauth_link`, #670): the interaction holds the request it routes,
 * never the route.
 */
function withoutUpstreamRoute(query: AuthorizeQuery): AuthorizeQuery {
  const held = { ...query };
  delete held.qauth_upstream;
  delete held.qauth_link;
  // Read once, at the endpoint (#548): an ID token, with the claims it
  // carries, is not held longer than the request that sent it.
  delete held.id_token_hint;
  return held;
}

/**
 * The authorize URL a server-rendered page carries (#548): the request
 * without the parameters that would send the person back to the same page,
 * or that the page has no use for. `prompt=select_account` asked for the
 * choice the sign-in made; the hints picked among the browser's accounts,
 * the person may have signed in to another, and the consent page reads the
 * account the browser acts as. An `id_token_hint`, with the claims it
 * carries, is read once, here, and never put in a page's URL. Rebuilt from
 * the validated request, as a POST's is, when there is something to leave
 * out.
 */
function pageReturnUrl(request: FastifyRequest, query: AuthorizeQuery): string {
  const chooser = query.prompt === 'select_account';
  if (!chooser && query.login_hint === undefined && query.id_token_hint === undefined) {
    return buildAuthorizeUrlWithParams(request);
  }
  const held: Record<string, unknown> = { ...query };
  if (chooser) delete held['prompt'];
  delete held['login_hint'];
  delete held['id_token_hint'];
  const usp = new URLSearchParams();
  appendAuthorizeParams(usp, held);
  const path = request.url.split('?')[0];
  const qs = usp.toString();
  return qs.length > 0 ? `${path}?${qs}` : path;
}

/**
 * GET /oauth/authorize
 * OAuth 2.1 Authorization Code Flow with PKCE.
 *
 * The user authenticates with the browser session (issue #150): the signed
 * __Host-qauth_session cookie. No session → redirect to /ui/login with a
 * `return_to` pointing at `/ui/resume/<handle>`; the authorize URL itself is
 * parked server-side (see helpers/pending-authorization.ts, #316). Session +
 * no prior consent covering the requested scopes, or an agent client
 * (ADR-015 Decision 11) → redirect to the consent screen at /ui/consent.
 * Otherwise issue a code directly.
 *
 * With INTERACTION_UI_ENABLED on (#628, ADR-019 Decision 6), the sign-in and
 * the consent are interactions instead of those pages: the endpoint starts
 * one that holds the validated request and redirects to the ceremony page
 * with the interaction id only. The checks and the decision are the same
 * code in both modes (helpers/authorization-request.ts); when the
 * interaction finishes, the Interaction API decides the request again and
 * issues the code (helpers/authorization-interaction.ts). `prompt=none`
 * starts no interaction in either mode.
 *
 * `qauth_action=setup_passkey` (#1108; ADR-020 §1) asks for a passkey set-up:
 * a fresh sign-in whatever session the browser has, then the engine's
 * passkey enrolment, then the code, in an interaction on the realm origin.
 * Only for a client whose `audience` lists the account API, while the
 * interaction UI and passkey sign-in are on (`actionRefusal`).
 *
 * `prompt=create` (#640; OpenID Connect Prompt Create 1.0) starts a
 * registration: an interaction whose sign-in engine rounds create a password
 * account once an emailed code proved the mailbox and a new password met the
 * realm's policy. Only with the `openid` scope, while the realm allows sign-up
 * and the client's `hosted_flows` name `register`, and without `max_age`
 * (`createPromptRefusal`); a browser already signed in registers all the same.
 *
 * An operator-flagged first-party client (ADR-017 Decision 9) skips the
 * screen without a stored consent for its non-dangerous scopes: the
 * administrative consent, audited on every code as `consent.administrative`.
 * A `native_backend` client's request is treated as `prompt=login` whatever
 * it says, so its browser leg always meets a visible login.
 *
 * The legacy Bearer path, which authenticated the user from the developer
 * portal's access token with no sign-in and no consent screen, is retired
 * (#524): an `Authorization` header authenticates no one here, and a request
 * with only that header is treated as one without a session.
 */
export default async function (fastify: FastifyInstance) {
  const upstreamProviders = upstreamProviderCatalog(fastify);
  // OIDC Core §3.1.2.1: the authorization endpoint MUST support BOTH GET (params
  // in the query string) and POST (params form-encoded in the body). ONE shared
  // config and ONE shared handler back both methods, so their behaviour —
  // validation, PKCE, redirect-uri checks, step-up, rate limiting, error shapes —
  // is byte-for-byte identical; only where the parameters are read differs.
  const config = {
    // Reads and sets the browser session cookie: the realm host only (#486).
    surface: 'browser' as const,
    // An OAuth protocol endpoint: an error it does not redirect answers the
    // RFC 6749 body, not a problem document (ADR-019 Decision 7, #513).
    errorFormat: 'oauth' as const,
    rateLimit: {
      // Environment-aware cap (ADR-008 §5, #209): a production realm ceiling
      // forces the strict cap; a development/staging ceiling permits the
      // lenient cap. Resolved from the request's realm (#487) because rate
      // limiting runs before the client is authenticated. Fail-safe to strict.
      max: (request: FastifyRequest) =>
        resolveRealmRateLimitMax(request.realm, {
          lenientMax: env.AUTHORIZE_RATE_LIMIT_LENIENT,
          strictMax: env.AUTHORIZE_RATE_LIMIT,
        }),
      timeWindow: env.AUTHORIZE_RATE_WINDOW * 1000,
      keyGenerator: realmRateLimitKey,
    },
  };
  // The refusals Fastify answers before the handler runs, a request the
  // schema refuses and one over the rate limit, go to the realm's error page
  // when it names one and they cannot go back to the client (#1374); every
  // other error goes on to the server's error handler, as before. Set on
  // these two routes alone: the server's handler, which every OAuth endpoint
  // shares, is not changed (ADR-019 Decision 7).
  const errorHandler = authorizeErrorHandler(fastify);

  const handler = async (request: FastifyRequest, reply: FastifyReply) => {
    // OIDC Core §3.1.2.1: read the validated params from the body on POST and
    // the query on GET. The SAME Zod schema (`authorizeQuerySchema`) validates
    // both, so `query` is identically shaped and every check below is unchanged.
    const query = (request.method === 'POST' ? request.body : request.query) as AuthorizeQuery;

    // The checks that need no user: the client, its redirect URI, the
    // environment policy, the grant and response type, then `dpop_jkt`
    // (helpers/authorization-request.ts). A failure of the first four throws
    // a 400 that never redirects: the realm's error page shows it to the
    // person when the realm names one (#708), and the error handler answers
    // it otherwise.
    let checked: CheckedAuthorizationRequest;
    try {
      checked = await checkAuthorizationRequest(fastify, request, query);
    } catch (error) {
      return sendAuthorizationRefusal(fastify, request, reply, error);
    }
    if (checked.kind === 'refused') {
      return sendAuthorizationError(reply, checked.client, query.redirect_uri, checked.params);
    }
    const { target } = checked;

    // `qauth_action` (#1108): a set-up the request cannot ask for is refused
    // before the person sees any page.
    const refusedAction = actionRefusal(
      query,
      {
        listsAccountAudience:
          unlistedReservedAudiences(target.client, API_FAMILY_AUDIENCES.account).length === 0,
      },
      env.INTERACTION_UI_ENABLED === true && fastify.passkeySignIn === true
    );
    if (refusedAction !== null) return refuse(request, reply, target, query, refusedAction);

    // `prompt=create` (#640): a registration, whatever session the browser has.
    if (query.prompt === 'create') return startRegistration(request, reply, target, query);

    // `qauth_link` (#670): the person links an upstream account to theirs,
    // which takes a fresh sign-in to the account whatever session the
    // browser has (NIST SP 800-63C-4 §5.4): the request is decided as one
    // with no session, so it signs in.
    const linkTo = await linkedProviderOf(target, query);

    // User authentication: the browser session cookie. The legacy Bearer
    // path is retired (#524), so an `Authorization` header counts for
    // nothing: without a session the user signs in first. A set-up
    // (`qauth_action`, #1108) takes a fresh sign-in whatever session the
    // browser has, as a link does: decided as a request with no session.
    let browserSession: BrowserSession | null;
    let account: Extract<AuthorizationAccount, { kind: 'decide' }> | undefined;
    if (linkTo !== undefined || query.qauth_action !== undefined) {
      browserSession = await resolveBrowserSession(fastify, request, reply);
    } else {
      // The browser may be signed in to several accounts (#548): which one
      // the request is for, if any, comes first.
      const decided = await authorizationAccount(fastify, request, reply, target, query);
      if (decided.kind === 'error') {
        return sendAuthorizationError(reply, target.client, query.redirect_uri, decided.params);
      }
      if (decided.kind === 'chooser') {
        return startChooser(request, reply, target, query, decided.accounts);
      }
      account = decided;
      browserSession = decided.session;
    }
    const outcome = await decideAuthorization(
      fastify,
      request,
      target,
      query,
      linkTo === undefined && query.qauth_action === undefined ? browserSession : null
    );

    switch (outcome.kind) {
      case 'code':
        // The browser goes on as the account it was issued a code for.
        await account?.select?.();
        return reply.redirect(outcome.location, 302);
      case 'error':
        // Before the person has seen any QAuth page: shown on the issuer
        // for a client no operator provisioned (RFC 9700 §4.11.2).
        if (account?.hinted === true) {
          // A hinted account the request cannot go on with is answered as one
          // the browser does not hold, whatever the refusal (#548): a consent,
          // a sign-in or an interaction it needs, or a scope or a resource
          // refused for the client once an account is there.
          return sendAuthorizationError(
            reply,
            target.client,
            query.redirect_uri,
            hintedAccountUnavailable(target, query)
          );
        }
        return sendAuthorizationError(reply, target.client, query.redirect_uri, outcome.params);
      case 'sign_in':
      case 'consent':
        if (outcome.kind === 'sign_in' && linkTo !== undefined) {
          return startUpstream(request, reply, target, query, outcome, browserSession, linkTo, {
            link: true,
          });
        }
        if (outcome.kind === 'sign_in' && query.qauth_upstream !== undefined) {
          // The request routes to an upstream provider (#639): one the realm
          // has on, hidden or not, starts at once; any other value is ignored.
          const routed = await upstreamProviders.find(target.realm.id, query.qauth_upstream);
          if (routed !== undefined) {
            return startUpstream(request, reply, target, query, outcome, browserSession, routed);
          }
        }
        if (env.INTERACTION_UI_ENABLED) {
          return startCeremony(request, reply, target, query, outcome, browserSession);
        }
        // The consent page reads the account the browser acts as.
        if (outcome.kind === 'consent') await account?.select?.();
        return sendToPage(request, reply, query, outcome);
    }
  };

  /**
   * The account chooser (#548, #657, `prompt=select_account`): the person
   * chooses one of the browser's accounts, or signs in to another, and no
   * code is issued without it. With INTERACTION_UI_ENABLED on, an interaction
   * at the `select_account` step, which lists every account the browser
   * holds a live session for, one or several, by display data and an opaque
   * reference; its personal data, so only the flow cookie's holder reads the
   * list. "Use another account" is the step's `identifier` alternative, the
   * switch to the request's sign-in, which ends no session. The interaction
   * carries no session in: the choice is the person's, made in it. A browser
   * with no account the chooser can show starts at the sign-in, which is the
   * choice then; so does the server-rendered sign-in page, its return trip
   * without the prompt and the intent in the pending authorization. With
   * ACCOUNT_CHOOSER_ENABLED off (the default), the interaction starts at the
   * sign-in as before the chooser: the bundled ceremony app has no screen for
   * the step yet (#658).
   */
  const startChooser = async (
    request: FastifyRequest,
    reply: FastifyReply,
    target: AuthorizationTarget,
    query: AuthorizeQuery,
    accounts: BrowserAccounts
  ) => {
    if (env.INTERACTION_UI_ENABLED) {
      if (!env.ACCOUNT_CHOOSER_ENABLED) {
        return startCeremony(request, reply, target, query, { kind: 'sign_in' }, null);
      }
      const choices = await accountChoicesOf(
        fastify,
        accounts.sessions,
        accounts.active?.sid ?? null
      );
      if (choices.length === 0) {
        return startCeremony(request, reply, target, query, { kind: 'sign_in' }, null);
      }
      const started = await startInteraction(request, reply, {
        request: withoutUpstreamRoute(query),
        step: accountChooserStep(),
        accountChoices: choices,
      });
      return reply.redirect(ceremonyPagePath(started.id), 302);
    }
    return redirectToLoginWithPendingAuthorization(fastify, reply, pageReturnUrl(request, query), {
      intent: 'select_account',
    });
  };

  /**
   * The provider `qauth_link` names (#670), when the request may link one:
   * the interaction UI is on, where the sign-in to the existing account runs
   * in the same interaction; the client is an operator-flagged first-party
   * one (ADR-017 Decision 2), as the account console is; and the realm has
   * the provider on, hidden or not. Otherwise the parameter is ignored.
   */
  const linkedProviderOf = async (
    target: AuthorizationTarget,
    query: AuthorizeQuery
  ): Promise<RealmUpstreamProviderOf | undefined> => {
    if (query.qauth_link === undefined || env.INTERACTION_UI_ENABLED !== true) return undefined;
    if (resolveFirstPartyProfile(target.client) === null) return undefined;
    return upstreamProviders.find(target.realm.id, query.qauth_link);
  };

  /**
   * The routing parameter (`qauth_upstream`, #639) named a provider the realm
   * has on: start an interaction for the request, as a ceremony does, and
   * send the browser to the route that starts the provider in it
   * (`/ui/upstream/<type>/start`), which answers the waiting page. Whichever
   * sign-in UI the deployment runs, the provider's leg runs in an
   * interaction bound to the flow cookie. The interaction holds the request
   * without the routing parameter, so a way back to the first step shows it.
   * For `qauth_link` (#670) the interaction holds a `requested` link of the
   * provider, which its callback turns into the sign-in to the account.
   */
  const startUpstream = async (
    request: FastifyRequest,
    reply: FastifyReply,
    target: AuthorizationTarget,
    query: AuthorizeQuery,
    outcome: Extract<AuthorizationOutcome, { kind: 'sign_in' }>,
    browserSession: BrowserSession | null,
    routed: RealmUpstreamProviderOf,
    options: { readonly link?: boolean } = {}
  ) => {
    const held = withoutUpstreamRoute(query);
    const start = await authorizationInteractionStart(
      fastify,
      outcome,
      held,
      target,
      browserSession,
      { linking: options.link === true }
    );
    if ('error' in start) {
      return sendAuthorizationError(reply, target.client, query.redirect_uri, start.error);
    }
    const started = await startInteraction(request, reply, {
      request: held,
      ...start,
      ...(options.link === true
        ? { upstreamLink: { state: 'requested', provider: routed.entry.provider } }
        : {}),
    });
    const type = encodeURIComponent(routed.entry.provider);
    return reply.redirect(
      `/ui/upstream/${type}/start?interaction=${encodeURIComponent(started.id)}`,
      302
    );
  };

  /**
   * INTERACTION_UI_ENABLED (#628, ADR-019 Decision 6): start an interaction
   * that holds the validated request, bound to this browser by the flow
   * cookie, and redirect to the ceremony page with its id and nothing else.
   * The sign-in starts at the identifier step, `login_hint` as its prefill
   * (for a sign-in asked for again with none, the signed-in account, #619);
   * a consent at the consent step, for the signed-in user. Either records
   * the browser session the request came with, when there is one, so "Not
   * you?" ends it when the screen shows its account (#964). A request too large to hold is refused with
   * `invalid_request`, as the stash refuses it.
   */
  // The passkey-first start (#651), while passkey sign-in is on: it builds
  // the sign-in engines on its first request; their mail's background tasks
  // are created now, since those register a hook, which Fastify refuses once
  // the server started.
  const passkeyFirst =
    fastify.passkeySignIn === true
      ? passkeyFirstStarter(fastify, createBackgroundTasks(fastify))
      : undefined;

  const startCeremony = async (
    request: FastifyRequest,
    reply: FastifyReply,
    target: AuthorizationTarget,
    query: AuthorizeQuery,
    outcome: Extract<AuthorizationOutcome, { kind: 'sign_in' | 'consent' }>,
    browserSession: BrowserSession | null
  ) => {
    const start = await authorizationInteractionStart(
      fastify,
      outcome,
      query,
      target,
      browserSession
    );
    if ('error' in start) {
      // Only a consent, which is always for a session, can be refused here.
      if (browserSession !== null) {
        await recordUnshowableConsent(request, target, browserSession, start.error);
      }
      return sendAuthorizationError(reply, target.client, query.redirect_uri, start.error);
    }
    // The routing parameter named no provider the realm has on: the
    // interaction holds the request without it.
    const held = withoutUpstreamRoute(query);
    // Passkey-first (#651): while passkey sign-in is on, a sign-in with no
    // `login_hint` starts at the engine's first round, the passkey asked for
    // and the identifier step beside it. A sign-in asked for again that
    // pre-selects the signed-in account (#619) starts at the identifier step,
    // as one with a `login_hint` does.
    const first =
      outcome.kind === 'sign_in' &&
      passkeyFirst !== undefined &&
      start.personal?.['login_hint'] === undefined
        ? await passkeyFirst(request, reply, target.realm, held)
        : null;
    const started = await startInteraction(request, reply, {
      request: held,
      ...start,
      ...(first ?? {}),
    });
    return reply.redirect(ceremonyPagePath(started.id), 302);
  };

  /**
   * Refuse the request on the client's `redirect_uri` (or on the issuer, for
   * a client no operator provisioned), recorded as `authorization.failed`
   * with its reason.
   */
  const refuse = async (
    request: FastifyRequest,
    reply: FastifyReply,
    target: AuthorizationTarget,
    query: AuthorizeQuery,
    refusal: {
      readonly error: 'invalid_request' | 'unauthorized_client';
      readonly reason: string;
      readonly description: string;
    }
  ) => {
    await emitUserEvent(
      request,
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: refusal.error, reason: refusal.reason },
      target.clientEvent
    );
    return sendAuthorizationError(reply, target.client, query.redirect_uri, {
      error: refusal.error,
      error_description: refusal.description,
      state: query.state ?? undefined,
      iss: target.iss,
    });
  };

  /**
   * `prompt=create` (#640; ADR-017 Decisions 3 and 8): refused, before the
   * person sees any page, unless the request asks for `openid`, the realm and
   * the client both allow registration and it carries no `max_age`
   * (`createPromptRefusal`); each refusal is recorded as
   * `authorization.failed`. Otherwise an interaction starts at the identifier
   * step, the request held without its routing parameter: an upstream
   * provider never registers here. While passkey sign-in is on, one with no
   * `login_hint` starts at the engine's first round instead (#655): a passkey
   * to create the account with, preferred, the address step beside it.
   */
  const startRegistration = async (
    request: FastifyRequest,
    reply: FastifyReply,
    target: AuthorizationTarget,
    query: AuthorizeQuery
  ) => {
    const refusal = createPromptRefusal(
      accountPoliciesOf(fastify, target.realm),
      target.client,
      query
    );
    if (refusal !== null) return refuse(request, reply, target, query, refusal);
    const browserSession = await resolveBrowserSession(fastify, request, reply);
    const held = withoutUpstreamRoute(query);
    const first =
      passkeyFirst !== undefined ? await passkeyFirst(request, reply, target.realm, held) : null;
    const started = await startInteraction(request, reply, {
      request: held,
      ...registrationInteractionStart(held, browserSession),
      ...(first ?? {}),
    });
    return reply.redirect(ceremonyPagePath(started.id), 302);
  };

  /**
   * The server-rendered pages, while INTERACTION_UI_ENABLED is off: the
   * sign-in goes through `/ui/login` and comes back through
   * `/ui/resume/{handle}`, the authorize URL parked server-side under the
   * handle rather than nested into `return_to` (#316 follow-up: a 2048-char
   * raw-JSON `state` nested into the login URL produced a ~10.4 KB Location
   * header, which a reverse proxy rejects before the login page ever
   * renders). The consent screen gets the authorize parameters in its query.
   */
  const sendToPage = (
    request: FastifyRequest,
    reply: FastifyReply,
    query: AuthorizeQuery,
    outcome: Extract<AuthorizationOutcome, { kind: 'sign_in' | 'consent' }>
  ) => {
    if (outcome.kind === 'sign_in') {
      return redirectToLoginWithPendingAuthorization(fastify, reply, pageReturnUrl(request, query));
    }
    const requestUrlWithParams = pageReturnUrl(request, query);
    // Guard the `?` index: `pageReturnUrl` can return a
    // query-less path (empty reconstructed POST body), and `slice(-1)` would
    // yield a corrupt `/ui/consent<lastchar>`.
    const qIndex = requestUrlWithParams.indexOf('?');
    const returnQuery = qIndex >= 0 ? requestUrlWithParams.slice(qIndex) : '';
    return reply.redirect(`/ui/consent${returnQuery}`, 302);
  };

  const app = fastify.withTypeProvider<ZodTypeProvider>();
  app.get(
    '/authorize',
    {
      schema: {
        description:
          'OAuth 2.1 authorization endpoint (GET). Issues an authorization code with PKCE and redirects to the client redirect_uri.',
        tags: ['OAuth', 'Authorization'],
        'x-qauth-stability': 'stable',
        // 503: a CIMD client's metadata document could not be fetched now (#1178).
        'x-qauth-errors': [400, 503],
        querystring: authorizeQuerySchema,
      },
      config,
      errorHandler,
    },
    handler
  );
  // OIDC Core §3.1.2.1: the POST form of the SAME endpoint. Identical schema
  // (validated as the body), config, and handler — only the parameter source
  // differs (form-encoded body vs query string).
  app.post(
    '/authorize',
    {
      schema: {
        description:
          'OAuth 2.1 authorization endpoint (POST). Identical to GET; parameters are form-encoded in the request body (OIDC Core §3.1.2.1).',
        tags: ['OAuth', 'Authorization'],
        'x-qauth-stability': 'stable',
        // 503: a CIMD client's metadata document could not be fetched now (#1178).
        'x-qauth-errors': [400, 503],
        body: authorizeQuerySchema,
      },
      config,
      errorHandler,
      // The authorize endpoint is unauthenticated and its body is a handful of
      // short form fields, all individually bounded by `authorizeQuerySchema`.
      // Fastify's 1 MB default has no purpose here and would let a caller push
      // a megabyte through body parsing and Zod on every request before any of
      // those bounds apply. Matches PENDING_AUTHORIZATION_MAX_URL_BYTES's
      // reasoning: bound the pre-authentication surface at the edge.
      bodyLimit: AUTHORIZE_BODY_LIMIT_BYTES,
    },
    handler
  );
}
