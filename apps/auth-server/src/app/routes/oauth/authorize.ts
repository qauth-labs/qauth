import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import {
  ceremonyPagePath,
  upstreamStartPath,
} from '@qauth-labs/shared-interaction-contract';
import { resolveFirstPartyProfile } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { env } from '../../../config/env';
import { API_FAMILY_AUDIENCES } from '../../api-conventions/families';
import { AUTHORIZE_BODY_LIMIT_BYTES } from '../../constants';
import {
  accountChoicesOf,
  accountChooserStep,
} from '../../helpers/account-chooser';
import { UNUSABLE_ID_TOKEN_HINT } from '../../helpers/account-decision';
import { accountPoliciesOf } from '../../helpers/account-policies';
import {
  type AuthorizationAccount,
  authorizationAccount,
  hintedAccountUnavailable,
  verifiedIdTokenHint,
} from '../../helpers/authorization-account';
import {
  actionRefusal,
  type AuthorizationAction,
} from '../../helpers/authorization-actions';
import { authorizeErrorHandler } from '../../helpers/authorization-edge-refusal';
import {
  sendAuthorizationError,
  sendUntrustedRedirectPage,
} from '../../helpers/authorization-error';
import {
  authorizationInteractionStart,
  recordUnshowableConsent,
  registrationInteractionStart,
  unshowableTree,
} from '../../helpers/authorization-interaction';
import {
  type AuthorizationOutcome,
  type AuthorizationTarget,
  checkAuthorizationRequest,
  type CheckedAuthorizationRequest,
  decideAuthorization,
  refusalForClient,
} from '../../helpers/authorization-request';
import { createBackgroundTasks } from '../../helpers/background-tasks';
import {
  type BrowserAccounts,
  resolveBrowserSession,
} from '../../helpers/browser-session';
import { sendAuthorizationRefusal } from '../../helpers/ceremony-error-page';
import { unlistedReservedAudiences } from '../../helpers/client-auth';
import { startInteraction } from '../../helpers/interaction';
import type { InteractionRequest } from '../../helpers/interaction-record';
import { buildRedirectUrl } from '../../helpers/oauth-redirect';
import { passkeyFirstStarter } from '../../helpers/passkey-first';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../../helpers/realm-rate-limit';
import { createPromptRefusal } from '../../helpers/registration';
import { passkeysAllowed } from '../../helpers/sign-in-policy';
import {
  allowedUpstreamProvider,
  type RealmUpstreamProviderOf,
  upstreamProviderCatalog,
} from '../../helpers/upstream-providers';
import { emitUserEvent } from '../../helpers/user-events';
import { resolveWalletLoginCapabilityIn } from '../../helpers/wallet-login-request';
import { type AuthorizeQuery, authorizeQuerySchema } from '../../schemas/oauth';

/**
 * The request as an interaction holds it: what its `authorization_details` ask
 * for (#1695), its `qauth_binding_code` (#1714) and the agent it names (#1696) as
 * the checks read them, and never what the client sent.
 */
function heldRequest(
  asked: AuthorizeQuery,
  { agentTask, bindingCode, agentName }: AuthorizationTarget
): InteractionRequest {
  const {
    authorization_details: _details,
    qauth_binding_code: _code,
    agent_id: _agent,
    ...held
  } = asked;
  return {
    ...held,
    ...(bindingCode === null ? {} : { qauth_binding_code: bindingCode }),
    ...(agentName === null ? {} : { agent_id: agentName }),
    ...(agentTask === null ? {} : { agent_task: agentTask }),
  };
}

/**
 * The authorization request without its routing parameters (`qauth_upstream`,
 * #639, and `qauth_link`, #670): the interaction holds the request it routes,
 * never the route.
 */
function withoutUpstreamRoute(query: InteractionRequest): InteractionRequest {
  const held = { ...query };
  delete held.qauth_upstream;
  delete held.qauth_link;
  // Read once, at the endpoint (#548): an ID token, with the claims it
  // carries, is not held longer than the request that sent it. The account it
  // names is (`hinted_sub`).
  delete held.id_token_hint;
  return held;
}

/**
 * GET /oauth/authorize
 * OAuth 2.1 Authorization Code Flow with PKCE.
 *
 * The user authenticates with the browser session (issue #150): the signed
 * __Host-qauth_session cookie. Session + a stored consent covering the
 * requested scopes → issue a code directly. No session, or no such consent,
 * or an agent client (ADR-015 Decision 11) → start an interaction (#628,
 * ADR-019 Decision 6) that holds the validated request, and redirect to the
 * ceremony page with the interaction id only: the auth server serves no page
 * of its own for either (ADR-019 Decision 5). When the interaction finishes,
 * the Interaction API decides the request again and issues the code
 * (helpers/authorization-interaction.ts). `prompt=none` starts no
 * interaction.
 *
 * `qauth_action` (ADR-020 §1) asks for a passkey set-up (`setup_passkey`,
 * #1108) or a wallet link (`link_wallet`, #1507): a fresh sign-in whatever
 * session the browser has, then the set-up on the realm origin, then the
 * code. Only for a client whose `audience` lists the account API, while the
 * realm offers that way to sign in (`actionRefusal`).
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
 * An `Authorization` header authenticates no one here: a request with only
 * that header is treated as one without a session, and one with a session is
 * decided by the session alone.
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
    // One limit for the endpoint, however a request reaches it.
    countMethodsTogether: true,
  };
  // A request the schema refuses goes back to the client once its client and
  // redirect URI check out (#1402). One that cannot, and one over the rate
  // limit, go to the realm's error page when it names one (#1374); every other
  // error goes on to the server's error handler. Set on these two routes
  // alone: the server's handler, which every OAuth endpoint shares, is not
  // changed (ADR-019 Decision 7).
  const errorHandler = authorizeErrorHandler(fastify);
  // No answer of the endpoint is cached (#1847): a redirect carries the
  // authorization code, an error for this browser, or the id of its
  // interaction. Set as an answer is sent, so that no redirect is without it,
  // those of the endpoint's error handler included.
  const onSend = async (
    _request: FastifyRequest,
    reply: FastifyReply,
    payload: unknown
  ) => {
    reply.header('Cache-Control', 'no-store');
    return payload;
  };

  const handler = async (request: FastifyRequest, reply: FastifyReply) => {
    // OIDC Core §3.1.2.1: read the validated params from the body on POST and
    // the query on GET. The SAME Zod schema (`authorizeQuerySchema`) validates
    // both, so `query` is identically shaped and every check below is unchanged.
    const asked = (
      request.method === 'POST' ? request.body : request.query
    ) as AuthorizeQuery;

    // The checks that need no user: the client, its redirect URI, the
    // environment policy, the grant and response type, then `dpop_jkt` and what
    // an agent sends (helpers/authorization-request.ts). A failure of the first four throws
    // a 400 that never redirects: the realm's error page shows it to the
    // person when the realm names one (#708), and the error handler answers
    // it otherwise.
    let checked: CheckedAuthorizationRequest;
    try {
      checked = await checkAuthorizationRequest(fastify, request, asked);
    } catch (error) {
      return sendAuthorizationRefusal(fastify, request, reply, error);
    }
    if (checked.kind === 'refused') {
      return sendAuthorizationError(
        reply,
        checked.client,
        asked.redirect_uri,
        checked.params
      );
    }
    const { target } = checked;
    const held = heldRequest(asked, target);
    if (target.agentTask !== null) {
      // An agent wrote both (ADR-014 §5): each is a JSON string of its own in
      // the line, never a part of a text. The URL in the log has neither.
      const { purpose, task } = target.agentTask.details?.[0] ?? {};
      request.log.info(
        {
          realmId: target.realm.id,
          clientId: target.client.clientId,
          purpose,
          task,
        },
        'an agent type asks for an agent task'
      );
    }

    // #1714: a tree whose ceiling the consent step cannot show whole is refused
    // before anyone signs in, whatever the request goes on with.
    const tooLarge = await unshowableTree(fastify, request, target, held);
    if (tooLarge !== null) {
      return sendAuthorizationError(
        reply,
        target.client,
        asked.redirect_uri,
        tooLarge
      );
    }

    // The account an `id_token_hint` names is the only one the request may end
    // with, whoever signs in for it, so an interaction holds its `sub`. A
    // registration (`prompt=create`) makes a new account and reads no hint.
    const idTokenHint =
      asked.prompt === 'create'
        ? null
        : await verifiedIdTokenHint(
            fastify,
            request,
            target,
            asked.id_token_hint
          );
    const query: InteractionRequest =
      idTokenHint === null || idTokenHint === UNUSABLE_ID_TOKEN_HINT
        ? held
        : { ...held, hinted_sub: idTokenHint.sub };

    // `qauth_action` (#1108): a set-up the request cannot ask for is refused
    // before the person sees any page.
    const refusedAction = actionRefusal(
      query,
      {
        listsAccountAudience:
          unlistedReservedAudiences(target.client, API_FAMILY_AUDIENCES.account)
            .length === 0,
      },
      query.qauth_action !== undefined &&
        (await actionOffered(target, query.qauth_action))
    );
    if (refusedAction !== null)
      return refuse(request, reply, target, query, refusedAction);

    // `prompt=create` (#640): a registration, whatever session the browser has.
    if (query.prompt === 'create')
      return startRegistration(request, reply, target, query);

    // `qauth_link` (#670): the person links an upstream account to theirs,
    // which takes a fresh sign-in to the account whatever session the
    // browser has (NIST SP 800-63C-4 §5.4): the request is decided as one
    // with no session, so it signs in.
    const linkTo = await linkedProviderOf(target, query);

    // What the client alone decides is refused before the browser's accounts
    // are read, so every browser gets the same answer to it.
    const clientRefusal = await refusalForClient(
      request,
      target,
      query,
      target.clientEvent
    );
    if (clientRefusal !== null) {
      return sendAuthorizationError(
        reply,
        target.client,
        query.redirect_uri,
        clientRefusal
      );
    }

    // User authentication: the browser session cookie. An `Authorization`
    // header counts for nothing: without a session the user signs in first. A set-up
    // (`qauth_action`, #1108) takes a fresh sign-in whatever session the
    // browser has, as a link does: decided as a request with no session.
    let browserSession: BrowserSession | null;
    let account: Extract<AuthorizationAccount, { kind: 'decide' }> | undefined;
    if (linkTo !== undefined || query.qauth_action !== undefined) {
      browserSession = await resolveBrowserSession(fastify, request, reply);
    } else {
      // The browser may be signed in to several accounts (#548): which one
      // the request is for, if any, comes first.
      const decided = await authorizationAccount(
        fastify,
        request,
        reply,
        target,
        query,
        idTokenHint
      );
      if (decided.kind === 'error') {
        return sendAuthorizationError(
          reply,
          target.client,
          query.redirect_uri,
          decided.params
        );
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
      linkTo === undefined && query.qauth_action === undefined
        ? browserSession
        : null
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
          // a sign-in or an interaction it needs.
          return sendAuthorizationError(
            reply,
            target.client,
            query.redirect_uri,
            hintedAccountUnavailable(target, query)
          );
        }
        return sendAuthorizationError(
          reply,
          target.client,
          query.redirect_uri,
          outcome.params
        );
      case 'sign_in':
      case 'consent':
        if (outcome.kind === 'sign_in' && linkTo !== undefined) {
          return startUpstream(
            request,
            reply,
            target,
            query,
            outcome,
            browserSession,
            linkTo,
            {
              link: true,
            }
          );
        }
        if (outcome.kind === 'sign_in' && query.qauth_upstream !== undefined) {
          // The request routes to an upstream provider (#639): one the realm
          // has on, hidden or not, starts at once, while the realm and the
          // client allow upstream sign-in (#1504, #1511); any other value is
          // ignored.
          const routed = await allowedUpstreamProvider(
            fastify,
            upstreamProviders,
            { realmId: target.realm.id, clientId: target.client.clientId },
            query.qauth_upstream
          );
          if (routed !== undefined) {
            return startUpstream(
              request,
              reply,
              target,
              query,
              outcome,
              browserSession,
              routed
            );
          }
        }
        return startCeremony(
          request,
          reply,
          target,
          query,
          outcome,
          browserSession
        );
    }
  };

  /**
   * The account chooser (#548, #657, `prompt=select_account`): the person
   * chooses one of the browser's accounts, or signs in to another, and no
   * code is issued without it: an interaction at the `select_account` step, which lists every account the browser
   * holds a live session for, one or several, by display data and an opaque
   * reference; its personal data, so only the flow cookie's holder reads the
   * list. "Use another account" is the step's `identifier` alternative, the
   * switch to the request's sign-in, which ends no session. The interaction
   * carries no session in: the choice is the person's, made in it. A browser
   * with no account the chooser can show starts at the sign-in, which is the
   * choice then.
   */
  const startChooser = async (
    request: FastifyRequest,
    reply: FastifyReply,
    target: AuthorizationTarget,
    query: InteractionRequest,
    accounts: BrowserAccounts
  ) => {
    const choices = await accountChoicesOf(
      fastify,
      accounts.sessions,
      accounts.active?.sid ?? null
    );
    if (choices.length === 0) {
      return startCeremony(
        request,
        reply,
        target,
        query,
        { kind: 'sign_in' },
        null
      );
    }
    const started = await startInteraction(request, reply, {
      request: withoutUpstreamRoute(query),
      step: accountChooserStep(),
      accountChoices: choices,
    });
    return reply.redirect(ceremonyPagePath(started.id), 302);
  };

  /**
   * Whether the realm offers what `action` sets up (`qauth_action`): passkey
   * sign-in (#1108), or wallet sign-in with the key its requests are signed
   * with (#1507), as the account API's sign-in methods say. A passkey is set
   * up in the client's own sign-in, so its policy must allow one too (#1511);
   * a wallet link follows the sign-in and is the realm's alone.
   */
  const actionOffered = async (
    target: AuthorizationTarget,
    action: AuthorizationAction
  ): Promise<boolean> => {
    switch (action) {
      case 'setup_passkey':
        return passkeysAllowed(fastify, {
          realmId: target.realm.id,
          clientId: target.client.clientId,
        });
      case 'link_wallet':
        return (
          (await resolveWalletLoginCapabilityIn(fastify, target.realm)) !==
          undefined
        );
    }
  };

  /**
   * The provider `qauth_link` names (#670), when the request may link one:
   * the client is an operator-flagged first-party one (ADR-017 Decision 2),
   * as the account console is, and the realm has the provider on, hidden or
   * not, and it and the client allow upstream sign-in (#1504, #1511).
   * Otherwise the parameter is ignored.
   */
  const linkedProviderOf = async (
    target: AuthorizationTarget,
    query: InteractionRequest
  ): Promise<RealmUpstreamProviderOf | undefined> => {
    if (query.qauth_link === undefined) return undefined;
    if (resolveFirstPartyProfile(target.client) === null) return undefined;
    return allowedUpstreamProvider(
      fastify,
      upstreamProviders,
      { realmId: target.realm.id, clientId: target.client.clientId },
      query.qauth_link
    );
  };

  /**
   * The routing parameter (`qauth_upstream`, #639) named a provider the realm
   * has on: start an interaction for the request, as a ceremony does, and
   * send the browser to the route that starts the provider in it
   * (`upstreamStartPath`), which answers the waiting page. The provider's leg
   * runs in an interaction bound to the flow cookie. The interaction holds the request
   * without the routing parameter, so a way back to the first step shows it.
   * For `qauth_link` (#670) the interaction holds a `requested` link of the
   * provider, whose callback shows the `upstream_link` step, then the account's sign-in.
   */
  const startUpstream = async (
    request: FastifyRequest,
    reply: FastifyReply,
    target: AuthorizationTarget,
    query: InteractionRequest,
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
      return sendAuthorizationError(
        reply,
        target.client,
        query.redirect_uri,
        start.error
      );
    }
    const started = await startInteraction(request, reply, {
      request: held,
      ...start,
      ...(options.link === true
        ? {
            upstreamLink: {
              state: 'requested',
              provider: routed.entry.provider,
            },
          }
        : {}),
    });
    return reply.redirect(
      upstreamStartPath(routed.entry.provider, started.id),
      302
    );
  };

  /**
   * The sign-in or the consent (#628, ADR-019 Decision 6): start an
   * interaction that holds the validated request, bound to this browser by
   * the flow cookie, and redirect to the ceremony page with its id and nothing else.
   * The sign-in starts at the identifier step, `login_hint` as its prefill
   * (for a sign-in asked for again with none, the signed-in account, #619);
   * a consent at the consent step, for the signed-in user. Either records
   * the browser session the request came with, when there is one, so "Not
   * you?" ends it when the screen shows its account (#964). A request too large
   * to hold is refused with `invalid_request`.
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
    query: InteractionRequest,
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
        await recordUnshowableConsent(
          request,
          target,
          browserSession,
          start.error
        );
      }
      // Shown on the issuer whoever provisioned the client: the client learns
      // nothing about the accounts of the browser from this error.
      return sendUntrustedRedirectPage(
        reply,
        {
          location: buildRedirectUrl(query.redirect_uri, start.error),
          params: start.error,
        },
        'signed_in_account'
      );
    }
    // The routing parameter named no provider the realm has on: the
    // interaction holds the request without it.
    const held = withoutUpstreamRoute(query);
    // Passkey-first (#651): while passkey sign-in is on, a sign-in with no
    // `login_hint` starts at the engine's first round, the passkey asked for
    // and the identifier step beside it. A sign-in asked for again that
    // pre-selects the signed-in account (#619) starts at the identifier step,
    // as one with a `login_hint` does, while the realm allows passwords.
    const first =
      outcome.kind === 'sign_in' && passkeyFirst !== undefined
        ? await passkeyFirst(
            request,
            reply,
            target.realm,
            held,
            held.login_hint !== undefined ||
              start.personal?.['login_hint'] !== undefined
          )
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
    query: InteractionRequest,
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
    query: InteractionRequest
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
      passkeyFirst !== undefined
        ? await passkeyFirst(
            request,
            reply,
            target.realm,
            held,
            held.login_hint !== undefined
          )
        : null;
    const started = await startInteraction(request, reply, {
      request: held,
      ...registrationInteractionStart(held, browserSession),
      ...(first ?? {}),
    });
    return reply.redirect(ceremonyPagePath(started.id), 302);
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
      onSend,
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
      onSend,
      errorHandler,
      // The authorize endpoint is unauthenticated and its body is a handful of
      // short form fields, all individually bounded by `authorizeQuerySchema`.
      // Fastify's 1 MB default has no purpose here and would let a caller push
      // a megabyte through body parsing and Zod on every request before any of
      // those bounds apply: the pre-authentication surface is bounded at the
      // edge.
      bodyLimit: AUTHORIZE_BODY_LIMIT_BYTES,
    },
    handler
  );
}
