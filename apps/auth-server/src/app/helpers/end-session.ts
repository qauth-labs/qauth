import type {
  IdTokenHint,
  VerifiedIdTokenHint,
} from '@qauth-labs/fastify-plugin-jwt';
import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import { interactionPersonalView } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { JWTInvalidError } from '@qauth-labs/shared-errors';
import {
  ceremonyPagePath,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import { redirectTarget } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import type { EndSessionParams, LogoutRequest } from '../schemas/end-session';
import { isOperatorProvisionedClient } from './authorization-error';
import {
  BrowserSignOutIncompleteError,
  endBrowserSession,
  forgetBrowserSessions,
  listBrowserAccounts,
  liveBrowserSession,
  resolveBrowserSession,
  signOutAllBrowserAccounts,
} from './browser-session';
import {
  ceremonyErrorPageOf,
  ceremonyErrorPageUrl,
  sendToCeremonyErrorPage,
} from './ceremony-error-page';
import { cimdPolicyOf } from './cimd-policy';
import { clientDisplay } from './client-display';
import { resolveClient, type ResolvedClient } from './client-resolution';
import { isClientUsable } from './client-status';
import { redirectHost } from './consent';
import { sendEndSessionPage } from './end-session-pages';
import { resolveEnvironmentPolicy } from './environment-policy';
import { safeUrl } from './html';
import { startLogoutInteraction } from './interaction';
import type {
  CarriedSession,
  InteractionPersonalData,
  InteractionStep,
} from './interaction-record';
import { eventClientIdOf } from './interaction-record';
import { isRedirectUriAllowedForPolicy } from './oauth-redirect';
import { buildRealmUrl, tokenRealm } from './realm-url';
import { type RealmRow, requestRealm } from './request-realm';
import { readCookie, SESSION_COOKIE_NAME } from './session-cookie';
import { readSessionSideRecord } from './session-side-record';
import { treesAtOwnSignOut } from './sign-out-trees';
import { emitUserEvent } from './user-events';

/**
 * RP-INITIATED LOGOUT (#675; OpenID Connect RP-Initiated Logout 1.0; ADR-017
 * phase F0, ADR-019 Decision 4): the rules of `GET`/`POST /oauth/end-session`
 * and of the `logout_confirm` interaction it starts. The flow graph is
 * `graphs/flows/core/logout`.
 *
 * - **The hint.** An `id_token_hint` must be an ID token of this realm: its
 *   signature, its issuer and its `typ` verify; an expired one is accepted
 *   (§2). One that does not verify counts as no hint: it names no client and
 *   no account. With hybrid signing on, only a hint whose post-quantum half
 *   verifies as well (ADR-022 §5, #1235), or whose key belongs to no set and
 *   so makes no other signature, names an account or a session. One of a
 *   key of a set that passes the classical check alone names its client, as
 *   `client_id` would: when it has expired, so its signatures are no longer
 *   kept, it names the browser's own session its `sid` names as well (§2),
 *   and nothing else; when it has not (signed while hybrid signing was off, or
 *   forged), nothing else at all. Otherwise the person confirms, and the
 *   account is the browser's active one.
 * - **The client.** `client_id`, or the hint's audience. With both, they must
 *   match (§2), or the request is refused.
 * - **The return URI.** `post_logout_redirect_uri` must be, exactly, one of the
 *   named client's `post_logout_redirect_uris` (§3.1), allowed by the redirect
 *   policy, while the client may be used. Otherwise the request is refused: an
 *   information page, nothing ended, and never a redirect. A client that
 *   registered none never gets one.
 * - **The session.** Only when a valid hint names one of the browser's
 *   accounts and, by its `sid`, that account's session in the browser, and
 *   the client it was issued to may still be used, does it end at once. A valid hint of a client that may
 *   still be used whose `sid` names a logout-only session of its account
 *   (#1144: a registration's, a reset's or an app's sign-in at the
 *   authorization challenge endpoint, #665, which no browser holds) ends that
 *   one at once too, whatever the browser holds: only the app holds the ID
 *   token that names it. Otherwise a signed-in browser gets the
 *   `logout_confirm` step and nothing ends until the person answers: a
 *   cross-site image tag, which carries no valid hint, ends nothing.
 * - **Ending it.** The session service revokes the one session (`sign_out`):
 *   its row is marked revoked, its cache entry tombstoned, its registry rows
 *   and unredeemed codes go with it, and its listeners hear of it with the
 *   clients it served, for back-channel logout (#624). No refresh token of
 *   a browser session is revoked: an app revokes its own at `/oauth/revoke`
 *   before it sends the browser here. A logout-only session (#1144) that the
 *   hint names takes its linked refresh families with it, but for those of the
 *   person's agents (`sign-out-trees.ts`, #1726). The session
 *   cookie drops the session it ended and keeps the browser's other
 *   accounts; it is cleared when none is left.
 * - **Audit.** `user.signed_out` with the ended session's `sid`, or
 *   `user.sign_out_failed` with why nothing ended.
 *
 * A browser may be signed in to several accounts of the realm (#548): the
 * confirm step lists them, the account the request is for first (the one a
 * valid hint names, else the browser's active one). `logout` ends only that
 * account's session and `logout_all` every session the browser holds, each
 * as its own account's sign-out; the accounts' sessions on other browsers
 * stay.
 */

/** The end-session endpoint, on the realm's issuer. */
export const END_SESSION_PATH = '/oauth/end-session';

/** The sign-out status page: where a logout ends when there is nowhere to return. */
export const END_SESSION_STATUS_PATH = '/oauth/end-session/status';

/** The confirm step of an RP-initiated logout. */
export const LOGOUT_CONFIRM_STEP = stepUrn('logout_confirm');

/** Why a request was refused before anything was looked up for the session. */
export type EndSessionRefusal =
  /** `client_id` is not the hint's audience (§2). */
  | 'client_id_mismatch'
  /** A return URI, and neither `client_id` nor a valid hint names a client. */
  | 'post_logout_redirect_uri_without_client'
  /** The client is unknown, or does not register exactly that URI. */
  | 'post_logout_redirect_uri_not_registered'
  /** The client is disabled or suspended. */
  | 'client_unusable';

/** Why a logout ended nothing, as `user.sign_out_failed` records it. */
type SignOutFailure = EndSessionRefusal | 'no_session' | 'declined';

/** What the person answered at the confirm step. */
export type LogoutDecision = 'logout' | 'logout_all' | 'stay';

/** What {@link checkEndSessionRequest} made of the parameters. */
export type EndSessionCheck =
  | {
      readonly kind: 'checked';
      /**
       * The hint, once its classical signature verified; `null` without one.
       * It names an account only when it is fully verified (#1235).
       */
      readonly hint: VerifiedIdTokenHint | null;
      /** The client the request named, when it resolved and may be used. */
      readonly client: ResolvedClient | null;
      /** What a confirm step holds: the client, the registered return URI and `state`. */
      readonly logout: LogoutRequest;
    }
  | {
      readonly kind: 'refused';
      readonly reason: EndSessionRefusal;
      /** The client the request named, when it resolved: for the event. */
      readonly client: ResolvedClient | null;
    };

/**
 * The hint, verified with the realm's token keys and issuer and accepted
 * expired, or `null` when there is none or it does not verify. A hint that
 * does not verify is logged, never echoed. A signer that cannot answer throws.
 */
async function verifiedHint(
  fastify: FastifyInstance,
  request: FastifyRequest,
  realm: RealmRow,
  token: string | undefined
): Promise<VerifiedIdTokenHint | null> {
  if (token === undefined) return null;
  try {
    return await fastify.jwtUtils.verifyIdTokenHint(tokenRealm(realm), token);
  } catch (error) {
    // By name as well: a test's module registry can load a second copy.
    if (
      error instanceof JWTInvalidError ||
      (error instanceof Error && error.name === 'JWTInvalidError')
    ) {
      request.log.info(
        'id_token_hint does not verify; the request goes on without it'
      );
      return null;
    }
    throw error;
  }
}

/**
 * Whether `uri` is, exactly, one of the client's registered post-logout
 * redirect URIs (§3.1), and the redirect policy allows it: the scheme gate
 * and the plain-HTTP rule every redirect passes (`isRedirectUriAllowedForPolicy`),
 * since a row seeded by an operator never passed registration's checks.
 */
export function isRegisteredReturnUri(
  client: ResolvedClient,
  realm: RealmRow,
  uri: string
): boolean {
  if (!client.postLogoutRedirectUris.includes(uri)) return false;
  return isRedirectUriAllowedForPolicy(
    uri,
    resolveEnvironmentPolicy(client, realm),
    env.REDIRECT_URI_CUSTOM_SCHEMES
  );
}

/**
 * Check an end-session request, in the graph's order: the hint, `client_id`
 * against it, then the return URI against the client's registration. Nothing
 * of the browser's session is read here.
 */
export async function checkEndSessionRequest(
  fastify: FastifyInstance,
  request: FastifyRequest,
  params: EndSessionParams
): Promise<EndSessionCheck> {
  const realm = requestRealm(request);
  const hint = await verifiedHint(
    fastify,
    request,
    realm,
    params.id_token_hint
  );
  if (
    hint !== null &&
    params.client_id !== undefined &&
    !hint.aud.includes(params.client_id)
  ) {
    return { kind: 'refused', reason: 'client_id_mismatch', client: null };
  }
  // The hint names its client when it has one audience, as QAuth's ID tokens do.
  const named =
    params.client_id ??
    (hint !== null && hint.aud.length === 1 ? hint.aud[0] : undefined);
  const resolved =
    named === undefined
      ? null
      : (await resolveClient(fastify, realm, named)).client;
  const usable =
    resolved !== null && isClientUsable(resolved) ? resolved : null;
  const uri = params.post_logout_redirect_uri;
  if (uri !== undefined) {
    if (named === undefined) {
      return {
        kind: 'refused',
        reason: 'post_logout_redirect_uri_without_client',
        client: null,
      };
    }
    if (resolved === null || !isRegisteredReturnUri(resolved, realm, uri)) {
      return {
        kind: 'refused',
        reason: 'post_logout_redirect_uri_not_registered',
        client: resolved,
      };
    }
    if (usable === null) {
      return { kind: 'refused', reason: 'client_unusable', client: resolved };
    }
  }
  return {
    kind: 'checked',
    hint,
    client: usable,
    logout: {
      ...(usable === null ? {} : { client_id: usable.clientId }),
      ...(uri === undefined ? {} : { post_logout_redirect_uri: uri }),
      // `state` goes back with the return URI only (§2).
      ...(uri === undefined || params.state === undefined
        ? {}
        : { state: params.state }),
    },
  };
}

/** The return URI with `state` in its query, when the request carried one (§3). */
export function returnLocation(uri: string, state: string | undefined): string {
  if (state === undefined) return uri;
  const url = new URL(uri);
  url.searchParams.set('state', state);
  return url.toString();
}

/** The sign-out status page of the realm. */
export function statusPageUrl(realm: RealmRow): string {
  return buildRealmUrl(realm, END_SESSION_STATUS_PATH);
}

/**
 * Where a logout's interaction sends the browser once it is answered or
 * cancelled: back to the app's registered URI with `state`, checked again now
 * (a client deleted, disabled or suspended since, or one that dropped the
 * URI, gets no redirect), or to the status page.
 */
export async function logoutReturnLocation(
  fastify: FastifyInstance,
  realm: RealmRow,
  logout: LogoutRequest
): Promise<string> {
  const uri = logout.post_logout_redirect_uri;
  if (uri === undefined || logout.client_id === undefined)
    return statusPageUrl(realm);
  const { client } = await resolveClient(fastify, realm, logout.client_id);
  if (
    client === null ||
    !isClientUsable(client) ||
    !isRegisteredReturnUri(client, realm, uri)
  ) {
    return statusPageUrl(realm);
  }
  return returnLocation(uri, logout.state);
}

/**
 * Send the browser back to the app before it has seen any QAuth page: the
 * answer to a request with a registered return URI that ended the session at
 * once, or found none to end.
 *
 * RFC 9700 §4.11.2, as the authorization endpoint's errors apply it
 * (`helpers/authorization-error.ts`): only a client the operator set up is
 * trusted with an automatic redirect. Any other client (open dynamic
 * registration, a CIMD document, the developer API) registered its own
 * `post_logout_redirect_uris`, perhaps to bounce visitors off the issuer, so
 * the browser gets a page instead: signed out, and the host it would go to,
 * with a link the person may follow. After the confirm step the person has
 * seen QAuth's page naming the app, and the answer redirects as for any client.
 *
 * A realm that names its ceremony app's error page (#1106) gets `303` to it
 * instead of that page, with `logout_finished`, `signed_out=true` and the
 * host of a web app as text: the page shows them, and builds no link from
 * any of them.
 */
function sendBackToApp(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  client: ResolvedClient | null,
  location: string,
  othersLeft = false
): FastifyReply {
  reply.header('Cache-Control', 'no-store');
  if (client !== null && isOperatorProvisionedClient(client)) {
    return reply.redirect(location, 303);
  }
  const errorPage = ceremonyErrorPageOf(fastify, requestRealm(request));
  if (errorPage !== null) {
    const target = redirectTarget(location);
    return sendToCeremonyErrorPage(
      request,
      reply,
      errorPage,
      'logout_finished',
      {
        ...signedOutOf(othersLeft),
        ...(target?.target === 'host' ? { host: target.host } : {}),
      }
    );
  }
  return sendEndSessionPage(reply, 200, {
    kind: 'leaving',
    othersLeft,
    host: redirectHost(location),
    href: safeUrl(location),
  });
}

/** What the realm's error page is told of a logout: all signed out, or one account of several. */
function signedOutOf(othersLeft: boolean): {
  signedOut: boolean;
  accounts?: 'one';
} {
  return othersLeft
    ? { signedOut: false, accounts: 'one' }
    : { signedOut: true };
}

/**
 * The page of a logout with no app to go back to: the realm's error page (#1106) with
 * `logout_finished` and `signed_out=true` when it names one, else the auth
 * server's signed-out page. While the browser still holds other accounts
 * (`othersLeft`, #548) both say so instead.
 */
function sendSignedOut(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  othersLeft = false
): FastifyReply {
  const errorPage = ceremonyErrorPageOf(fastify, requestRealm(request));
  if (errorPage !== null) {
    return sendToCeremonyErrorPage(
      request,
      reply,
      errorPage,
      'logout_finished',
      signedOutOf(othersLeft)
    );
  }
  return sendEndSessionPage(reply, 200, {
    kind: othersLeft ? 'signed_out_one' : 'signed_out',
  });
}

/** Record why a logout ended nothing. */
async function recordSignOutFailed(
  request: FastifyRequest,
  realmId: string,
  reason: SignOutFailure,
  clientId: string | null,
  userId: string | null
): Promise<void> {
  await emitUserEvent(
    request,
    'urn:qauth:event:user.sign_out_failed:v1-rc.0',
    { reason },
    { realmId, clientId, userId, actor: 'user' }
  );
}

/**
 * End one browser session: the person signs themselves out of it. By its
 * user, so the service ends only that user's session. Its listeners hear of it
 * with the clients it served (back-channel logout, #624).
 */
async function endLogoutSession(
  fastify: FastifyInstance,
  realmId: string,
  session: CarriedSession
): Promise<void> {
  await endBrowserSession(
    fastify,
    realmId,
    session.sid,
    'sign_out',
    { type: 'user', id: session.userId },
    session.userId
  );
}

/** A session id as the ID tokens carry it: a UUID. */
const SESSION_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * End the logout-only session a valid hint names (#1144): a registration's,
 * a reset's or an app sign-in's (#665), live, of the hint's account. No browser holds one, so the
 * browser's own session is not what decides; the hint alone, an ID token only
 * the app holds, does. `null` when the hint names no such session, or when
 * another request ended it first.
 */
async function endHintedLogoutOnlySession(
  fastify: FastifyInstance,
  realmId: string,
  hint: IdTokenHint
): Promise<CarriedSession | null> {
  if (hint.sid === undefined || !SESSION_ID.test(hint.sid)) return null;
  const row = await fastify.repositories.sessions.findById(
    realmId,
    hint.sid.toLowerCase()
  );
  if (
    row === undefined ||
    row.kind === 'browser' ||
    row.userId !== hint.sub ||
    row.revokedAt !== null
  ) {
    return null;
  }
  // Its refresh families end with it (#861), before the session does: a
  // sweep that fails leaves the session live, so a retried hint runs it
  // again, while one after the end would never be retried (the revoked row
  // returns above). The sweep is idempotent. A browser session's families
  // are not revoked on this path; the app revokes its own at /oauth/revoke.
  // The person's agents go on, as at their other sign-outs (#1726).
  await fastify.repositories.refreshTokens.revokeFamiliesOfSession(
    row.userId,
    row.id,
    'session_ended',
    treesAtOwnSignOut()
  );
  // Only an end this request made counts: a concurrent one that won between
  // the read and the revoke recorded its own sign-out.
  const outcome = await endBrowserSession(
    fastify,
    realmId,
    row.id,
    'sign_out',
    { type: 'user', id: row.userId },
    row.userId
  );
  return outcome === 'ended' ? { userId: row.userId, sid: row.id } : null;
}

/** Record the sign-out of one session, naming it, so its SET names the session (#889). */
async function recordSignedOut(
  request: FastifyRequest,
  realmId: string,
  session: CarriedSession,
  clientId: string | null
): Promise<void> {
  await emitUserEvent(
    request,
    'urn:qauth:event:user.signed_out:v1-rc.0',
    { sid: session.sid },
    { realmId, clientId, userId: session.userId, actor: 'user' }
  );
}

/** The account a confirm step shows for `session`: its sign-in identifier, else its user id. */
async function shownAccount(
  fastify: FastifyInstance,
  step: InteractionStep,
  session: BrowserSession,
  current: boolean
): Promise<{ readonly identifier: string; readonly current: boolean }> {
  const { identifier } = await readSessionSideRecord(fastify, session);
  for (const shown of identifier === undefined
    ? [session.userId]
    : [identifier, session.userId]) {
    try {
      interactionPersonalView(step, {
        accounts: [{ identifier: shown, current }],
      });
      return { identifier: shown, current };
    } catch {
      // Not one the step's grammar can carry: the next one.
    }
  }
  throw new Error('the confirm step cannot show the account');
}

/**
 * The accounts a confirm step shows (#548): every account the browser is
 * signed in to, `current` (the one the request is for) first, each by the
 * identifier its session signed in with (its side record, #230), else its
 * user id, as the consent page shows it after the side record was lost.
 */
async function confirmPersonal(
  fastify: FastifyInstance,
  step: InteractionStep,
  current: BrowserSession,
  others: readonly BrowserSession[]
): Promise<{
  readonly personal: InteractionPersonalData;
  readonly identifier: string;
}> {
  const accounts = await Promise.all([
    shownAccount(fastify, step, current, true),
    ...others
      .filter((session) => session.sid !== current.sid)
      .map((session) => shownAccount(fastify, step, session, false)),
  ]);
  const personal = { accounts };
  interactionPersonalView(step, personal);
  return { personal, identifier: accounts[0].identifier };
}

/**
 * Answer an end-session request (`GET` and `POST /oauth/end-session`):
 * refuse it, end the session at once, or start the confirm step.
 */
export async function answerEndSession(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  params: EndSessionParams
): Promise<FastifyReply> {
  const realm = requestRealm(request);
  const checked = await checkEndSessionRequest(fastify, request, params);
  if (checked.kind === 'refused') {
    await recordSignOutFailed(
      request,
      realm.id,
      checked.reason,
      checked.client === null
        ? null
        : eventClientIdOf({ request: { client_id: checked.client.clientId } }),
      null
    );
    // The realm's error page (#1106), when it names one: nothing was signed
    // out, and the page shows the request's trace id.
    const errorPage = ceremonyErrorPageOf(fastify, realm);
    if (errorPage !== null) {
      return sendToCeremonyErrorPage(
        request,
        reply,
        errorPage,
        'logout_refused'
      );
    }
    return sendEndSessionPage(reply, 400, {
      kind: 'refused',
      traceId: request.id,
    });
  }
  const { client, logout } = checked;
  // Only a hint whose every signature verified names an account or a
  // session (#1235): one that passed the classical check alone named its
  // client above. An expired one of a key of a set, whose post-quantum
  // signatures are no longer kept, still names the browser's own session
  // its `sid` names (RP-Initiated Logout 1.0 §2: the OP SHOULD accept an
  // ID token whose `exp` has passed), and nothing else: no logout-only
  // session, no account to confirm for. A forger of its classical signature
  // must know the browser's session and its account to end it, and then
  // signs the browser out of that session unasked, which the app the
  // session signed in to may do with its own ID token.
  const hint =
    checked.hint !== null && checked.hint.fullyVerified ? checked.hint : null;
  const expiredHint =
    checked.hint !== null && hint === null && checked.hint.expired
      ? checked.hint
      : null;
  if (checked.hint !== null && hint === null) {
    request.log.info(
      expiredHint === null
        ? 'id_token_hint has no verified post-quantum signature; it names its client and no session'
        : "id_token_hint expired, and its post-quantum signatures are no longer kept; it names its client and the browser's session of its sid"
    );
  }
  const clientId = eventClientIdOf({ request: logout });
  const back =
    logout.post_logout_redirect_uri === undefined
      ? undefined
      : returnLocation(logout.post_logout_redirect_uri, logout.state);

  // The app's ID token names a logout-only session (#1144): it ends at once,
  // and the browser's own session, if any, is then handled as below.
  const loggedOut =
    hint !== null && client !== null
      ? await endHintedLogoutOnlySession(fastify, realm.id, hint)
      : null;
  if (loggedOut !== null)
    await recordSignedOut(request, realm.id, loggedOut, clientId);

  // The browser's accounts (#548): the sessions its cookie lists, the ended
  // and foreign ones dropped from it.
  const accounts = await listBrowserAccounts(fastify, request, reply);
  if (accounts.active === null) {
    if (loggedOut === null) {
      await recordSignOutFailed(
        request,
        realm.id,
        'no_session',
        clientId,
        null
      );
    }
    return back === undefined
      ? sendSignedOut(fastify, request, reply)
      : sendBackToApp(fastify, request, reply, client, back);
  }

  const sessionHint = hint ?? expiredHint;
  const named =
    sessionHint !== null && client !== null
      ? accounts.sessions.find(
          (session) =>
            session.userId === sessionHint.sub &&
            session.sid === sessionHint.sid
        )
      : undefined;
  if (named !== undefined) {
    // The app's own ID token names one of the accounts signed in here, by
    // its session here, and the app may still be used: no confirmation is
    // asked. A hint of a client that was deleted, disabled or suspended since
    // gets the confirm step, and so does a hint whose sid is not this
    // browser's session of the account: §2 holds such a request suspect. An
    // ID token without sid (minted before migration 0042, or on the retired
    // Bearer path) names no session, so it is asked too. The browser's other
    // accounts stay signed in (#548).
    const carried: CarriedSession = { userId: named.userId, sid: named.sid };
    await endLogoutSession(fastify, realm.id, carried);
    await forgetBrowserSessions(fastify, request, reply, [carried.sid]);
    await recordSignedOut(request, realm.id, carried, clientId);
    const othersLeft = accounts.sessions.some(
      (session) => session.sid !== carried.sid
    );
    return back === undefined
      ? sendSignedOut(fastify, request, reply, othersLeft)
      : sendBackToApp(fastify, request, reply, client, back, othersLeft);
  }

  // No valid hint names a session here: the person is asked, and nothing
  // ends until they answer. The request is for the account a valid hint
  // names, when the browser holds it, else the browser's active one.
  const session =
    (hint === null
      ? undefined
      : accounts.sessions.find((candidate) => candidate.userId === hint.sub)) ??
    accounts.active;
  const carried: CarriedSession = { userId: session.userId, sid: session.sid };
  const step: InteractionStep = {
    name: LOGOUT_CONFIRM_STEP,
    params: {},
    alternatives: [],
  };
  const shown = await confirmPersonal(
    fastify,
    step,
    session,
    accounts.sessions
  );
  const display =
    client === null
      ? undefined
      : clientDisplay(client, {
          cimdPolicy: () => cimdPolicyOf(fastify, realm),
        });
  const started = await startLogoutInteraction(request, reply, {
    request: logout,
    step,
    personal: shown.personal,
    carriedSession: carried,
    ...(display === undefined ? {} : { client: display }),
  });
  return reply
    .header('Cache-Control', 'no-store')
    .redirect(ceremonyPagePath(started.id), 303);
}

/**
 * Drop `sids` from the browser's session cookie, keeping its other accounts
 * (#548). Best effort (#493): when the realm's cookie keys cannot be read
 * now, the cookie stays, and the next page that reads it drops the sessions,
 * since they ended.
 */
async function forgetEnded(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  sids: readonly string[]
): Promise<number | undefined> {
  try {
    return (await forgetBrowserSessions(fastify, request, reply, sids)).left;
  } catch (error) {
    request.log.warn(
      { reason: error instanceof Error ? error.name : 'unknown_error' },
      'the session cookie could not be checked after a logout; it stays'
    );
    return undefined;
  }
}

/**
 * `logout_all` (#548): end every session the browser's cookie lists, each as
 * its own account's sign-out, and the session the step was started for when
 * the cookie no longer lists it, and clear the cookie. When the realm's
 * cookie keys cannot be read now, only the step's session ends, and the
 * cookie stays (#493).
 *
 * @returns the sessions it ended
 */
async function endEveryAccount(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  realmId: string,
  carried: CarriedSession | undefined
): Promise<{ readonly ended: CarriedSession[]; readonly failure?: unknown }> {
  let ended: CarriedSession[] = [];
  let failure: unknown;
  try {
    ended = await signOutAllBrowserAccounts(fastify, request, reply);
  } catch (error) {
    // The cookie could not be read, or an account could not be signed out:
    // the logout fails rather than tell the person the browser is signed out
    // while an account may still be signed in, and can be tried again. What
    // did end is recorded first.
    failure = error;
    if (isSignOutIncomplete(error)) ended = [...error.ended];
    request.log.warn(
      { reason: error instanceof Error ? error.name : 'unknown_error' },
      'not every account of the browser could be signed out at a logout of every account; the logout fails'
    );
  }
  if (
    carried !== undefined &&
    !ended.some((session) => session.sid === carried.sid)
  ) {
    try {
      if (
        (await liveBrowserSession(
          fastify,
          realmId,
          carried.sid,
          carried.userId
        )) !== null
      ) {
        await endLogoutSession(fastify, realmId, carried);
        ended = [carried, ...ended];
      }
    } catch (error) {
      // What did end is still recorded before the logout fails.
      failure ??= error;
    }
  }
  return { ended, ...(failure === undefined ? {} : { failure }) };
}

/** Whether `error` is a sign-out of every account that ended only some (by name too: a test's module registry can load a second copy). */
function isSignOutIncomplete(
  error: unknown
): error is BrowserSignOutIncompleteError {
  return (
    error instanceof BrowserSignOutIncompleteError ||
    (error instanceof Error &&
      error.name === 'BrowserSignOutIncompleteError' &&
      'ended' in error)
  );
}

/** A finished logout interaction: what the Interaction API hands back. */
export interface FinishedLogout {
  readonly request: LogoutRequest;
  readonly carriedSession?: CarriedSession;
}

/**
 * Decide a confirm step the person answered, once its interaction has ended
 * (#616): the return location is checked again first, then the decision is
 * read. `stay` ends nothing; `logout` ends the session the step was started
 * for, if it is still live, and drops it from the browser's cookie, which
 * keeps the other accounts; `logout_all` ends every session the browser
 * holds (#548).
 *
 * @returns where the browser goes: the app's registered URI with `state`, or
 *   the status page
 */
export async function finishLogout(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  finished: FinishedLogout,
  decision: LogoutDecision
): Promise<string> {
  const realm = requestRealm(request);
  const location = await logoutReturnLocation(fastify, realm, finished.request);
  const clientId = eventClientIdOf(finished);
  const carried = finished.carriedSession;
  if (decision === 'stay') {
    await recordSignOutFailed(
      request,
      realm.id,
      'declined',
      clientId,
      carried?.userId ?? null
    );
    return location;
  }
  if (decision === 'logout_all') {
    const { ended, failure } = await endEveryAccount(
      fastify,
      request,
      reply,
      realm.id,
      carried
    );
    if (ended.length === 0 && failure === undefined) {
      await recordSignOutFailed(
        request,
        realm.id,
        'no_session',
        clientId,
        carried?.userId ?? null
      );
    }
    for (const session of ended)
      await recordSignedOut(request, realm.id, session, clientId);
    if (failure !== undefined) throw failure;
    return everyAccountLocation(fastify, request, realm, location);
  }
  const live =
    carried === undefined
      ? null
      : await liveBrowserSession(
          fastify,
          realm.id,
          carried.sid,
          carried.userId
        );
  if (carried === undefined || live === null) {
    await recordSignOutFailed(
      request,
      realm.id,
      'no_session',
      clientId,
      carried?.userId ?? null
    );
    return location;
  }
  await endLogoutSession(fastify, realm.id, carried);
  const left = await forgetEnded(fastify, request, reply, [carried.sid]);
  await recordSignedOut(request, realm.id, carried, clientId);
  return oneAccountLocation(fastify, request, realm, location, left);
}

/**
 * Where a logout of every account sends the browser (#708): with nowhere to
 * return and a realm that names its ceremony app's error page, that page with
 * `logout_finished`, `signed_out=true` and `accounts=all`, so it can say that
 * every account on the browser is signed out, which the status page, taking
 * no parameter, cannot tell from a logout of the one account the browser
 * held. Otherwise `location`, as for the other decisions.
 */
function everyAccountLocation(
  fastify: FastifyInstance,
  request: FastifyRequest,
  realm: RealmRow,
  location: string
): string {
  if (location !== statusPageUrl(realm)) return location;
  const errorPage = ceremonyErrorPageOf(fastify, realm);
  return errorPage === null
    ? location
    : ceremonyErrorPageUrl(request, errorPage, 'logout_finished', {
        signedOut: true,
        accounts: 'all',
      });
}

/**
 * Where a logout of the one account the confirm step showed sends the browser
 * (#708): with nowhere to return, a realm that names its ceremony app's error
 * page, and `left` accounts still signed in on the browser, that page with
 * `logout_finished`, `signed_out=false` and `accounts=one`, so it can say
 * that this account is signed out and the others are not; the status page
 * would say only that the browser is still signed in, as after a decision to
 * stay. Otherwise `location`: the status page, when the browser holds no
 * account now or what it holds is not known, says so itself.
 */
function oneAccountLocation(
  fastify: FastifyInstance,
  request: FastifyRequest,
  realm: RealmRow,
  location: string,
  left: number | undefined
): string {
  if (location !== statusPageUrl(realm) || left === undefined || left === 0)
    return location;
  const errorPage = ceremonyErrorPageOf(fastify, realm);
  return errorPage === null
    ? location
    : ceremonyErrorPageUrl(request, errorPage, 'logout_finished', {
        signedOut: false,
        accounts: 'one',
      });
}

/**
 * A confirm step the person cancelled: a decision to stay. Nothing ends.
 *
 * @returns where the browser goes, as {@link finishLogout}
 */
export async function cancelLogout(
  fastify: FastifyInstance,
  request: FastifyRequest,
  cancelled: FinishedLogout
): Promise<string> {
  const realm = requestRealm(request);
  const location = await logoutReturnLocation(
    fastify,
    realm,
    cancelled.request
  );
  await recordSignOutFailed(
    request,
    realm.id,
    'declined',
    eventClientIdOf(cancelled),
    cancelled.carriedSession?.userId ?? null
  );
  return location;
}

/** The parameters a POST carries over to its GET, in order. */
const END_SESSION_PARAMETERS = [
  'id_token_hint',
  'client_id',
  'post_logout_redirect_uri',
  'state',
  'ui_locales',
  'logout_hint',
] as const satisfies readonly (keyof EndSessionParams)[];

/**
 * A `POST /oauth/end-session` the browser sent without its session cookie, as
 * it sends a cross-site POST: the cookie is `SameSite=Lax`, so the request
 * cannot tell whether the browser is signed in. It is sent again as a `GET`
 * with the same validated parameters, which a top-level navigation sends the
 * cookie with. Nothing is checked, recorded or ended on this leg. `undefined`
 * when the POST carries the cookie, and is answered as it is.
 */
export function resendAsGet(
  request: FastifyRequest,
  reply: FastifyReply,
  params: EndSessionParams
): FastifyReply | undefined {
  if (readCookie(request, SESSION_COOKIE_NAME) !== undefined) return undefined;
  const query = new URLSearchParams();
  for (const name of END_SESSION_PARAMETERS) {
    const value = params[name];
    if (value !== undefined) query.set(name, value);
  }
  const search = query.toString();
  const location = buildRealmUrl(
    requestRealm(request),
    search === '' ? END_SESSION_PATH : `${END_SESSION_PATH}?${search}`
  );
  return reply.header('Cache-Control', 'no-store').redirect(location, 303);
}

/**
 * The status page (`GET /oauth/end-session/status`): whether this browser is
 * still signed in. It takes no parameter, so nobody can make it say anything
 * but the truth about this browser. A realm that names its ceremony app's
 * error page (#1106) gets `303` to it with `logout_finished` and the same
 * truth as `signed_out`.
 */
export async function answerEndSessionStatus(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply
): Promise<FastifyReply> {
  const session = await resolveBrowserSession(fastify, request, reply);
  const errorPage = ceremonyErrorPageOf(fastify, requestRealm(request));
  if (errorPage !== null) {
    return sendToCeremonyErrorPage(
      request,
      reply,
      errorPage,
      'logout_finished',
      {
        signedOut: session === null,
      }
    );
  }
  return sendEndSessionPage(reply, 200, {
    kind: session === null ? 'signed_out' : 'signed_in',
  });
}
