import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import { JWTInvalidError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { STEP_UP_FRESH_AUTH_WINDOW_MS } from '../constants';
import type { AuthorizeQuery } from '../schemas/oauth';
import {
  type AccountCandidate,
  type AccountIdTokenHint,
  type AccountPrompt,
  decideAccount,
} from './account-decision';
import type { AuthorizationTarget } from './authorization-request';
import { listBrowserAccounts, selectBrowserAccount } from './browser-session';
import { tokenRealm } from './realm-url';
import { readSessionSideRecord } from './session-side-record';
import { emitUserEvent } from './user-events';

/**
 * WHICH OF THE BROWSER'S ACCOUNTS AN AUTHORIZATION REQUEST IS FOR (#548;
 * ADR-019 Decision 3), as `/oauth/authorize` asks it: the browser's accounts
 * and the request's hints, read and verified here, decided by
 * {@link decideAccount}, and acted on as far as the account goes.
 */

/** What the endpoint does next about the account. */
export type AuthorizationAccount =
  /**
   * Decide the request for `session` (`decideAuthorization`), or as a
   * request with no session when it is `null`: a sign-in to an account the
   * browser does not hold yet. With a session, the decision may still ask it
   * to sign in again (`prompt=login`, `max_age`, a dangerous scope).
   */
  | { readonly kind: 'decide'; readonly session: BrowserSession | null }
  /** Show the account chooser: the person signs in to the account they choose. */
  | { readonly kind: 'chooser' }
  /** Answer the request with this error on its `redirect_uri`. */
  | {
      readonly kind: 'error';
      readonly params: {
        readonly error: 'login_required' | 'account_selection_required';
        readonly error_description: string;
        readonly state?: string;
        readonly iss: string;
      };
    };

/** One of the browser's sessions, as the decision reads it. */
interface Candidate extends AccountCandidate {
  readonly session: BrowserSession;
}

/** The `prompt` the account decision reads: `create` never reaches it. */
function accountPromptOf(prompt: AuthorizeQuery['prompt']): AccountPrompt | null {
  return prompt === undefined || prompt === 'create' ? null : prompt;
}

/**
 * The request's `id_token_hint`, verified with the realm's token keys and
 * issuer and accepted expired, when it was issued to the requesting client;
 * `null` otherwise. A hint that does not verify, or names another client, is
 * logged and ignored, never echoed. A signer that cannot answer throws.
 */
async function verifiedIdTokenHint(
  fastify: FastifyInstance,
  request: FastifyRequest,
  target: AuthorizationTarget,
  token: string | undefined
): Promise<AccountIdTokenHint | null> {
  if (token === undefined) return null;
  try {
    const hint = await fastify.jwtUtils.verifyIdTokenHint(tokenRealm(target.realm), token);
    if (!hint.aud.includes(target.client.clientId)) {
      request.log.info(
        'id_token_hint was issued to another client; the request goes on without it'
      );
      return null;
    }
    return { sub: hint.sub };
  } catch (error) {
    // By name as well: a test's module registry can load a second copy.
    if (
      error instanceof JWTInvalidError ||
      (error instanceof Error && error.name === 'JWTInvalidError')
    ) {
      request.log.info('id_token_hint does not verify; the request goes on without it');
      return null;
    }
    throw error;
  }
}

/**
 * The browser's sessions as candidates, with the identifier each signed in
 * with when a `login_hint` needs it: its side record holds it. A side record
 * that cannot be read leaves the session matched by its `sub` only.
 */
async function candidatesOf(
  fastify: FastifyInstance,
  sessions: readonly BrowserSession[],
  withIdentifiers: boolean
): Promise<Candidate[]> {
  return Promise.all(
    sessions.map(async (session) => {
      const base = {
        sid: session.sid,
        userId: session.userId,
        authTime: session.authTime,
        session,
      };
      if (!withIdentifiers) return base;
      const side = await readSessionSideRecord(fastify, session).catch(() => null);
      return side?.identifier === undefined ? base : { ...base, identifier: side.identifier };
    })
  );
}

/**
 * Decide which of the browser's accounts the request is for (#548): read the
 * accounts its session cookie lists (dropping the dead and foreign ones from
 * the cookie), verify the hints, apply {@link decideAccount}, and act on what
 * it decided as far as the account goes:
 *
 * - The session chosen becomes the browser's active one when it was not,
 *   and is read as a use of it: the request goes on with it.
 * - Under `prompt=none`, several accounts and no hint, or a hint that names
 *   no signed-in account, answer the request at once, recorded as
 *   `step_up.required` with the error and its reason. With no session, or an
 *   account `max_age` finds too old, the request is decided as before, which
 *   answers it `login_required` itself.
 *
 * The hints are read only when there is a session to match: a browser with
 * none signs in whatever they name.
 *
 * @throws the signer's error when the realm's cookie or token keys cannot be read
 */
export async function authorizationAccount(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  target: AuthorizationTarget,
  query: AuthorizeQuery
): Promise<AuthorizationAccount> {
  const accounts = await listBrowserAccounts(fastify, request, reply);
  const prompt = accountPromptOf(query.prompt);
  const matching = accounts.sessions.length > 0 && prompt !== 'select_account';
  const [candidates, idTokenHint] = await Promise.all([
    candidatesOf(fastify, accounts.sessions, matching && query.login_hint !== undefined),
    matching
      ? verifiedIdTokenHint(fastify, request, target, query.id_token_hint)
      : Promise.resolve(null),
  ]);
  const decision = decideAccount({
    sessions: candidates,
    active: accounts.active?.sid ?? null,
    prompt,
    ...(query.login_hint === undefined ? {} : { loginHint: query.login_hint }),
    idTokenHint,
    maxAge: query.max_age ?? null,
    nowMs: Date.now(),
    freshAuthWindowMs: STEP_UP_FRESH_AUTH_WINDOW_MS,
  });

  switch (decision.kind) {
    case 'chooser':
      return { kind: 'chooser' };
    case 'login':
      return { kind: 'decide', session: decision.session?.session ?? null };
    case 'error':
      if (decision.reason === 'prompt_none_no_session') return { kind: 'decide', session: null };
      if (decision.session !== undefined) {
        // `max_age` found the account's authentication too old: the step-up
        // gate, which counts the same way, answers it for that account.
        return { kind: 'decide', session: decision.session.session };
      }
      await emitUserEvent(
        request,
        'urn:qauth:event:step_up.required:v1-rc.0',
        { reason: decision.reason, error: decision.error },
        target.clientEvent
      );
      return {
        kind: 'error',
        params: {
          error: decision.error,
          error_description:
            decision.error === 'account_selection_required'
              ? 'the browser is signed in to several accounts and prompt=none was requested'
              : 'the account the hint names is not signed in and prompt=none was requested',
          ...(query.state === undefined ? {} : { state: query.state }),
          iss: target.iss,
        },
      };
    case 'session': {
      const chosen = decision.session.session;
      // The browser acts as the account it goes on with: the consent page
      // and the next request read the active one.
      await selectBrowserAccount(fastify, reply, accounts, chosen.sid);
      // Read again as a use: the listing read it without one. A session that
      // ended in between is no session.
      const used = await fastify.sessionService.get({ realmId: chosen.realmId, sid: chosen.sid });
      return { kind: 'decide', session: used };
    }
  }
}
