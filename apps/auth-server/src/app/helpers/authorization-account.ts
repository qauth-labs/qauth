import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import { JWTInvalidError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import type { AuthorizeQuery } from '../schemas/oauth';
import {
  type AccountCandidate,
  type AccountIdTokenHint,
  type AccountPrompt,
  decideAccount,
  UNUSABLE_ID_TOKEN_HINT,
} from './account-decision';
import type { AuthorizationTarget } from './authorization-request';
import { sessionSignInTimeMs } from './authorization-subject';
import {
  type BrowserAccounts,
  listBrowserAccounts,
  selectBrowserAccount,
} from './browser-session';
import { tokenRealm } from './realm-url';
import { readSessionSideRecord } from './session-side-record';
import { stepUpWindowMs } from './sign-in-policy';
import { emitUserEvent } from './user-events';

/**
 * WHICH OF THE BROWSER'S ACCOUNTS AN AUTHORIZATION REQUEST IS FOR (#548;
 * ADR-019 Decision 3), as `/oauth/authorize` asks it: the browser's accounts
 * and the request's hints, read and verified here, decided by
 * {@link decideAccount}, and acted on as far as the account goes.
 */

/** The error parameters of an authorization request answered at once. */
export interface AuthorizationAccountErrorParams {
  readonly error: 'login_required' | 'account_selection_required';
  readonly error_description: string;
  readonly state?: string;
  readonly iss: string;
}

/** What the endpoint does next about the account. */
export type AuthorizationAccount =
  /**
   * Decide the request for `session` (`decideAuthorization`), or as a
   * request with no session when it is `null`: a sign-in to an account the
   * browser does not hold yet. With a session, the decision may still ask it
   * to sign in again (`prompt=login`, `max_age`, a dangerous scope).
   */
  | {
      readonly kind: 'decide';
      readonly session: BrowserSession | null;
      /**
       * Make `session` the account the browser acts as; present when it is
       * not that already. The endpoint calls it only once the request is
       * issued a code for it: a request answered with an error, or one whose
       * interaction carries its session, leaves the browser acting as it did,
       * so no other site's request can switch it (#548).
       */
      readonly select?: () => Promise<void>;
      /**
       * The account was picked by a `login_hint` under `prompt=none`, with no
       * `id_token_hint`: any error the decision answers for it is answered
       * as {@link hintedAccountUnavailable} instead, so the answer does not
       * tell a client which accounts the browser holds (#548).
       */
      readonly hinted: boolean;
    }
  /**
   * Show the account chooser (#657): the person chooses one of `accounts`,
   * the browser's accounts as its session cookie lists them, or signs in to
   * another one.
   */
  | { readonly kind: 'chooser'; readonly accounts: BrowserAccounts }
  /** Answer the request with this error on its `redirect_uri`. */
  | {
      readonly kind: 'error';
      readonly params: AuthorizationAccountErrorParams;
    };

/**
 * The answer to a `prompt=none` request whose hint names an account that
 * cannot be used without the person: one the browser does not hold, or one
 * it holds that needs a sign-in, a consent or another interaction, or for
 * which the request is refused (a scope, a resource). The same
 * answer for every such account, so a client that sends guesses learns
 * nothing about which accounts the browser holds beyond what an account that
 * granted it access tells it (#548).
 */
export function hintedAccountUnavailable(
  target: AuthorizationTarget,
  query: AuthorizeQuery
): AuthorizationAccountErrorParams {
  return {
    error: 'login_required',
    error_description:
      'prompt=none was requested and the account the hint names cannot be used without the end-user',
    ...(query.state === undefined ? {} : { state: query.state }),
    iss: target.iss,
  };
}

/** One of the browser's sessions, as the decision reads it. */
interface Candidate extends AccountCandidate {
  readonly session: BrowserSession;
}

/** The `prompt` the account decision reads: `create` never reaches it. */
function accountPromptOf(
  prompt: AuthorizeQuery['prompt']
): AccountPrompt | null {
  return prompt === undefined || prompt === 'create' ? null : prompt;
}

/**
 * The request's `id_token_hint`, verified with the realm's token keys and
 * issuer and accepted expired, when it was issued to the requesting client;
 * `null` when the request sent none. A hint that does not verify, or names
 * another client, is logged, never echoed, and names no account
 * ({@link UNUSABLE_ID_TOKEN_HINT}). A signer that cannot answer throws.
 */
export async function verifiedIdTokenHint(
  fastify: FastifyInstance,
  request: FastifyRequest,
  target: AuthorizationTarget,
  token: string | undefined
): Promise<AccountIdTokenHint | typeof UNUSABLE_ID_TOKEN_HINT | null> {
  if (token === undefined) return null;
  try {
    const hint = await fastify.jwtUtils.verifyIdTokenHint(
      tokenRealm(target.realm),
      token
    );
    if (!hint.aud.includes(target.client.clientId)) {
      request.log.info(
        'id_token_hint was issued to another client; it names no account'
      );
      return UNUSABLE_ID_TOKEN_HINT;
    }
    return { sub: hint.sub };
  } catch (error) {
    // By name as well: a test's module registry can load a second copy.
    if (
      error instanceof JWTInvalidError ||
      (error instanceof Error && error.name === 'JWTInvalidError')
    ) {
      request.log.info('id_token_hint does not verify; it names no account');
      return UNUSABLE_ID_TOKEN_HINT;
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
        authTime: sessionSignInTimeMs(session),
        session,
      };
      if (!withIdentifiers) return base;
      const side = await readSessionSideRecord(fastify, session).catch(
        () => null
      );
      return side?.identifier === undefined
        ? base
        : { ...base, identifier: side.identifier };
    })
  );
}

/**
 * Decide which of the browser's accounts the request is for (#548): read the
 * accounts its session cookie lists (dropping the dead and foreign ones from
 * the cookie), verify the hints, apply {@link decideAccount}, and act on what
 * it decided as far as the account goes:
 *
 * - The session chosen is read as a use of it, and the request goes on with
 *   it. It becomes the browser's active one only through `select`, which the
 *   endpoint calls once the request goes on to a code or a page.
 * - Under `prompt=none`, several accounts and no hint, or a hint that names
 *   no signed-in account, answer the request at once, recorded as
 *   `step_up.required` with the error and its reason. With no session, or an
 *   account `max_age` finds too old, the request is decided as before, which
 *   answers it `login_required` itself.
 *
 * The hints are read only when there is a session to match: a browser with
 * none signs in whatever they name, and the finish of its interaction compares
 * the account with the `id_token_hint`.
 *
 * @param verifiedHint - the request's `id_token_hint` ({@link verifiedIdTokenHint})
 * @throws the signer's error when the realm's cookie or token keys cannot be read
 */
export async function authorizationAccount(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  target: AuthorizationTarget,
  query: AuthorizeQuery,
  verifiedHint: AccountIdTokenHint | typeof UNUSABLE_ID_TOKEN_HINT | null
): Promise<AuthorizationAccount> {
  const accounts = await listBrowserAccounts(fastify, request, reply);
  const prompt = accountPromptOf(query.prompt);
  const matching = accounts.sessions.length > 0 && prompt !== 'select_account';
  const idTokenHint = matching ? verifiedHint : null;
  const [candidates, freshAuthWindowMs] = await Promise.all([
    candidatesOf(
      fastify,
      accounts.sessions,
      matching && query.login_hint !== undefined
    ),
    stepUpWindowMs(fastify, {
      realmId: target.realm.id,
      clientId: target.client.clientId,
    }),
  ]);
  const decision = decideAccount({
    sessions: candidates,
    active: accounts.active?.sid ?? null,
    prompt,
    ...(query.login_hint === undefined ? {} : { loginHint: query.login_hint }),
    idTokenHint,
    maxAge: query.max_age ?? null,
    nowMs: Date.now(),
    freshAuthWindowMs,
  });

  // Under `prompt=none`, the account a `login_hint` picked (an
  // `id_token_hint` decides when it is sent, and names only an account that
  // signed in to this client).
  const hinted =
    prompt === 'none' &&
    accounts.sessions.length > 0 &&
    idTokenHint === null &&
    (query.login_hint?.trim() ?? '') !== '';

  switch (decision.kind) {
    case 'chooser':
      return { kind: 'chooser', accounts };
    case 'login':
      return {
        kind: 'decide',
        session: decision.session?.session ?? null,
        hinted,
      };
    case 'error':
      if (decision.reason === 'prompt_none_no_session') {
        return { kind: 'decide', session: null, hinted: false };
      }
      if (decision.session !== undefined) {
        // `max_age` found the account's authentication too old: the step-up
        // gate, which counts the same way, answers it for that account.
        return { kind: 'decide', session: decision.session.session, hinted };
      }
      await emitUserEvent(
        request,
        'urn:qauth:event:step_up.required:v1-rc.0',
        { reason: decision.reason, error: decision.error },
        target.clientEvent
      );
      if (decision.error === 'login_required') {
        return {
          kind: 'error',
          params: hintedAccountUnavailable(target, query),
        };
      }
      return {
        kind: 'error',
        params: {
          error: decision.error,
          error_description:
            'the browser is signed in to several accounts and prompt=none was requested',
          ...(query.state === undefined ? {} : { state: query.state }),
          iss: target.iss,
        },
      };
    case 'session': {
      const chosen = decision.session.session;
      // Read again as a use: the listing read it without one. A session that
      // ended in between is no session.
      const used = await fastify.sessionService.get({
        realmId: chosen.realmId,
        sid: chosen.sid,
      });
      // The browser acts as the account it goes on with once the request
      // does: the next request reads the active one.
      const select =
        used === null || chosen.sid === accounts.active?.sid
          ? undefined
          : async () => {
              await selectBrowserAccount(fastify, reply, accounts, chosen.sid);
            };
      return {
        kind: 'decide',
        session: used,
        hinted,
        ...(select ? { select } : {}),
      };
    }
  }
}
