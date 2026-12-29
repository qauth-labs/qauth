import { normalizeEmail } from '@qauth-labs/shared-validation';

import { exceedsMaxAge, isFreshAuthentication } from './step-up';

/**
 * WHICH ACCOUNT AN AUTHORIZATION REQUEST IS FOR (#548; ADR-019 Decision 3):
 * one browser may hold sessions for several accounts of a realm, and the
 * authorization endpoint decides, before anything else about the user, which
 * of them the request goes on with, or that the person must choose, sign in,
 * or be answered with an error.
 *
 * {@link decideAccount} is pure: the endpoint reads the browser's sessions
 * (`listBrowserAccounts`) and verifies the hints, then acts on the result.
 * The rules, in OpenID Connect Core 1.0 §3.1.2.1's terms:
 *
 * - `prompt=select_account` always shows the chooser, even with one account
 *   or none.
 * - `prompt=none`: no session is `login_required`; a hint that names a
 *   signed-in account uses it, and one that names none is `login_required`;
 *   without a hint, exactly one session is used and more than one is
 *   `account_selection_required` (§3.1.2.6).
 * - `prompt=login` asks for a new authentication of the account the request
 *   is for, unless that account authenticated within the freshness window
 *   (the return trip after that sign-in); the browser's other sessions stay.
 * - No prompt (or `prompt=consent`): a hint picks the account it names, and
 *   one that names no signed-in account asks for a sign-in; without one, a
 *   single session is used, and of several the active one, the account the
 *   browser last signed in to or chose. That last rule is an assumption:
 *   ADR-019 settles only `select_account` and `none`.
 * - `max_age`: an account that authenticated longer ago than it allows is
 *   asked to sign in again, or, under `prompt=none`, `login_required`.
 *
 * A hint is used only to pick among the sessions already in this browser:
 * `login_hint` matches the identifier an account signed in with or its `sub`;
 * a verified `id_token_hint` matches by `sub`. When both are sent, the
 * `id_token_hint` decides: it is the one the server verified. An
 * `id_token_hint` the server cannot use (it does not verify, or it was issued
 * to another client) names no signed-in account: the request is not answered
 * for an account other than the one the client named (OpenID Connect Core 1.0
 * §3.1.2.1).
 *
 * The step-up gate (`evaluateStepUp`) then runs for the account chosen, with
 * the same freshness and `max_age` rules (`step-up.ts`), so the two agree.
 */

/** The `prompt` values the account decision reads; `create` never reaches it. */
export type AccountPrompt = 'none' | 'login' | 'consent' | 'select_account';

/** One account the browser holds a live session for, as the decision reads it. */
export interface AccountCandidate {
  /** The session's id. */
  readonly sid: string;
  /** The account: the `sub` of its tokens. */
  readonly userId: string;
  /**
   * The identifier the account signed in with (its credential's
   * `external_sub`), when it is known.
   */
  readonly identifier?: string;
  /** When the account authenticated, in epoch milliseconds (`auth_time`). */
  readonly authTime: number;
}

/** A verified `id_token_hint`: the account it was issued for. */
export interface AccountIdTokenHint {
  readonly sub: string;
}

/**
 * An `id_token_hint` was sent but cannot be used: it does not verify, or it
 * was issued to another client. It names no signed-in account.
 */
export const UNUSABLE_ID_TOKEN_HINT = 'unusable';

/** Input of {@link decideAccount}. */
export interface AccountDecisionInput<S extends AccountCandidate> {
  /** The browser's live sessions in the realm, the most recently signed in or chosen first. */
  readonly sessions: readonly S[];
  /** The id of the session the browser acts as, or `null` for none. */
  readonly active: string | null;
  /** The request's `prompt`, `null` when it sent none. */
  readonly prompt: AccountPrompt | null;
  /** The request's `login_hint`. */
  readonly loginHint?: string;
  /**
   * The request's `id_token_hint`, once verified; {@link UNUSABLE_ID_TOKEN_HINT}
   * when one was sent that cannot be used; `null` or absent when there is none.
   */
  readonly idTokenHint?:
    | AccountIdTokenHint
    | typeof UNUSABLE_ID_TOKEN_HINT
    | null;
  /** The request's `max_age`, in seconds; `null` or absent when it sent none. */
  readonly maxAge?: number | null;
  /** "Now", in epoch milliseconds. */
  readonly nowMs: number;
  /** The step-up gate's freshness window for `prompt=login`, in milliseconds. */
  readonly freshAuthWindowMs: number;
}

/** Why the request is answered with an error under `prompt=none`. */
export type AccountDecisionErrorReason =
  /** The browser holds no session. */
  | 'prompt_none_no_session'
  /** A hint names an account the browser holds no session for. */
  | 'prompt_none_hint_not_signed_in'
  /** Several sessions, and no hint to pick one. */
  | 'prompt_none_account_selection_required'
  /** The account the request is for authenticated longer ago than `max_age` allows. */
  | 'prompt_none_max_age_exceeded';

/** What {@link decideAccount} decided. */
export type AccountDecision<S extends AccountCandidate> =
  /** Go on with this session. */
  | { readonly kind: 'session'; readonly session: S }
  /** Show the account chooser. */
  | { readonly kind: 'chooser' }
  /**
   * The person signs in: again to `session`'s account (`prompt=login`,
   * `max_age`), or, with `session` `null`, to an account the browser does
   * not hold yet. The browser's other sessions stay either way.
   */
  | { readonly kind: 'login'; readonly session: S | null }
  /**
   * The request is answered with this error (only under `prompt=none`).
   * `session` is the account it is about, when there is one: the account
   * whose authentication `max_age` found too old.
   */
  | {
      readonly kind: 'error';
      readonly error: 'login_required' | 'account_selection_required';
      readonly reason: AccountDecisionErrorReason;
      readonly session?: S;
    };

/** What the hints name: no hint, the matching session, or no signed-in account. */
type HintMatch<S> =
  | { readonly kind: 'none' }
  | { readonly kind: 'match'; readonly session: S }
  | { readonly kind: 'unmatched' };

/** The account a `login_hint` names: by its identifier, compared as addresses are, or by its `sub`. */
function namesAccount(hint: string, candidate: AccountCandidate): boolean {
  if (hint.toLowerCase() === candidate.userId.toLowerCase()) return true;
  return (
    candidate.identifier !== undefined &&
    normalizeEmail(hint) === normalizeEmail(candidate.identifier)
  );
}

function hintMatch<S extends AccountCandidate>(
  input: AccountDecisionInput<S>
): HintMatch<S> {
  const { sessions } = input;
  if (input.idTokenHint === UNUSABLE_ID_TOKEN_HINT)
    return { kind: 'unmatched' };
  if (input.idTokenHint !== undefined && input.idTokenHint !== null) {
    const { sub } = input.idTokenHint;
    const session = sessions.find((candidate) => candidate.userId === sub);
    return session === undefined
      ? { kind: 'unmatched' }
      : { kind: 'match', session };
  }
  const loginHint = input.loginHint?.trim();
  if (loginHint === undefined || loginHint.length === 0)
    return { kind: 'none' };
  const session = sessions.find((candidate) =>
    namesAccount(loginHint, candidate)
  );
  return session === undefined
    ? { kind: 'unmatched' }
    : { kind: 'match', session };
}

/**
 * Decide which of the browser's accounts an authorization request is for
 * (#548): go on with a session, show the chooser, ask for a sign-in, or answer
 * with an error. Pure: the caller reads the sessions and verifies the hints.
 * The rules are this module's.
 */
export function decideAccount<S extends AccountCandidate>(
  input: AccountDecisionInput<S>
): AccountDecision<S> {
  const { sessions, prompt } = input;
  // OIDC Core §3.1.2.1: the person is asked which account, whatever the
  // browser holds; with none, the chooser has only "Use another account".
  if (prompt === 'select_account') return { kind: 'chooser' };

  const hint = hintMatch(input);
  const maxAge = input.maxAge ?? null;
  const tooOld = (session: S) =>
    exceedsMaxAge(session.authTime, input.nowMs, maxAge);

  if (prompt === 'none') {
    const [only] = sessions;
    if (only === undefined) {
      return {
        kind: 'error',
        error: 'login_required',
        reason: 'prompt_none_no_session',
      };
    }
    let chosen: S;
    if (hint.kind === 'match') chosen = hint.session;
    else if (hint.kind === 'unmatched') {
      return {
        kind: 'error',
        error: 'login_required',
        reason: 'prompt_none_hint_not_signed_in',
      };
    } else if (sessions.length === 1) chosen = only;
    else {
      return {
        kind: 'error',
        error: 'account_selection_required',
        reason: 'prompt_none_account_selection_required',
      };
    }
    if (tooOld(chosen)) {
      return {
        kind: 'error',
        error: 'login_required',
        reason: 'prompt_none_max_age_exceeded',
        session: chosen,
      };
    }
    return { kind: 'session', session: chosen };
  }

  // The account the request is for: the one a hint names, else the only one,
  // else the active one. A hint that names no signed-in account, or no
  // session at all, is a sign-in to an account the browser does not hold.
  if (hint.kind === 'unmatched' || sessions.length === 0)
    return { kind: 'login', session: null };
  const chosen =
    hint.kind === 'match'
      ? hint.session
      : sessions.length === 1
        ? sessions[0]
        : sessions.find((candidate) => candidate.sid === input.active);
  // Several sessions and none active: the person chooses.
  if (chosen === undefined) return { kind: 'chooser' };

  if (
    prompt === 'login' &&
    !isFreshAuthentication(
      chosen.authTime,
      input.nowMs,
      input.freshAuthWindowMs
    )
  ) {
    return { kind: 'login', session: chosen };
  }
  if (tooOld(chosen)) return { kind: 'login', session: chosen };
  return { kind: 'session', session: chosen };
}
