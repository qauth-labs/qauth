import { randomBytes } from 'node:crypto';

import { SessionError } from '@qauth-labs/node';

import { type AccountApi, AccountApiError } from './account-api';
import { LOGIN_PATH } from './console-auth';

/**
 * THE CONSOLE'S ACTIONS AND THE FRESH-AUTHENTICATION CHALLENGE (#684, ACC-02).
 *
 * A section that changes something (a password, a passkey, an address)
 * registers a named action here, which calls the account API on the server.
 * The page posts the action's name and its input to `POST /actions/account`
 * (`handler.ts`), and gets JSON back: never the token, never the API.
 *
 * An operation that needs a recent sign-in with the account's strongest
 * factor answers `401 insufficient_user_authentication` with a `max_age`
 * (RFC 9470 §3; `docs/integrate/account-api-backend`). Then:
 *
 * 1. The runner keeps the action and its input on the server, under a random
 *    id, for the person who started it (their subject), for 10 minutes, and
 *    answers `signInAgain`: the console's sign-in with that `max_age`, which
 *    comes back to the page with `?resume=<id>`.
 * 2. The page sends the person there; the realm asks them to sign in again.
 * 3. Back on the page, it posts `resume` with the id, and the runner repeats
 *    the action once, with the new session's token.
 *
 * The browser names the kept action by its id alone, so it cannot change the
 * action or its input between the challenge and the repeat; another person
 * cannot resume it, and it runs at most once.
 *
 * An action that ends the console's own refresh token (#685: a password
 * change ends every refresh-token family of the account, RFC 9700 §4.14.2)
 * declares it ({@link AccountAction.renewsSignIn}). Once it is done, the
 * console's session would last only as long as its access token; so the
 * runner keeps the result, under a random id, for the person, and answers
 * `renewSignIn`: the console's sign-in, with no `max_age`, coming back to the
 * page with `?resume=<id>`. The realm's browser session, which the change
 * kept, signs the browser in again at once, the new session replaces the old
 * one, and back on the page the resume answers the kept result, once.
 *
 * An action that needs an access token issued through the browser's own
 * session at the realm (#688: "sign out everywhere else" keeps the session
 * the token names in its `sid`, and a refreshed token names none) throws
 * {@link SignInRenewalNeeded} before it changes anything. The runner then
 * keeps the action as it keeps one waiting for a challenge's sign-in, and
 * answers `renewSignIn`: the console's sign-in with no `max_age`, which the
 * realm's session answers at once, coming back with `?resume=<id>`. The
 * resume runs the action with the new sign-in's token; one that still needs
 * a renewal then is refused (`sign_in_not_renewed`), never sent round again.
 */

/** How long an action waits for its sign-in: the realm's sign-in pages take minutes, not hours. */
export const PENDING_LIFETIME_MS = 10 * 60_000;

/** The most actions one person keeps waiting; past it, the oldest of theirs goes. */
export const MAX_PENDING_PER_PERSON = 10;

/** The most actions the process keeps waiting, across people. */
const MAX_PENDING = 2_000;

/**
 * The largest input an action takes, as JSON: 8 KiB. A section's change is a
 * few fields; the bound keeps what a challenge holds for a person small
 * (at most {@link MAX_PENDING} of them).
 */
export const MAX_ACTION_INPUT_BYTES = 8 * 1024;

/** The size of `input` as JSON, in bytes. */
function inputBytes(input: unknown): number {
  return input === undefined ? 0 : Buffer.byteLength(JSON.stringify(input), 'utf8');
}

/** The query parameter that names the kept action on the page a sign-in comes back to. */
export const RESUME_PARAMETER = 'resume';

/**
 * The query parameter that names a kept result on the page a renewed sign-in
 * comes back to: the change was made before the sign-in, so a result that is
 * gone by then is no change "not made" (`components/account-action.tsx`).
 */
export const RENEWED_PARAMETER = 'renewed';

/**
 * How often the runner clears what it keeps past its time, while it keeps
 * anything: a kept action holds its input (the passwords of a password
 * change), which must not outlive its ten minutes by more than this.
 */
const SWEEP_INTERVAL_MS = 60_000;

/** One action a section registers: what it does with the account API, given its input. */
export interface AccountAction {
  /**
   * The input, checked: `undefined` refuses it (`400 bad_request`) before
   * anything is called. Without it, the action takes no input.
   */
  readonly input?: (value: unknown) => unknown;
  /** Do it. What it returns is the page's, as JSON. */
  readonly run: (api: AccountApi, input: unknown) => Promise<unknown>;
  /**
   * Whether, once done, it has ended the console's own refresh token: the
   * runner then renews the sign-in before it answers the result.
   */
  readonly renewsSignIn?: boolean;
}

/**
 * Thrown by an action, before it changes anything, when the session's access
 * token does not name the browser's session at the realm (its `sid`): a
 * refreshed token does not. The runner renews the console's sign-in, whose
 * code exchange gives a token that does, and runs the action again (#688).
 */
export class SignInRenewalNeeded extends Error {
  constructor() {
    super('The action needs an access token issued through the browser session.');
    this.name = 'SignInRenewalNeeded';
  }
}

/** The actions of the console's sections, by name, such as `password.change`. */
export type AccountActions = Readonly<Record<string, AccountAction>>;

/** What the page posts, checked. */
export type ActionInput =
  | { readonly action: 'run'; readonly name: string; readonly input: unknown }
  | { readonly action: 'resume'; readonly id: string };

/** What the runner answers. */
export type ActionResult =
  | {
      readonly kind: 'done';
      /** The action that was done, as the page named it. */
      readonly name: string;
      readonly data: unknown;
    }
  | {
      /** The account API asks for a recent sign-in: the console's sign-in, coming back to resume. */
      readonly kind: 'signInAgain';
      readonly url: string;
    }
  | {
      /**
       * Done, and the console's own refresh token with it: the console's
       * sign-in, which the page follows at once, coming back to read the
       * kept result. Or not done yet, and waiting for that sign-in to give
       * a token issued through the browser's session (`SignInRenewalNeeded`),
       * coming back to resume the action.
       */
      readonly kind: 'renewSignIn';
      readonly url: string;
    }
  | {
      /** The action the page asked to resume is gone: never kept, already done, another's or expired. */
      readonly kind: 'closed';
    }
  | {
      readonly kind: 'refused';
      readonly status: number;
      readonly code: string;
      readonly traceId?: string;
      /** With `weak_password`: why the account API refused the new password. */
      readonly reasons?: readonly string[];
      /**
       * The action the account API refused, as the page named it: so the
       * page whose form started it says the refusal there, under the field
       * it is about, even when the shell's resume read it (#685).
       */
      readonly name?: string;
    }
  | { readonly kind: 'signedOut' };

/** A kept action's id: 16 random bytes, base64url. */
const PENDING_ID = /^[A-Za-z0-9_-]{22}$/;

/** An action's name: dotted lower camel case, as the account API names its operations. */
const ACTION_NAME = /^[a-z][a-zA-Z0-9]{0,31}(?:\.[a-z][a-zA-Z0-9]{0,31}){0,3}$/;

/** The page's post, checked: `undefined` for anything else. */
export function actionInputOf(value: unknown): ActionInput | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  const body = value as Record<string, unknown>;
  if (body['action'] === 'resume') {
    const id = body['id'];
    return typeof id === 'string' && PENDING_ID.test(id) ? { action: 'resume', id } : undefined;
  }
  if (body['action'] !== 'run') return undefined;
  const name = body['name'];
  if (typeof name !== 'string' || !ACTION_NAME.test(name)) return undefined;
  return { action: 'run', name, input: body['input'] };
}

/**
 * `returnTo`, a path of the console, with `?resume=<id>` set: where the
 * sign-in that answers the challenge comes back to. A renewal of the sign-in
 * names its kept result with `?renewed=<id>` instead.
 */
export function resumePath(
  returnTo: string,
  id: string,
  parameter: typeof RESUME_PARAMETER | typeof RENEWED_PARAMETER = RESUME_PARAMETER
): string {
  const url = new URL(returnTo, 'http://console.invalid');
  url.searchParams.delete(RESUME_PARAMETER);
  url.searchParams.delete(RENEWED_PARAMETER);
  url.searchParams.set(parameter, id);
  return `${url.pathname}${url.search}`;
}

/**
 * What the runner keeps for a person: an action waiting for its sign-in, or
 * the result of one done, waiting for the sign-in that renews the session.
 */
type Pending = {
  /** The person who started it: theirs from any session of theirs, so it outlives the new sign-in. */
  readonly owner: string;
  readonly until: number;
} & (
  | { readonly kind: 'action'; readonly name: string; readonly input: unknown }
  | { readonly kind: 'result'; readonly result: ActionResult }
);

/** The runner of one process: the kept actions live in its memory. */
export interface ActionRunner {
  /**
   * Run `input` with `api` for the person `owner` names (their subject).
   * `returnTo` is the console page a new sign-in comes back to.
   */
  run(api: AccountApi, owner: string, input: ActionInput, returnTo: string): Promise<ActionResult>;
}

export interface ActionRunnerOptions {
  readonly actions: AccountActions;
  readonly now?: () => number;
  /** The kept action's id; random by default. */
  readonly newId?: () => string;
}

export function createActionRunner(options: ActionRunnerOptions): ActionRunner {
  const { actions } = options;
  const now = options.now ?? Date.now;
  const newId = options.newId ?? (() => randomBytes(16).toString('base64url'));
  const pending = new Map<string, Pending>();
  let sweeper: ReturnType<typeof setInterval> | undefined;

  /** Clear what is kept past its time; stop sweeping once nothing is kept. */
  function sweep(): void {
    const at = now();
    for (const [id, other] of pending) if (other.until <= at) pending.delete(id);
    if (pending.size === 0 && sweeper !== undefined) {
      clearInterval(sweeper);
      sweeper = undefined;
    }
  }

  function keep(entry: Pending): string {
    sweep();
    // One person's kept actions are bounded: the oldest of theirs goes first.
    const theirs = [...pending].filter(([, other]) => other.owner === entry.owner);
    for (const [id] of theirs.slice(0, Math.max(0, theirs.length - MAX_PENDING_PER_PERSON + 1))) {
      pending.delete(id);
    }
    const id = newId();
    pending.set(id, entry);
    if (pending.size > MAX_PENDING) {
      const oldest = pending.keys().next().value;
      if (oldest !== undefined) pending.delete(oldest);
    }
    // Swept whether or not anything else is kept or run meanwhile; the timer
    // keeps no process alive.
    if (sweeper === undefined) {
      sweeper = setInterval(sweep, SWEEP_INTERVAL_MS);
      sweeper.unref();
    }
    return id;
  }

  /**
   * Run `name` once, and read what the account API answered. `resumed` says
   * it comes back from a sign-in it waited for.
   */
  async function attempt(
    api: AccountApi,
    owner: string,
    name: string,
    input: unknown,
    returnTo: string,
    resumed = false
  ): Promise<ActionResult> {
    const action = Object.hasOwn(actions, name) ? actions[name] : undefined;
    if (action === undefined) return { kind: 'refused', status: 404, code: 'unknown_action' };
    let data: unknown;
    try {
      data = await action.run(api, input);
    } catch (error) {
      if (error instanceof SessionError) return { kind: 'signedOut' };
      if (error instanceof SignInRenewalNeeded) {
        // Once: a sign-in that came back without such a token is not tried again.
        if (resumed) return { kind: 'refused', status: 409, code: 'sign_in_not_renewed', name };
        // Nothing changed: the action waits for the sign-in that renews the token.
        const id = keep({
          kind: 'action',
          owner,
          name,
          input,
          until: now() + PENDING_LIFETIME_MS,
        });
        return {
          kind: 'renewSignIn',
          url: `${LOGIN_PATH}?returnTo=${encodeURIComponent(resumePath(returnTo, id))}`,
        };
      }
      if (!(error instanceof AccountApiError)) throw error;
      if (error.isFreshAuthenticationChallenge) {
        // Nothing changed: the action waits for the sign-in the API asks for.
        const id = keep({
          kind: 'action',
          owner,
          name,
          input,
          until: now() + PENDING_LIFETIME_MS,
        });
        const back = encodeURIComponent(resumePath(returnTo, id));
        return {
          kind: 'signInAgain',
          url: `${LOGIN_PATH}?maxAge=${error.maxAge ?? 0}&returnTo=${back}`,
        };
      }
      // Any other 401: the token is no longer good, as the pages read it.
      if (error.status === 401) return { kind: 'signedOut' };
      return {
        kind: 'refused',
        status: error.status,
        code: error.code ?? 'unknown',
        ...(error.traceId === undefined ? {} : { traceId: error.traceId }),
        ...(error.reasons === undefined ? {} : { reasons: error.reasons }),
        name,
      };
    }
    const done: ActionResult = { kind: 'done', name, data };
    if (action.renewsSignIn !== true) return done;
    // The action ended the session's refresh token: the result waits for the
    // sign-in that renews it. Its input (a password) is not kept.
    const id = keep({ kind: 'result', owner, result: done, until: now() + PENDING_LIFETIME_MS });
    return {
      kind: 'renewSignIn',
      url: `${LOGIN_PATH}?returnTo=${encodeURIComponent(resumePath(returnTo, id, RENEWED_PARAMETER))}`,
    };
  }

  return {
    async run(api, owner, input, returnTo) {
      sweep();
      if (input.action === 'run') {
        const action = Object.hasOwn(actions, input.name) ? actions[input.name] : undefined;
        if (action === undefined) return { kind: 'refused', status: 404, code: 'unknown_action' };
        if (inputBytes(input.input) > MAX_ACTION_INPUT_BYTES) {
          return { kind: 'refused', status: 413, code: 'payload_too_large' };
        }
        const checked = action.input === undefined ? undefined : action.input(input.input);
        if (action.input !== undefined && checked === undefined) {
          return { kind: 'refused', status: 400, code: 'bad_request' };
        }
        return attempt(api, owner, input.name, checked, returnTo);
      }
      const entry = pending.get(input.id);
      // Another person's kept action reads as gone, the same as one never kept.
      if (entry === undefined || entry.owner !== owner || entry.until <= now()) {
        if (entry !== undefined && entry.until <= now()) pending.delete(input.id);
        return { kind: 'closed' };
      }
      // Once: a second resume of the same id finds nothing.
      pending.delete(input.id);
      if (entry.kind === 'result') return entry.result;
      return attempt(api, owner, entry.name, entry.input, returnTo, true);
    },
  };
}
