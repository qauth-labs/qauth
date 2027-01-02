import { randomBytes } from 'node:crypto';

import { SessionError } from '@qauth-labs/node';

import {
  type AccountApi,
  AccountApiError,
  type FieldError,
} from './account-api';
import {
  type ApprovalOperation,
  fileApproval,
  readApproval,
  withdrawApproval,
} from './approvals';
import { LOGIN_PATH, type RealmSetUp, setUpLoginPath } from './console-auth';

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
 * 3. Back on the page, it posts `resume` with the id, and the runner answers
 *    `confirm`, with the action's name: the page says what it is, and asks.
 *    The sign-in alone changes nothing.
 * 4. The person confirms: the page posts `resume` again, `confirmed`, and the
 *    runner repeats the action once, with the new session's token. Or they
 *    say no: the page posts `cancel`, and the kept action is dropped.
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
 * one, and back on the page the resume answers the kept result, once. An
 * action whose answer says whether it ended them (#690: a new sign-in
 * address ends them, a contact address nothing) declares it by a function of
 * that answer.
 *
 * An action that needs an access token issued through the browser's own
 * session at the realm (#688: "sign out everywhere else" keeps the session
 * the token names in its `sid`, and a refreshed token names none) throws
 * {@link SignInRenewalNeeded} before it changes anything. The runner then
 * keeps the action as it keeps one waiting for a challenge's sign-in, and
 * answers `renewSignIn`: the console's sign-in with no `max_age`, which the
 * realm's session answers at once, coming back with `?resume=<id>`. The
 * resume runs the action with the new sign-in's token, unasked: that sign-in
 * is the same person's, with nobody new at the browser. One that still needs
 * a renewal then is refused (`sign_in_not_renewed`), never sent round again.
 *
 * An action may ask for the recent sign-in itself, where the account API asks
 * for none but the console does (#686: a passkey's rename), by throwing
 * {@link FreshSignInNeeded} before it changes anything: the runner answers it
 * as it answers the API's challenge. Each action is handed the facts of the
 * session's sign-in to decide it ({@link ActionContext}).
 *
 * An action that adds a passkey (#686) cannot add it here: a passkey belongs
 * to the realm's host, so the realm's own pages create it (ADR-020 §1). Nor
 * can one that links an account at another provider, or a wallet (#1507): the
 * realm's own sign-in proves both accounts. Each declares so
 * ({@link AccountAction.setUp}): once it has run, the runner keeps its result
 * for the person, as it keeps a renewal's, and answers `setUpPasskey` or
 * `link`, the console's sign-in that asks the realm for that set-up
 * (`console-auth.ts`), coming back to the page with `?renewed=<id>`, where
 * the page reads the kept result back. A person who cancels at the realm
 * comes back to the same page, still signed in
 * ({@link ActionRunner.setUpReturn}).
 *
 * An action whose input is stale once a new sign-in comes back (#687: an
 * authenticator app's first code, which a repeat would send to the account's
 * failure ladder long after the app showed it) declares it
 * ({@link AccountAction.refusedOnChallenge}): a challenge then keeps nothing
 * and refuses it (`401 insufficient_user_authentication`), and its page says
 * how to start again.
 *
 * An action whose answer is shown once (#1838: a new set of recovery codes, an
 * authenticator app's key) names the one page that shows it
 * ({@link AccountAction.page}). The sign-in it waits for comes back to that
 * page, whatever path the page posted, and a resume from another page runs
 * nothing and asks nothing: the runner answers `openPage` with that page and
 * the same `?resume=<id>`, the browser goes there, and the page asks.
 *
 * An action that ends the person's account (#692) leaves nobody to be signed
 * in. It names the console page that says so
 * ({@link AccountAction.endsSignIn}): once it is done the runner answers
 * `ended` with that page, the action route drops the console's session and its
 * cookie with the same answer (`handler.ts`), and the page follows it.
 *
 * An operation that needs the person's passkey for that one change (#1665)
 * answers `403 approval_required` and changes nothing. An action that calls one
 * declares the operation it calls ({@link AccountAction.approval}). Then:
 *
 * 1. The runner files an approval of exactly that operation, keeps the action
 *    as it keeps a challenged one, and answers `approve`, with the address of
 *    the realm's approval page. That page shows the person the operation and
 *    takes their passkey, in any browser they are signed in to.
 * 2. The page posts `resume` with the id every few seconds, and the runner asks
 *    the account API where the approval stands: `approve` again while it is
 *    pending.
 * 3. Once it is given, the runner stops keeping the action and runs it once,
 *    naming the approval ({@link ActionContext.approval}). Nobody is asked
 *    again: the passkey was the person's word on this change.
 * 4. Declined or expired, the action is dropped and refused. `cancel` drops it
 *    too, and takes the approval back.
 *
 * A run with an approval that is refused `approval_required` again is refused,
 * never sent round again. One that is asked for a recent sign-in keeps the
 * approval with the action: it is not used yet, and serves the run after the
 * sign-in while it lasts.
 */

/** How long an action waits for its sign-in: the realm's sign-in pages take minutes, not hours. */
export const PENDING_LIFETIME_MS = 10 * 60_000;

/** The most actions one person keeps waiting; past it, the oldest of theirs goes. */
export const MAX_PENDING_PER_PERSON = 10;

/** The most actions the process keeps waiting, across people. */
const MAX_PENDING = 2_000;

/**
 * The largest input an action takes, as JSON, unless it says otherwise
 * ({@link AccountAction.maxInputBytes}): 8 KiB. A section's change is a
 * few fields; the bound keeps what a challenge holds for a person small
 * (at most {@link MAX_PENDING} of them).
 */
export const MAX_ACTION_INPUT_BYTES = 8 * 1024;

/** The size of `input` as JSON, in bytes. */
function inputBytes(input: unknown): number {
  return input === undefined
    ? 0
    : Buffer.byteLength(JSON.stringify(input), 'utf8');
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

/**
 * How long an action is kept past the end of its approval (#1665): long enough
 * for the page's last question to be answered with what became of it.
 */
const APPROVAL_GRACE_MS = 60_000;

/**
 * What the console knows of the session's sign-in: its ID token's
 * `auth_time` (in seconds) and `amr`, each absent when the token named none.
 */
export interface SignInFacts {
  readonly authTime?: number;
  readonly amr?: readonly string[];
}

/** What an action is handed besides the account API and its input. */
export interface ActionContext {
  /** The sign-in of the session the action runs for. */
  readonly signIn: SignInFacts;
  /**
   * The approval the person gave for this run (#1665), for the action to name
   * in its call (`AccountApiCallOptions.approval`). Absent on every other run.
   */
  readonly approval?: string;
}

/** One action a section registers: what it does with the account API, given its input. */
export interface AccountAction {
  /**
   * The input, checked: `undefined` refuses it (`400 bad_request`) before
   * anything is called. Without it, the action takes no input.
   */
  readonly input?: (value: unknown) => unknown;
  /**
   * The largest input it takes, as JSON, in bytes: {@link MAX_ACTION_INPUT_BYTES}
   * by default. A larger one is for an action the account API never
   * challenges, nor asks an approval for, whose input is not kept (#698).
   */
  readonly maxInputBytes?: number;
  /** Do it. What it returns is the page's, as JSON. */
  readonly run: (
    api: AccountApi,
    input: unknown,
    context: ActionContext
  ) => Promise<unknown>;
  /**
   * Whether, once done, it has ended the console's own refresh token: the
   * runner then renews the sign-in before it answers the result. A function
   * decides it from what the action returned (#690).
   */
  readonly renewsSignIn?: boolean | ((data: unknown) => boolean);
  /**
   * The set-up on the realm's own pages it sends the person to once run, from
   * what it returned: a passkey (#686), or a link to a wallet or an account at
   * another provider (#1507). The runner keeps what it returned and answers
   * `setUpPasskey` or `link`.
   */
  readonly setUp?: (data: unknown) => RealmSetUp;
  /**
   * Whether a fresh-authentication challenge refuses it rather than keeping
   * its input for the new sign-in (#687): the runner answers
   * `401 insufficient_user_authentication`, with nothing kept.
   */
  readonly refusedOnChallenge?: boolean;
  /**
   * The console's page, open to a browser with no session, that an action
   * which ends the account leads to once it is done (#692): the runner answers
   * `ended` with it, and the console's session ends with the answer.
   */
  readonly endsSignIn?: string;
  /**
   * What the page names beside the action when it asks the person to confirm it
   * after a new sign-in, from its input, such as the new address of an address
   * change. Without it, the page names the action alone.
   */
  readonly confirmDetail?: (input: unknown) => string | undefined;
  /**
   * The console's page that alone shows what it answers, when the answer is
   * shown once (#1838): a sign-in the action waits for comes back to it, and
   * it is resumed on that page only, so it never runs where nobody would see
   * its answer. A path with no query.
   */
  readonly page?: string;
  /**
   * The account operation it calls, from its input, exactly as `run` sends it,
   * when that operation needs the person's passkey (#1665): the runner files an
   * approval of it when the API asks for one, and runs the action again with
   * the approval in its context. An action takes both from one function, so
   * that what is approved and what is sent cannot differ.
   */
  readonly approval?: (input: unknown) => ApprovalOperation;
}

/**
 * Thrown by an action, before it changes anything, when the session's access
 * token does not name the browser's session at the realm (its `sid`): a
 * refreshed token does not. The runner renews the console's sign-in, whose
 * code exchange gives a token that does, and runs the action again (#688).
 */
export class SignInRenewalNeeded extends Error {
  constructor() {
    super(
      'The action needs an access token issued through the browser session.'
    );
    this.name = 'SignInRenewalNeeded';
  }
}

/**
 * Thrown by an action, before it changes anything, when the console itself
 * asks for a recent sign-in that the account API does not (#686: a passkey's
 * rename, which the API takes after any sign-in): `maxAge` is the `max_age`
 * the sign-in must meet, `0` for one now. The runner answers it as the API's
 * fresh-authentication challenge.
 */
export class FreshSignInNeeded extends Error {
  readonly maxAge: number;

  constructor(maxAge: number) {
    super(
      'The action needs a recent sign-in with the account’s strongest factor.'
    );
    this.name = 'FreshSignInNeeded';
    this.maxAge = maxAge;
  }
}

/**
 * Thrown by an action that refuses, before it calls anything that changes the
 * account, for a reason of the console's own (#686: a realm that offers no
 * passkeys to add): the runner answers it as a refusal with this status and
 * code, as it answers one of the account API's.
 */
export class ActionRefused extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string) {
    super(`The action was refused: ${code}.`);
    this.name = 'ActionRefused';
    this.status = status;
    this.code = code;
  }
}

/** The actions of the console's sections, by name, such as `password.change`. */
export type AccountActions = Readonly<Record<string, AccountAction>>;

/** What the page posts, checked. */
export type ActionInput =
  | { readonly action: 'run'; readonly name: string; readonly input: unknown }
  | {
      readonly action: 'resume';
      readonly id: string;
      /** Whether the person confirmed, on the page the sign-in came back to, the action it names. */
      readonly confirmed?: true;
    }
  | {
      /** The person said no to the kept action: it is dropped, and nothing runs. */
      readonly action: 'cancel';
      readonly id: string;
    };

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
      /**
       * Run, and waiting for the realm's passkey set-up (#686): the console's
       * sign-in that asks for it, which the page follows at once, coming back
       * to read the kept result.
       */
      readonly kind: 'setUpPasskey';
      readonly url: string;
    }
  | {
      /**
       * Run, and waiting for the realm to link a wallet or an account at
       * another provider (#1507): the console's sign-in that asks for it,
       * which the page follows at once, coming back to read the kept result.
       */
      readonly kind: 'link';
      readonly url: string;
    }
  | {
      /**
       * Done, and the account with it (#692): the console's session ends with
       * this answer, and the page follows at once to the one that says so.
       */
      readonly kind: 'ended';
      /** The action that was done, as the page named it. */
      readonly name: string;
      readonly url: string;
    }
  | {
      /**
       * Kept, and waiting for the person's word: the page a challenge's sign-in
       * came back to says what the action is, and it runs only once the person
       * who signed in confirms it.
       */
      readonly kind: 'confirm';
      readonly id: string;
      /** The action, as the page named it. */
      readonly name: string;
      /** What it is about, such as the new address ({@link AccountAction.confirmDetail}). */
      readonly detail?: string;
      /**
       * The page that alone shows its answer ({@link AccountAction.page}),
       * resuming it: where that page could not load, the shell leads to it
       * again and does not ask.
       */
      readonly page?: string;
    }
  | {
      /**
       * Kept, and neither run nor asked about here: its answer is shown once,
       * on another page ({@link AccountAction.page}), which the page follows
       * to at once, and which resumes it.
       */
      readonly kind: 'openPage';
      readonly url: string;
    }
  | {
      /**
       * Kept, and waiting for the person's passkey on the realm's approval page
       * (#1665): the page shows its address and resumes the action until the
       * answer is another one. Nothing changed yet.
       */
      readonly kind: 'approve';
      readonly id: string;
      /** The action, as the page named it. */
      readonly name: string;
      /** The realm's approval page. */
      readonly url: string;
      /** When the approval lapses, in ISO 8601. */
      readonly expiresAt: string;
    }
  | {
      /** Dropped at the person's word: nothing was changed. */
      readonly kind: 'cancelled';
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
      /** With `unprocessable_content`: the fields the account API refused, and why (#698). */
      readonly fieldErrors?: readonly FieldError[];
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
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    return undefined;
  const body = value as Record<string, unknown>;
  if (body['action'] === 'resume' || body['action'] === 'cancel') {
    const { action, id, confirmed } = body;
    if (typeof id !== 'string' || !PENDING_ID.test(id)) return undefined;
    if (action === 'cancel') return { action, id };
    return { action, id, ...(confirmed === true ? { confirmed } : {}) };
  }
  if (body['action'] !== 'run') return undefined;
  const name = body['name'];
  if (typeof name !== 'string' || !ACTION_NAME.test(name)) return undefined;
  return { action: 'run', name, input: body['input'] };
}

/**
 * `returnTo`, a path of the console, with `?resume=<id>` set: where the
 * sign-in that answers the challenge comes back to. A renewal of the sign-in
 * names its kept result with `?renewed=<id>` instead. Always one slash at its
 * start: a path the URL parser shortens (`/.//host`) names no other host.
 */
export function resumePath(
  returnTo: string,
  id: string,
  parameter:
    | typeof RESUME_PARAMETER
    | typeof RENEWED_PARAMETER = RESUME_PARAMETER
): string {
  const url = new URL(returnTo, 'http://console.invalid');
  url.searchParams.delete(RESUME_PARAMETER);
  url.searchParams.delete(RENEWED_PARAMETER);
  url.searchParams.set(parameter, id);
  return `${url.pathname.replace(/^\/{2,}/, '/')}${url.search}`;
}

/** Whether `returnTo`, a path of the console, is `page`, whatever its query. */
function isPage(returnTo: string, page: string): boolean {
  return new URL(returnTo, 'http://console.invalid').pathname === page;
}

/**
 * What the runner keeps for a person: an action waiting for its sign-in, or
 * the result of one done, waiting for the sign-in that renews the session.
 */
/**
 * Who runs an action: the person, by their subject, and the console session
 * of the browser they run it from.
 */
export interface ActionOwner {
  readonly subject: string;
  readonly session: string;
}

/** The approval an action is kept with (#1665). */
interface KeptApproval {
  readonly id: string;
  readonly url: string;
  readonly expiresAt: number;
  /** Whether the person gave it: the action then waits for a sign-in, and names it when it runs. */
  readonly given: boolean;
}

type Kept = {
  /** The person who started it. */
  readonly subject: string;
  /**
   * The console session of the browser that started it, moved to the session
   * each new sign-in of that browser replaces it with (`moveKept`), so it
   * outlives the new sign-in. Only that browser resumes it: another session
   * of the same person's, one a stale sign-in holds, cannot hand its change
   * to the fresh sign-in the owner makes from a link it sent them.
   */
  readonly session: string;
  readonly until: number;
} & (
  | {
      readonly kind: 'action';
      readonly name: string;
      readonly input: unknown;
      /** Whether a challenge kept it: it runs only once the person who signed in confirms it. */
      readonly asks?: true;
      readonly approval?: KeptApproval;
    }
  | {
      readonly kind: 'result';
      readonly result: ActionResult;
      /** With a set-up on the realm's pages: the console path that reads the result back. */
      readonly setUpReturn?: string;
    }
);

type Pending = Kept & { readonly keptAt: number };

/** The runner of one process: the kept actions live in its memory. */
export interface ActionRunner {
  /**
   * Run `input` with `api` for `owner`, the person and their browser's
   * session. `returnTo` is the console page it is run from, which a new
   * sign-in comes back to unless the action has a page of its own; `signIn`,
   * what the console knows of the session's sign-in (nothing by
   * default).
   */
  run(
    api: AccountApi,
    owner: ActionOwner,
    input: ActionInput,
    returnTo: string,
    signIn?: SignInFacts
  ): Promise<ActionResult>;
  /**
   * A new sign-in of a browser replaced its session `from` with `to`: what
   * `from` kept is now `to`'s, for the resume that comes back with it.
   */
  moveKept(from: string, to: string): void;
  /**
   * Where the browser of `session` goes when the realm ended a set-up it left
   * for with no sign-in (the person cancelled): the page the last one was
   * started on, naming its kept result, or `undefined` when it left for none.
   */
  setUpReturn(session: string): string | undefined;
}

export interface ActionRunnerOptions {
  readonly actions: AccountActions;
  readonly now?: () => number;
  /** The kept action's id; random by default. */
  readonly newId?: () => string;
  /**
   * The realm's origin, which an approval's page must be on (#1665). Without
   * it, no approval is asked of anyone.
   */
  readonly realmOrigin?: string;
}

/** What the page shows of the action `name`, kept under `id` until its approval is given. */
const awaiting = (
  id: string,
  name: string,
  { url, expiresAt }: KeptApproval
): ActionResult => ({
  kind: 'approve',
  id,
  name,
  url,
  expiresAt: new Date(expiresAt).toISOString(),
});

/** The refusal of an action whose approval can no longer be given (#1665). */
const lapsed = (name: string): ActionResult => ({
  kind: 'refused',
  status: 410,
  code: 'approval_expired',
  name,
});

/**
 * What an approval's state makes of the action `name` that waits for it:
 * `waits` or `given`, or the refusal that ends the wait.
 *
 * A read that failed for a moment (no answer, a `5xx`, too many reads) says
 * nothing about the approval, so the action goes on waiting: it ends at the
 * approval's own end at the latest.
 */
async function approvalStateOf(
  api: AccountApi,
  name: string,
  approval: KeptApproval,
  now: () => number
): Promise<'waits' | 'given' | ActionResult> {
  let status: Awaited<ReturnType<typeof readApproval>> | 'unread';
  try {
    status = await readApproval(api, approval.id);
  } catch (error) {
    if (error instanceof SessionError) return { kind: 'signedOut' };
    const refused = error instanceof AccountApiError ? error : undefined;
    if (refused?.status === 401) return { kind: 'signedOut' };
    if (refused?.status === 404) return lapsed(name);
    if (
      refused !== undefined &&
      refused.status < 500 &&
      refused.status !== 429
    ) {
      return {
        kind: 'refused',
        status: refused.status,
        code: refused.code ?? 'approval_unavailable',
        ...(refused.traceId === undefined ? {} : { traceId: refused.traceId }),
        name,
      };
    }
    status = 'unread';
  }
  switch (status) {
    case 'approved':
      return 'given';
    case 'pending':
    case 'unread':
      return approval.expiresAt <= now() ? lapsed(name) : 'waits';
    case 'declined':
      return { kind: 'refused', status: 403, code: 'approval_declined', name };
    case 'used':
      // Not by this run: what it was used for, this page cannot say.
      return { kind: 'refused', status: 409, code: 'approval_used', name };
    case 'expired':
    case 'withdrawn':
      return lapsed(name);
    case undefined:
      return {
        kind: 'refused',
        status: 502,
        code: 'approval_unavailable',
        name,
      };
  }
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
    for (const [id, other] of pending)
      if (other.until <= at) pending.delete(id);
    if (pending.size === 0 && sweeper !== undefined) {
      clearInterval(sweeper);
      sweeper = undefined;
    }
  }

  function keep(entry: Kept, id = newId()): string {
    sweep();
    // One person's kept actions are bounded: the oldest of theirs goes first.
    const theirs = [...pending].filter(
      ([, other]) => other.subject === entry.subject
    );
    for (const [old] of theirs.slice(
      0,
      Math.max(0, theirs.length - MAX_PENDING_PER_PERSON + 1)
    )) {
      pending.delete(old);
    }
    pending.set(id, { ...entry, keptAt: now() });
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

  /** When an action kept with an approval is cleared: it is no use past the approval's end. */
  const approvalUntil = (expiresAt: number): number =>
    Math.min(expiresAt + APPROVAL_GRACE_MS, now() + PENDING_LIFETIME_MS);

  /**
   * File an approval of `operation`, and keep the action `name` until the
   * person gives it. Nothing has changed, whatever goes wrong here, so a fault
   * is a refusal of its own and never leaves it open whether the change was made.
   */
  async function askApproval(
    api: AccountApi,
    owner: ActionOwner,
    name: string,
    input: unknown,
    operation: ApprovalOperation
  ): Promise<ActionResult> {
    let filed: Awaited<ReturnType<typeof fileApproval>>;
    try {
      filed = await fileApproval(api, operation, options.realmOrigin);
    } catch (error) {
      // The session's end, a challenge or a refusal with its reason is read as any call's.
      if (
        error instanceof SessionError ||
        (error instanceof AccountApiError &&
          (error.code !== undefined || error.status === 401))
      ) {
        throw error;
      }
    }
    if (filed === undefined)
      throw new ActionRefused(502, 'approval_unavailable');
    const approval: KeptApproval = { ...filed, given: false };
    const id = keep({
      kind: 'action',
      subject: owner.subject,
      session: owner.session,
      name,
      input,
      approval,
      until: approvalUntil(approval.expiresAt),
    });
    return awaiting(id, name, approval);
  }

  /**
   * Run `name` once, and read what the account API answered. `resumed` says
   * it comes back from a sign-in it waited for; `approval` is the one the
   * person gave for this run.
   */
  async function attempt(
    api: AccountApi,
    owner: ActionOwner,
    name: string,
    input: unknown,
    returnTo: string,
    signIn: SignInFacts,
    {
      resumed = false,
      approval,
    }: { readonly resumed?: boolean; readonly approval?: KeptApproval } = {}
  ): Promise<ActionResult> {
    const action = Object.hasOwn(actions, name) ? actions[name] : undefined;
    if (action === undefined)
      return { kind: 'refused', status: 404, code: 'unknown_action' };
    // Where a sign-in comes back to: the page that shows the action's answer.
    const back =
      action.page === undefined || isPage(returnTo, action.page)
        ? returnTo
        : action.page;
    // How an action that waits for a sign-in is kept, with the approval it holds.
    const waiting = {
      kind: 'action',
      subject: owner.subject,
      session: owner.session,
      name,
      input,
      ...(approval === undefined ? {} : { approval }),
      until:
        approval === undefined
          ? now() + PENDING_LIFETIME_MS
          : approvalUntil(approval.expiresAt),
    } as const;
    let data: unknown;
    try {
      try {
        data = await action.run(api, input, {
          signIn,
          ...(approval === undefined ? {} : { approval: approval.id }),
        });
      } catch (error) {
        // Once: a run that had an approval does not ask for another.
        if (
          approval !== undefined ||
          action.approval === undefined ||
          !(error instanceof AccountApiError && error.isApprovalRequired)
        ) {
          throw error;
        }
        return await askApproval(
          api,
          owner,
          name,
          input,
          action.approval(input)
        );
      }
    } catch (error) {
      if (error instanceof SessionError) return { kind: 'signedOut' };
      if (error instanceof ActionRefused) {
        return {
          kind: 'refused',
          status: error.status,
          code: error.code,
          name,
        };
      }
      if (error instanceof SignInRenewalNeeded) {
        // Once: a sign-in that came back without such a token is not tried again.
        if (resumed)
          return {
            kind: 'refused',
            status: 409,
            code: 'sign_in_not_renewed',
            name,
          };
        // Nothing changed: the action waits for the sign-in that renews the token.
        const id = keep(waiting);
        return {
          kind: 'renewSignIn',
          url: `${LOGIN_PATH}?returnTo=${encodeURIComponent(resumePath(back, id))}`,
        };
      }
      const challenge =
        error instanceof FreshSignInNeeded
          ? error.maxAge
          : error instanceof AccountApiError &&
              error.isFreshAuthenticationChallenge
            ? (error.maxAge ?? 0)
            : undefined;
      if (challenge !== undefined && action.refusedOnChallenge === true) {
        // Nothing changed, and nothing is kept: its input would be stale.
        return {
          kind: 'refused',
          status: 401,
          code: 'insufficient_user_authentication',
          name,
        };
      }
      if (challenge !== undefined) {
        // Nothing changed: the action waits for the sign-in the API, or the
        // console, asks for.
        const id = keep({ ...waiting, asks: true });
        return {
          kind: 'signInAgain',
          url: `${LOGIN_PATH}?maxAge=${challenge}&returnTo=${encodeURIComponent(resumePath(back, id))}`,
        };
      }
      if (!(error instanceof AccountApiError)) throw error;
      // Any other 401: the token is no longer good, as the pages read it.
      if (error.status === 401) return { kind: 'signedOut' };
      return {
        kind: 'refused',
        status: error.status,
        code: error.code ?? 'unknown',
        ...(error.traceId === undefined ? {} : { traceId: error.traceId }),
        ...(error.reasons === undefined ? {} : { reasons: error.reasons }),
        ...(error.fieldErrors === undefined
          ? {}
          : { fieldErrors: error.fieldErrors }),
        name,
      };
    }
    if (action.endsSignIn !== undefined)
      return { kind: 'ended', name, url: action.endsSignIn };
    const done: ActionResult = { kind: 'done', name, data };
    if (action.setUp !== undefined) {
      // Nothing changed yet: the realm's pages add the passkey or the link,
      // and the page the set-up comes back to reads what the action kept.
      const setUp = action.setUp(data);
      const id = newId();
      const setUpReturn = resumePath(back, id, RENEWED_PARAMETER);
      keep(
        {
          kind: 'result',
          subject: owner.subject,
          session: owner.session,
          result: done,
          setUpReturn,
          until: now() + PENDING_LIFETIME_MS,
        },
        id
      );
      return {
        kind: setUp.kind === 'passkey' ? 'setUpPasskey' : 'link',
        url: setUpLoginPath(setUp, setUpReturn),
      };
    }
    const renews =
      typeof action.renewsSignIn === 'function'
        ? action.renewsSignIn(data)
        : action.renewsSignIn === true;
    if (!renews) return done;
    // The action ended the session's refresh token: the result waits for the
    // sign-in that renews it. Its input (a password) is not kept.
    const id = keep({
      kind: 'result',
      subject: owner.subject,
      session: owner.session,
      result: done,
      until: now() + PENDING_LIFETIME_MS,
    });
    return {
      kind: 'renewSignIn',
      url: `${LOGIN_PATH}?returnTo=${encodeURIComponent(resumePath(back, id, RENEWED_PARAMETER))}`,
    };
  }

  return {
    async run(api, owner, input, returnTo, signIn = {}) {
      sweep();
      if (input.action === 'run') {
        const action = Object.hasOwn(actions, input.name)
          ? actions[input.name]
          : undefined;
        if (action === undefined)
          return { kind: 'refused', status: 404, code: 'unknown_action' };
        if (
          inputBytes(input.input) >
          (action.maxInputBytes ?? MAX_ACTION_INPUT_BYTES)
        ) {
          return { kind: 'refused', status: 413, code: 'payload_too_large' };
        }
        const checked =
          action.input === undefined ? undefined : action.input(input.input);
        if (action.input !== undefined && checked === undefined) {
          return { kind: 'refused', status: 400, code: 'bad_request' };
        }
        return attempt(api, owner, input.name, checked, returnTo, signIn);
      }
      const entry = pending.get(input.id);
      // Another person's kept action, or another browser's, reads as gone, the
      // same as one never kept.
      if (
        entry === undefined ||
        entry.subject !== owner.subject ||
        entry.session !== owner.session ||
        entry.until <= now()
      ) {
        if (entry !== undefined && entry.until <= now())
          pending.delete(input.id);
        return { kind: 'closed' };
      }
      if (input.action === 'cancel') {
        // A kept result is a change that was made: there is nothing to call off.
        if (entry.kind === 'result') return { kind: 'closed' };
        pending.delete(input.id);
        if (entry.approval !== undefined) {
          // Best effort: nothing runs with it any more, and it lapses by itself.
          await withdrawApproval(api, entry.approval.id).catch(() => undefined);
        }
        return { kind: 'cancelled' };
      }
      // An answer shown once is shown by the action's own page: any other leads
      // there before it asks, and the action stays kept.
      const page =
        entry.kind === 'action' ? actions[entry.name]?.page : undefined;
      if (page !== undefined && !isPage(returnTo, page))
        return { kind: 'openPage', url: resumePath(page, input.id) };
      if (entry.kind === 'action' && entry.approval?.given === false) {
        const { name, approval } = entry;
        const state = await approvalStateOf(api, name, approval, now);
        // While the API answered, another resume may have run it, the person
        // called it off, or their new sign-in taken it over.
        if (pending.get(input.id)?.session !== owner.session)
          return { kind: 'closed' };
        if (state === 'waits') return awaiting(input.id, name, approval);
        // Once: no longer kept before it runs, so a second resume finds nothing.
        pending.delete(input.id);
        if (state !== 'given') return state;
        return attempt(api, owner, name, entry.input, returnTo, signIn, {
          approval: { ...approval, given: true },
        });
      }
      if (
        entry.kind === 'action' &&
        entry.approval !== undefined &&
        entry.approval.expiresAt <= now()
      ) {
        // The sign-in outlasted the approval the action was kept with.
        pending.delete(input.id);
        return lapsed(entry.name);
      }
      // A kept action asks when a challenge kept it, and when the person signed
      // in after it was kept: only the realm's session of before goes on unasked.
      // A sign-in that does not say when it was may be a new one.
      const signedInSince =
        signIn.authTime === undefined || signIn.authTime * 1000 > entry.keptAt;
      if (
        entry.kind === 'action' &&
        (entry.asks === true || signedInSince) &&
        input.confirmed !== true
      ) {
        const detail = actions[entry.name]?.confirmDetail?.(entry.input);
        return {
          kind: 'confirm',
          id: input.id,
          name: entry.name,
          ...(detail === undefined ? {} : { detail }),
          ...(page === undefined ? {} : { page: resumePath(page, input.id) }),
        };
      }
      // Once: a second resume of the same id finds nothing.
      pending.delete(input.id);
      if (entry.kind === 'result') return entry.result;
      return attempt(api, owner, entry.name, entry.input, returnTo, signIn, {
        resumed: true,
        ...(entry.approval === undefined ? {} : { approval: entry.approval }),
      });
    },

    moveKept(from, to) {
      for (const [id, entry] of pending) {
        if (entry.session === from) pending.set(id, { ...entry, session: to });
      }
    },

    setUpReturn(session) {
      // In the order they were kept: the last one is the set-up the browser
      // most recently left for.
      let latest: string | undefined;
      for (const entry of pending.values()) {
        if (
          entry.kind === 'result' &&
          entry.session === session &&
          entry.until > now()
        ) {
          latest = entry.setUpReturn ?? latest;
        }
      }
      return latest;
    },
  };
}
