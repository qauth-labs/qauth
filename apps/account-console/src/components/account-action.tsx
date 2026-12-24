import { Alert } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';

import type { ActionResult } from '../server/account-actions';

/**
 * THE ACTIONS IN THE BROWSER (#684, ACC-02): a section that changes something
 * calls {@link useAccountAction}, which posts to the action route
 * (`POST /actions/account`, `server/account-actions.ts`). When the account
 * API asks for a recent sign-in, the page goes to the console's sign-in with
 * the `max_age` it asked for, and comes back with `?resume=<id>`: the shell's
 * {@link ResumedAction} then asks the server to repeat the action, once.
 *
 * An action that ended the console's own refresh token (#685, the password
 * change) answers `renewSignIn` once done: the page follows the console's
 * sign-in at once, the realm's session signs the browser in again with no
 * page of its own, and the shell reads the kept result back the same way.
 *
 * A refusal the shell's resume reads goes to the page whose form started the
 * action, when that page words it ({@link useResumedRefusal}: the password
 * change says a wrong or refused password under its field); a page may claim
 * every answer of its action, done ones too ({@link useResumedResult}: the
 * passkeys page shows a renamed or removed passkey in its list). The shell
 * says every other answer. An answer that leaves it open whether the change
 * was made ({@link isUndecided}) never says it was not.
 *
 * Adding a passkey (#686) answers `setUpPasskey`, and linking a wallet or an
 * account at another provider (#1507) `link`: the page follows the console's
 * sign-in that asks the realm for it at once, and comes back with
 * `?renewed=<id>`, as after a renewal.
 */

/** The action route. */
export const ACTIONS_URL = '/actions/account';

/** How the browser posts to the action route: `fetch` by default. */
export type ActionPost = (body: Record<string, unknown>) => Promise<ActionResult>;

/** What the page reads when the console did not answer with an action's result. */
export const UNREACHABLE: Extract<ActionResult, { kind: 'refused' }> = Object.freeze({
  kind: 'refused',
  status: 502,
  code: 'account_console_unreachable',
});

/**
 * Post `body` to the action route from the console's own page. An answer that
 * is not the route's JSON (the network failed, a proxy or the console's own
 * error page answered) reads as {@link UNREACHABLE}, with its status.
 */
export const postAction: ActionPost = async (body) => {
  let response: Response;
  try {
    response = await fetch(ACTIONS_URL, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(body),
    });
  } catch {
    return UNREACHABLE;
  }
  if (response.status === 401) return { kind: 'signedOut' };
  const unreadable = { ...UNREACHABLE, status: response.ok ? 502 : response.status };
  if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') ?? '')) {
    return unreadable;
  }
  try {
    const result = (await response.json()) as ActionResult | null;
    return typeof result === 'object' && result !== null && 'kind' in result ? result : unreadable;
  } catch {
    return unreadable;
  }
};

/** The page's path and query, where a new sign-in comes back to, without a `resume` it came back with. */
function currentPath(): string {
  const url = new URL(window.location.href);
  url.searchParams.delete('resume');
  return `${url.pathname}${url.search}`;
}

/**
 * Whether `result` sends the browser to another page, which the page follows
 * at once: the console's sign-in, or, once the account is gone, the signed-out
 * page.
 */
function leavesThePage(
  result: ActionResult
): result is Extract<
  ActionResult,
  { kind: 'signInAgain' | 'renewSignIn' | 'setUpPasskey' | 'link' | 'ended' }
> {
  return (
    result.kind === 'signInAgain' ||
    result.kind === 'renewSignIn' ||
    result.kind === 'setUpPasskey' ||
    result.kind === 'link' ||
    result.kind === 'ended'
  );
}

/** Where an action of the page stands. */
export type ActionState =
  | { readonly kind: 'idle' }
  | { readonly kind: 'running' }
  | { readonly kind: 'finished'; readonly result: ActionResult };

/**
 * Run the sections' actions from a page, and follow where the last one
 * stands. A fresh-authentication challenge sends the browser to the sign-in
 * it names: the person signs in again, and the shell finishes the action.
 */
export function useAccountAction(
  csrf: string,
  options: { readonly post?: ActionPost; readonly navigate?: (url: string) => void } = {}
): {
  readonly state: ActionState;
  run(name: string, input?: unknown): Promise<ActionResult>;
} {
  const [state, setState] = useState<ActionState>({ kind: 'idle' });
  const running = useRef(false);
  const post = options.post ?? postAction;
  const navigate = options.navigate ?? ((url: string) => window.location.assign(url));
  const run = useCallback(
    async (name: string, input?: unknown) => {
      if (running.current) return { kind: 'closed' } as const;
      running.current = true;
      setState({ kind: 'running' });
      try {
        const result = await post({
          csrf,
          returnTo: currentPath(),
          action: 'run',
          name,
          ...(input === undefined ? {} : { input }),
        }).catch(() => UNREACHABLE);
        setState({ kind: 'finished', result });
        if (leavesThePage(result)) navigate(result.url);
        return result;
      } finally {
        running.current = false;
      }
    },
    [csrf, post, navigate]
  );
  return { state, run };
}

/** The codes of a refusal that came after the change may have reached the account. */
const UNDECIDED_CODES: ReadonlySet<string> = new Set([
  // The console's server could not reach the account API, or read its answer.
  'account_api_unavailable',
  // The page could not reach the console, or read its answer.
  'account_console_unreachable',
]);

/**
 * Whether a refusal leaves it open whether the change was made: nothing
 * answered it, or something other than the account API did (a 5xx with no
 * problem of the API's, as a proxy's timeout), once the call may have
 * reached the account. Saying "not made" then would have the person make the
 * change again: a password change, with a password that may be the old one,
 * on the account's attempt ladder.
 */
export function isUndecided(result: ActionResult): boolean {
  return (
    result.kind === 'refused' &&
    (UNDECIDED_CODES.has(result.code) || (result.status >= 500 && result.code === 'unknown'))
  );
}

/** What a page says once `name` is done: the action's own words where it has them. */
function doneMessage(t: Translator['t'], name: string): string {
  switch (name) {
    case 'password.change':
      return t('account.action.done.password-change');
    case 'sessions.endOthers':
      return t('account.action.done.sessions-end-others');
    case 'securityLog.report':
      return t('account.security-log.reported');
    default:
      return t('account.action.done');
  }
}

/** What a finished action's page says. */
export function ActionOutcome({ result }: { readonly result: ActionResult }) {
  const { t } = useTranslator();
  switch (result.kind) {
    case 'done':
      return <Alert variant="success">{doneMessage(t, result.name)}</Alert>;
    case 'renewSignIn':
      return (
        <Alert variant="info">
          {t('account.action.renewing')}{' '}
          <a href={result.url}>{t('account.action.renewing-link')}</a>
        </Alert>
      );
    case 'setUpPasskey':
      return (
        <Alert variant="info">
          {t('account.action.setting-up-passkey')}{' '}
          <a href={result.url}>{t('account.action.renewing-link')}</a>
        </Alert>
      );
    case 'link':
      return (
        <Alert variant="info">
          {t('account.action.linking')} <a href={result.url}>{t('account.action.renewing-link')}</a>
        </Alert>
      );
    case 'ended':
      return (
        <Alert variant="success">
          {t('account.deletion.done')} <a href={result.url}>{t('account.action.renewing-link')}</a>
        </Alert>
      );
    case 'closed':
      return <Alert variant="warning">{t('account.action.closed')}</Alert>;
    case 'signInAgain':
      return (
        <Alert variant="warning">
          {t('account.action.sign-in-again')}{' '}
          <a href={result.url}>{t('account.action.sign-in-again-link')}</a>
        </Alert>
      );
    case 'signedOut':
      return <Alert variant="warning">{t('account.action.signed-out')}</Alert>;
    case 'refused':
      return isUndecided(result) ? (
        <Alert variant="warning">{t('account.action.undecided', { errorCode: result.code })}</Alert>
      ) : (
        <Alert variant="error">{t('account.action.refused', { errorCode: result.code })}</Alert>
      );
  }
}

/** A page's claim on the answers of one of its actions: its refusals alone, or every answer. */
interface Claim {
  readonly name: string;
  readonly every: boolean;
}

/** What the shell's resume read, for the pages under it. */
interface Resumed {
  readonly result: ActionResult | undefined;
  /** Say `claim`'s answers on the calling page, not in the shell, until the returned function runs. */
  readonly claim: (claim: Claim) => () => void;
}

const ResumedContext = createContext<Resumed>({
  result: undefined,
  claim: () => () => undefined,
});

/** Whether `claims` give `result` to a page: a refusal of a claimed action, or any answer of one claimed whole. */
function claimedBy(claims: readonly Claim[], result: ActionResult | undefined): boolean {
  if (result?.kind !== 'refused' && result?.kind !== 'done') return false;
  const { name } = result;
  if (name === undefined) return false;
  return claims.some((claim) => claim.name === name && (claim.every || result.kind === 'refused'));
}

/**
 * The refusal of the action `name` that the shell's resume read, for the
 * page whose form started it: the page says it where it says its own, and
 * the shell says nothing of it. `undefined` while there is none.
 */
export function useResumedRefusal(
  name: string
): Extract<ActionResult, { kind: 'refused' }> | undefined {
  const { result, claim } = useContext(ResumedContext);
  useEffect(() => claim({ name, every: false }), [claim, name]);
  return result?.kind === 'refused' && result.name === name ? result : undefined;
}

/**
 * Every answer of the action `name` that the shell's resume read, done or
 * refused, for the page whose control started it: the page says it, and the
 * shell says nothing of it. `undefined` while there is none.
 */
export function useResumedResult(
  name: string
): Extract<ActionResult, { kind: 'done' | 'refused' }> | undefined {
  const { result, claim } = useContext(ResumedContext);
  useEffect(() => claim({ name, every: true }), [claim, name]);
  return (result?.kind === 'refused' || result?.kind === 'done') && result.name === name
    ? result
    : undefined;
}

/**
 * The shell's half of the challenge: on a page the console's sign-in came
 * back to with `?resume=<id>`, it asks the server to repeat the kept action,
 * takes the id out of the address, and says how it went. A second challenge
 * is shown, not followed: the person chooses to sign in again. A renewal is
 * followed: the change is made, and the sign-in asks the person nothing. So is
 * the end of the account: the console has no session left to stay on.
 * After a renewal (`?renewed=<id>`) the change was made already: a result
 * that is gone says to check the page, never that the change was not made.
 * A refusal that the page under it claims ({@link useResumedRefusal}) is the
 * page's to say.
 */
export function ResumedAction({
  csrf,
  post = postAction,
  navigate = (url: string) => window.location.assign(url),
  children,
}: {
  readonly csrf: string;
  readonly post?: ActionPost;
  readonly navigate?: (url: string) => void;
  /** The page, which can read a refusal of its own action. */
  readonly children?: ReactNode;
}) {
  const { t } = useTranslator();
  const [state, setState] = useState<ActionState>({ kind: 'idle' });
  const [afterRenewal, setAfterRenewal] = useState(false);
  const [claims, setClaims] = useState<readonly Claim[]>([]);
  const started = useRef(false);

  const claim = useCallback((made: Claim) => {
    setClaims((all) => [...all, made]);
    return () =>
      setClaims((all) => {
        const at = all.indexOf(made);
        return at === -1 ? all : [...all.slice(0, at), ...all.slice(at + 1)];
      });
  }, []);
  const result = state.kind === 'finished' ? state.result : undefined;
  const resumed = useMemo(() => ({ result, claim }), [result, claim]);

  useEffect(() => {
    if (started.current) return;
    const url = new URL(window.location.href);
    const renewed = url.searchParams.get('renewed');
    const id = url.searchParams.get('resume') ?? renewed;
    if (id === null) return;
    started.current = true;
    url.searchParams.delete('resume');
    url.searchParams.delete('renewed');
    window.history.replaceState(
      window.history.state,
      '',
      `${url.pathname}${url.search}${url.hash}`
    );
    setState({ kind: 'running' });
    post({ csrf, returnTo: `${url.pathname}${url.search}`, action: 'resume', id })
      .then((result) => {
        setAfterRenewal(renewed !== null);
        setState({ kind: 'finished', result });
        if (leavesThePage(result) && result.kind !== 'signInAgain') navigate(result.url);
      })
      .catch(() => setState({ kind: 'finished', result: UNREACHABLE }));
  }, [csrf, post, navigate]);

  const claimed = claimedBy(claims, result);
  return (
    <ResumedContext.Provider value={resumed}>
      {state.kind === 'idle' || claimed ? null : (
        <div data-resumed-action="">
          {state.kind === 'running' ? (
            <Alert variant="info">{t('account.action.resuming')}</Alert>
          ) : state.result.kind === 'closed' && afterRenewal ? (
            // The change ran before the renewed sign-in: a result gone by then
            // (past its ten minutes, or kept by another instance) is no change
            // "not made", which would have the person make it again.
            <Alert variant="warning">{t('account.action.closed-after-renewal')}</Alert>
          ) : (
            <ActionOutcome result={state.result} />
          )}
        </div>
      )}
      {children}
    </ResumedContext.Provider>
  );
}
