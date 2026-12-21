import { Alert } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { useCallback, useEffect, useRef, useState } from 'react';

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
        if (result.kind === 'signInAgain' || result.kind === 'renewSignIn') navigate(result.url);
        return result;
      } finally {
        running.current = false;
      }
    },
    [csrf, post, navigate]
  );
  return { state, run };
}

/** What a page says once `name` is done: the action's own words where it has them. */
function doneMessage(t: Translator['t'], name: string): string {
  switch (name) {
    case 'password.change':
      return t('account.action.done.password-change');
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
      return (
        <Alert variant="error">{t('account.action.refused', { errorCode: result.code })}</Alert>
      );
  }
}

/**
 * The shell's half of the challenge: on a page the console's sign-in came
 * back to with `?resume=<id>`, it asks the server to repeat the kept action,
 * takes the id out of the address, and says how it went. A second challenge
 * is shown, not followed: the person chooses to sign in again. A renewal is
 * followed: the change is made, and the sign-in asks the person nothing.
 * After a renewal (`?renewed=<id>`) the change was made already: a result
 * that is gone says to check the page, never that the change was not made.
 */
export function ResumedAction({
  csrf,
  post = postAction,
  navigate = (url: string) => window.location.assign(url),
}: {
  readonly csrf: string;
  readonly post?: ActionPost;
  readonly navigate?: (url: string) => void;
}) {
  const { t } = useTranslator();
  const [state, setState] = useState<ActionState>({ kind: 'idle' });
  const [afterRenewal, setAfterRenewal] = useState(false);
  const started = useRef(false);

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
        if (result.kind === 'renewSignIn') navigate(result.url);
      })
      .catch(() => setState({ kind: 'finished', result: UNREACHABLE }));
  }, [csrf, post, navigate]);

  if (state.kind === 'idle') return null;
  return (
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
  );
}
