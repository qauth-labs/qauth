import { Alert, Button, Heading, Link, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';

import type { ActionResult } from '../server/account-actions';
import {
  ApprovalPanel,
  type AwaitedApproval,
  useApprovalRound,
} from './approval-round';

/**
 * THE ACTIONS IN THE BROWSER (#684, ACC-02): a section that changes something
 * calls {@link useAccountAction}, which posts to the action route
 * (`POST /actions/account`, `server/account-actions.ts`). When the account
 * API asks for a recent sign-in, the page goes to the console's sign-in with
 * the `max_age` it asked for, and comes back with `?resume=<id>`: the shell's
 * {@link ResumedAction} then says what the action is, and asks the server to
 * repeat it, once, when the person confirms it.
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
 * An action whose answer is shown once (#1838: new recovery codes, an
 * authenticator app's key) is asked about on the page that shows it, never on
 * another: back from the sign-in on any other page, the server answers
 * `openPage`, and the shell goes to that page. When that page is the one it is
 * on but could not load, the shell links to it again and asks nothing.
 *
 * Adding a passkey (#686) answers `setUpPasskey`, and linking a wallet or an
 * account at another provider (#1507) `link`: the page follows the console's
 * sign-in that asks the realm for it at once, and comes back with
 * `?renewed=<id>`, as after a renewal.
 *
 * A change that needs the person's passkey for it alone (#1665) answers
 * `approve`: the page stays, shows where to approve it ({@link ActionApproval})
 * and asks again until it is answered (`approval-round.tsx`). To its caller the
 * action is running all the while, and its answer is the one that ends it.
 */

/** The action route. */
export const ACTIONS_URL = '/actions/account';

/** How the browser posts to the action route: `fetch` by default. */
export type ActionPost = (
  body: Record<string, unknown>
) => Promise<ActionResult>;

/** What the page reads when the console did not answer with an action's result. */
export const UNREACHABLE: Extract<ActionResult, { kind: 'refused' }> =
  Object.freeze({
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
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
      },
      body: JSON.stringify(body),
    });
  } catch {
    return UNREACHABLE;
  }
  if (response.status === 401) return { kind: 'signedOut' };
  const unreadable = {
    ...UNREACHABLE,
    status: response.ok ? 502 : response.status,
  };
  if (
    !/^application\/json(?:\s*;|$)/i.test(
      response.headers.get('content-type') ?? ''
    )
  ) {
    return unreadable;
  }
  try {
    const result = (await response.json()) as ActionResult | null;
    return typeof result === 'object' && result !== null && 'kind' in result
      ? result
      : unreadable;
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
 * at once: the console's sign-in, the page that shows a kept action's answer,
 * or, once the account is gone, the signed-out page.
 */
function leavesThePage(result: ActionResult): result is Extract<
  ActionResult,
  {
    kind:
      | 'signInAgain'
      | 'renewSignIn'
      | 'setUpPasskey'
      | 'link'
      | 'openPage'
      | 'ended';
  }
> {
  return (
    result.kind === 'signInAgain' ||
    result.kind === 'renewSignIn' ||
    result.kind === 'setUpPasskey' ||
    result.kind === 'link' ||
    result.kind === 'openPage' ||
    result.kind === 'ended'
  );
}

/** Where an action of the page stands. */
export type ActionState =
  | { readonly kind: 'idle' }
  | {
      readonly kind: 'running';
      /** The approval it waits for (#1665), which the page shows with {@link ActionApproval}. */
      readonly approval?: AwaitedApproval;
    }
  | { readonly kind: 'finished'; readonly result: ActionResult };

/**
 * Run the sections' actions from a page, and follow where the last one
 * stands. A fresh-authentication challenge sends the browser to the sign-in
 * it names: the person signs in again, and the shell finishes the action.
 */
export function useAccountAction(
  csrf: string,
  options: {
    readonly post?: ActionPost;
    readonly navigate?: (url: string) => void;
    /** How often it asks whether an approval is given, in milliseconds. */
    readonly askEveryMs?: number;
  } = {}
): {
  readonly state: ActionState;
  readonly run: (name: string, input?: unknown) => Promise<ActionResult>;
} {
  const [state, setState] = useState<ActionState>({ kind: 'idle' });
  const running = useRef(false);
  const post = options.post ?? postAction;
  const navigate =
    options.navigate ?? ((url: string) => window.location.assign(url));
  const waitForApproval = useApprovalRound(options.askEveryMs);
  const run = useCallback(
    async (name: string, input?: unknown) => {
      if (running.current) return { kind: 'closed' } as const;
      running.current = true;
      setState({ kind: 'running' });
      const ask = (body: Record<string, unknown>) =>
        post({ csrf, returnTo: currentPath(), ...body }).catch(
          () => UNREACHABLE
        );
      try {
        let result = await ask({
          action: 'run',
          name,
          ...(input === undefined ? {} : { input }),
        });
        if (result.kind === 'approve') {
          result = await waitForApproval(result, ask, (approval) =>
            setState({ kind: 'running', approval })
          );
        }
        setState({ kind: 'finished', result });
        if (leavesThePage(result)) navigate(result.url);
        return result;
      } finally {
        running.current = false;
      }
    },
    [csrf, post, navigate, waitForApproval]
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
    (UNDECIDED_CODES.has(result.code) ||
      (result.status >= 500 && result.code === 'unknown'))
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

/** What the action `name` does, for the person who is asked to confirm it. */
function whatItDoes(t: Translator['t'], name: string): string {
  switch (name) {
    case 'password.change':
      return t('account.action.confirm.what.password-change');
    case 'sessions.end':
      return t('account.action.confirm.what.sessions-end');
    case 'sessions.endOthers':
      return t('account.action.confirm.what.sessions-end-others');
    case 'sessions.endAll':
      return t('account.action.confirm.what.sessions-end-all');
    case 'passkeys.add':
      return t('account.action.confirm.what.passkey-add');
    case 'passkeys.rename':
      return t('account.action.confirm.what.passkey-rename');
    case 'passkeys.remove':
      return t('account.action.confirm.what.passkey-remove');
    case 'totp.enrol':
      return t('account.action.confirm.what.totp-enrol');
    case 'totp.confirm':
      return t('account.action.confirm.what.totp-confirm');
    case 'totp.remove':
      return t('account.action.confirm.what.totp-remove');
    case 'recoveryCodes.regenerate':
      return t('account.action.confirm.what.recovery-codes');
    case 'securityLog.report':
      return t('account.action.confirm.what.security-log-report');
    case 'addressChange.start':
      return t('account.action.confirm.what.address-start');
    case 'addressChange.confirm':
      return t('account.action.confirm.what.address-confirm');
    case 'profile.update':
      return t('account.action.confirm.what.profile');
    case 'connectedApps.remove':
      return t('account.action.confirm.what.connected-app-remove');
    case 'linkedAccounts.add':
      return t('account.action.confirm.what.linked-account-add');
    case 'linkedAccounts.remove':
      return t('account.action.confirm.what.linked-account-remove');
    case 'wallets.add':
      return t('account.action.confirm.what.wallet-add');
    case 'wallets.remove':
      return t('account.action.confirm.what.wallet-remove');
    case 'account.delete':
      return t('account.action.confirm.what.account-delete');
    default:
      return t('account.action.confirm.what.other');
  }
}

/**
 * The question a challenged change comes back to: what the change is, and that
 * whoever signed in may not be the one who started it. It takes the focus as it
 * appears, and nothing runs until the person presses its button.
 */
function ConfirmAction({
  asked,
  onConfirm,
  onCancel,
}: {
  readonly asked: Extract<ActionResult, { kind: 'confirm' }>;
  readonly onConfirm: () => void;
  readonly onCancel: () => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const region = useRef<HTMLElement>(null);
  useEffect(() => region.current?.focus(), []);
  return (
    <section
      ref={region}
      tabIndex={-1}
      aria-labelledby={`${id}-heading`}
      aria-describedby={`${id}-what ${id}-who`}
      data-confirm-action={asked.name}
      className="rounded-surface border-border flex flex-col gap-3 border p-4"
    >
      <Heading level={2} id={`${id}-heading`}>
        {t('account.action.confirm.heading')}
      </Heading>
      <div id={`${id}-what`} className="text-foreground font-medium">
        <p>{whatItDoes(t, asked.name)}</p>
        {asked.detail === undefined ? null : (
          <p className="wrap-anywhere">
            <bdi>{asked.detail}</bdi>
          </p>
        )}
      </div>
      <Text id={`${id}-who`}>{t('account.action.confirm.who')}</Text>
      <div className="flex flex-wrap gap-2">
        <Button type="button" onClick={onConfirm}>
          {t('account.action.confirm.yes')}
        </Button>
        <Button type="button" variant="outline" onClick={onCancel}>
          {t('account.action.confirm.no')}
        </Button>
      </div>
    </section>
  );
}

/**
 * What a page shows while its action waits for the person's passkey approval
 * (#1665), and nothing at any other time. A section whose action declares an
 * approval puts it where it says how the action went, in the dialog when it has one.
 */
export function ActionApproval({ state }: { readonly state: ActionState }) {
  const { t } = useTranslator();
  return state.kind === 'running' && state.approval !== undefined ? (
    <ApprovalPanel
      approval={state.approval}
      what={whatItDoes(t, state.approval.asked.name)}
    />
  ) : null;
}

/** What a refusal about an approval says (#1665), or `undefined` for any other code. */
function approvalRefusal(t: Translator['t'], code: string): ReactNode {
  switch (code) {
    case 'approval_declined':
      return t('account.action.approve.declined');
    case 'approval_expired':
      return t('account.action.approve.expired');
    case 'approval_used':
      return t('account.action.approve.used');
    case 'approval_required':
      return t('account.action.approve.required');
    case 'passkey_required':
      return (
        <p>
          {t('account.action.approve.passkey-required')}{' '}
          <Link href="/security/passkeys">
            {t('account.action.approve.passkey-required-link')}
          </Link>
        </p>
      );
    case 'account_not_verified':
      return t('account.action.approve.not-verified');
    default:
      return undefined;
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
          {t('account.action.linking')}{' '}
          <a href={result.url}>{t('account.action.renewing-link')}</a>
        </Alert>
      );
    case 'openPage':
      return (
        <Alert variant="info">
          {t('account.action.open-page')}{' '}
          <a href={result.url}>{t('account.action.renewing-link')}</a>
        </Alert>
      );
    case 'ended':
      return (
        <Alert variant="success">
          {t('account.deletion.done')}{' '}
          <a href={result.url}>{t('account.action.renewing-link')}</a>
        </Alert>
      );
    case 'closed':
      return <Alert variant="warning">{t('account.action.closed')}</Alert>;
    case 'cancelled':
      return <Alert variant="info">{t('account.action.cancelled')}</Alert>;
    case 'confirm':
      // The shell asks ({@link ConfirmAction}): only a resume is answered so.
      return null;
    case 'approve':
      // Not finished: {@link ActionApproval} shows it while it waits.
      return null;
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
        <Alert variant="warning">
          {t('account.action.undecided', { errorCode: result.code })}
        </Alert>
      ) : (
        <Alert variant="error">
          {approvalRefusal(t, result.code) ??
            t('account.action.refused', { errorCode: result.code })}
        </Alert>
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
function claimedBy(
  claims: readonly Claim[],
  result: ActionResult | undefined
): boolean {
  if (result?.kind !== 'refused' && result?.kind !== 'done') return false;
  const { name } = result;
  if (name === undefined) return false;
  return claims.some(
    (claim) => claim.name === name && (claim.every || result.kind === 'refused')
  );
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
  return result?.kind === 'refused' && result.name === name
    ? result
    : undefined;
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
  return (result?.kind === 'refused' || result?.kind === 'done') &&
    result.name === name
    ? result
    : undefined;
}

/** What the shell posts of a kept action: its resume, the person's word on it, or their no. */
type ResumeBody =
  | {
      readonly action: 'resume';
      readonly id: string;
      readonly confirmed?: true;
    }
  | { readonly action: 'cancel'; readonly id: string };

/**
 * The shell's half of the challenge: on a page the console's sign-in came
 * back to with `?resume=<id>`, it asks the server for the kept action and
 * takes the id out of the address. An action a challenge kept is asked about
 * first ({@link ConfirmAction}): it runs once the person confirms it, and the
 * shell says how it went. A second challenge
 * is shown, not followed: the person chooses to sign in again. A renewal is
 * followed: the change is made, and the sign-in asks the person nothing. So is
 * the end of the account: the console has no session left to stay on. A kept
 * action whose answer another page shows is led there, unasked; on that page,
 * it is asked about only while the page is there to show the answer.
 * After a renewal (`?renewed=<id>`) the change was made already: a result
 * that is gone says to check the page, never that the change was not made.
 * A refusal that the page under it claims ({@link useResumedRefusal}) is the
 * page's to say. A change that then needs the person's passkey (#1665) waits
 * here for its approval, and the answer that ends the wait is said as any other.
 */
export function ResumedAction({
  csrf,
  post = postAction,
  navigate = (url: string) => window.location.assign(url),
  askEveryMs,
  children,
}: {
  readonly csrf: string;
  readonly post?: ActionPost;
  readonly navigate?: (url: string) => void;
  /** How often it asks whether an approval is given, in milliseconds. */
  readonly askEveryMs?: number;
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

  const waitForApproval = useApprovalRound(askEveryMs);
  const send = useCallback(
    async (body: ResumeBody) => {
      setState({ kind: 'running' });
      const ask = (sent: ResumeBody) =>
        post({ csrf, returnTo: currentPath(), ...sent }).catch(
          () => UNREACHABLE
        );
      let answered = await ask(body);
      if (answered.kind === 'approve') {
        answered = await waitForApproval(answered, ask, (approval) =>
          setState({ kind: 'running', approval })
        );
      }
      setState({ kind: 'finished', result: answered });
      if (leavesThePage(answered) && answered.kind !== 'signInAgain')
        navigate(answered.url);
    },
    [csrf, post, navigate, waitForApproval]
  );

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
    setAfterRenewal(renewed !== null);
    void send({ action: 'resume', id });
  }, [send]);

  const claimed = claimedBy(claims, result);
  const confirmId = result?.kind === 'confirm' ? result.id : '';
  // The page that shows the action's answer is not under the shell: it could
  // not load, and nobody would see the answer.
  const unshownPage =
    result?.kind === 'confirm' &&
    !claims.some((made) => made.every && made.name === result.name)
      ? result.page
      : undefined;
  return (
    <ResumedContext.Provider value={resumed}>
      {state.kind === 'idle' || claimed ? null : (
        <div data-resumed-action="">
          {state.kind === 'running' && state.approval !== undefined ? (
            <ActionApproval state={state} />
          ) : state.kind === 'running' ? (
            <Alert variant="info">{t('account.action.resuming')}</Alert>
          ) : unshownPage !== undefined ? (
            <ActionOutcome result={{ kind: 'openPage', url: unshownPage }} />
          ) : state.result.kind === 'confirm' ? (
            <ConfirmAction
              asked={state.result}
              onConfirm={() =>
                void send({ action: 'resume', id: confirmId, confirmed: true })
              }
              onCancel={() => void send({ action: 'cancel', id: confirmId })}
            />
          ) : state.result.kind === 'closed' && afterRenewal ? (
            // The change ran before the renewed sign-in: a result gone by then
            // (past its ten minutes, or kept by another instance) is no change
            // "not made", which would have the person make it again.
            <Alert variant="warning">
              {t('account.action.closed-after-renewal')}
            </Alert>
          ) : (
            <ActionOutcome result={state.result} />
          )}
        </div>
      )}
      {children}
    </ResumedContext.Provider>
  );
}
