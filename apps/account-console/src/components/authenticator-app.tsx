import { Alert, Button, Heading, Input, Label, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { Dialog } from '@qauth-labs/ui/interactive';
import {
  type FormEvent,
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
} from 'react';
import { flushSync } from 'react-dom';

import type { ActionResult } from '../server/account-actions';
import {
  ActionOutcome,
  useAccountAction,
  useResumedResult,
} from './account-action';
import { afterFocusReturns } from './after-focus-returns';
import {
  type ConsoleAuthenticatorApp,
  TOTP_CONFIRM_ACTION,
  TOTP_DIGITS,
  TOTP_ENROL_ACTION,
  TOTP_REMOVE_ACTION,
  totpCodeOf,
  type TotpConfirmed,
  totpConfirmedOf,
  type TotpQrCode,
  type TotpSetUp,
  totpSetUpOf,
} from './authenticator-app-data';
import { canCopy, useCopy } from './clipboard';
import { RecoveryCodeSheet } from './recovery-code-sheet';
import { isReplaced, type RecoveryCodeSet } from './recovery-codes-data';
import { MethodPage, useHydrated } from './sign-in-methods';

/**
 * THE AUTHENTICATOR APP PAGE (#687, ACC-07; ADR-020 §3, ADR-017 Decision 8):
 * `/security/authenticator-app`, whether the account has an authenticator
 * app, and the ways to set one up and to remove it.
 *
 * - "Set up an authenticator app" needs JavaScript: it starts a set-up on the
 *   console's server, which answers a new secret. The page shows it as the
 *   realm's own set-up does (CER-05): a QR code to scan, the key as text for
 *   an app that cannot scan, and a field for the first code. Nothing is
 *   bound until that code is checked: a wrong one binds nothing and says so
 *   under the field. Cancel forgets the set-up, which lapses on its own.
 * - Once the code is checked, the app is added; the account's first factor
 *   beyond its password shows its first recovery codes, once
 *   (`recovery-code-sheet.tsx`).
 * - "Remove the authenticator app" opens an alert dialog that asks first. It
 *   keeps the focus inside while it is open and gives it back when it closes;
 *   once the app is removed, the focus moves to what the page says.
 * - Every change asks for a recent sign-in with the account's strongest
 *   factor, which the account API asks for itself. A start and a removal go
 *   to the sign-in and come back to finish (`components/account-action.tsx`).
 *   A first code is never kept for a sign-in: a confirmation whose sign-in
 *   grew too old is refused, and the page offers to start again.
 *
 * The secret, its QR code and the recovery codes live in the page's memory
 * alone, never in its address or its server-rendered HTML. Every change runs
 * on the console's server (`server/authenticator-app.ts`).
 */

/** What the page says after a change. */
export type AuthenticatorAppOutcome =
  | {
      readonly kind: 'added';
      /** The account's first recovery codes, which the confirmation answered once. */
      readonly recoveryCodes?: RecoveryCodeSet;
    }
  | { readonly kind: 'removed' }
  | { readonly kind: 'result'; readonly result: ActionResult };

/** What the checks' build shows by `?state=`, with nothing sent; nothing in any other build. */
export interface AuthenticatorAppView {
  readonly outcome?: AuthenticatorAppOutcome;
  /** A set-up open on the page. */
  readonly setUp?: TotpSetUp;
  /** Its first code refused (`invalid_code`). */
  readonly wrongCode?: boolean;
}

/** A refusal of one of the page's actions, in the page's words where it has them. */
function RefusalMessage({ result }: { readonly result: ActionResult }) {
  const { t } = useTranslator();
  if (result.kind === 'refused') {
    switch (result.code) {
      case 'conflict':
        return <Alert variant="error">{t('account.totp.conflict')}</Alert>;
      case 'second_factor_required':
        return (
          <Alert variant="error">
            {t('account.totp.second-factor-required')}
          </Alert>
        );
      case 'not_found':
        return result.name === TOTP_REMOVE_ACTION ? (
          <Alert variant="info">{t('account.totp.already-removed')}</Alert>
        ) : (
          <Alert variant="warning">{t('account.totp.set-up.lapsed')}</Alert>
        );
      case 'insufficient_user_authentication':
        return (
          <Alert variant="warning">
            {t('account.totp.set-up.sign-in-too-old')}
          </Alert>
        );
      default:
        break;
    }
  }
  return <ActionOutcome result={result} />;
}

/** What the page says after a change. */
function OutcomeMessage({
  outcome,
}: {
  readonly outcome: AuthenticatorAppOutcome;
}) {
  const { t } = useTranslator();
  switch (outcome.kind) {
    case 'added':
      return (
        <Alert variant="success">
          {t('account.totp.added')}
          {outcome.recoveryCodes === undefined ? null : (
            <> {t('account.totp.added.recovery-codes')}</>
          )}
        </Alert>
      );
    case 'removed':
      return <Alert variant="success">{t('account.totp.removed')}</Alert>;
    case 'result':
      return <RefusalMessage result={outcome.result} />;
  }
}

/**
 * The set-up's QR code, drawn inline: no image address (the console's policy
 * allows none from elsewhere), and the same on paper as on a dark page, dark
 * modules on white inside a quiet zone, as the realm's own set-up draws it.
 */
function QrCode({ qr }: { readonly qr: TotpQrCode }) {
  const { t } = useTranslator();
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox={`0 0 ${qr.size} ${qr.size}`}
      width={200}
      height={200}
      shapeRendering="crispEdges"
      role="img"
      aria-label={t('account.totp.set-up.qr')}
      className="rounded-control border-border border"
      data-qr-code=""
    >
      <rect width={qr.size} height={qr.size} fill="#ffffff" />
      <path d={qr.path} fill="#111111" />
    </svg>
  );
}

/**
 * An open set-up: the QR code, the key as text, and the first code, as the
 * realm's own set-up shows them (CER-05). A wrong code binds nothing and
 * says so under the field, with the same key; a set-up that lapsed, or whose
 * sign-in grew too old, is said with a way to start again.
 */
/**
 * Whether a first code's answer asks for a new set-up: the one open lapsed
 * (`404`), or the sign-in grew too old for it (`refusedOnChallenge`).
 */
function restartsOn(result: ActionResult): boolean {
  return (
    result.kind === 'refused' &&
    (result.code === 'not_found' ||
      result.code === 'insufficient_user_authentication')
  );
}

function SetUpPanel({
  setUp,
  csrf,
  wrongCode = false,
  onConfirmed,
  onCancel,
  onRestart,
}: {
  readonly setUp: TotpSetUp;
  readonly csrf: string;
  readonly wrongCode?: boolean;
  readonly onConfirmed: (confirmed: TotpConfirmed) => void;
  readonly onCancel: () => void;
  readonly onRestart: () => void;
}) {
  const { t } = useTranslator();
  const hydrated = useHydrated();
  const { copied, copy } = useCopy();
  const { state, run } = useAccountAction(csrf);
  const [invalid, setInvalid] = useState(false);
  const fieldRef = useRef<HTMLInputElement>(null);
  const restartRef = useRef<HTMLButtonElement>(null);
  /**
   * What takes the focus once the field is enabled again after an answer: the
   * field, emptied after a refused code (`code`) or as it is (`field`), or
   * Start again when only a new set-up helps (`restart`).
   */
  const focusAfter = useRef<'code' | 'field' | 'restart' | undefined>(
    undefined
  );
  const result = state.kind === 'finished' ? state.result : undefined;
  const pending = state.kind === 'running';

  useEffect(() => {
    const target = focusAfter.current;
    if (target === undefined || pending) return;
    focusAfter.current = undefined;
    if (target === 'restart') {
      restartRef.current?.focus();
      return;
    }
    const field = fieldRef.current;
    if (field === null) return;
    if (target === 'code') field.value = '';
    field.focus();
  });
  const refusedCode =
    result?.kind === 'refused' && result.code === 'invalid_code';
  const restart = result !== undefined && restartsOn(result);

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const field = new FormData(event.currentTarget).get('code');
    const code = totpCodeOf(field);
    if (code === undefined) {
      setInvalid(true);
      fieldRef.current?.focus();
      return;
    }
    setInvalid(false);
    void run(TOTP_CONFIRM_ACTION, { code }).then((answer) => {
      if (answer.kind === 'done') {
        const confirmed = totpConfirmedOf(answer.data);
        if (confirmed !== undefined) onConfirmed(confirmed);
        return;
      }
      focusAfter.current =
        answer.kind === 'refused' && answer.code === 'invalid_code'
          ? 'code'
          : restartsOn(answer)
            ? 'restart'
            : 'field';
    });
  };

  const fieldError = invalid
    ? t('account.totp.set-up.code-invalid', { digits: TOTP_DIGITS })
    : refusedCode || (wrongCode && result === undefined)
      ? t('account.totp.set-up.wrong-code')
      : undefined;
  return (
    <div className="flex flex-col gap-4" data-totp-set-up-panel="">
      {/* Where the focus goes when a set-up opens: the button that opened it is gone. */}
      <div tabIndex={-1} data-totp-set-up-start="" className="outline-none">
        <Text>{t('account.totp.set-up.steps')}</Text>
      </div>
      <ol className="marker:text-muted-foreground flex list-decimal flex-col gap-5 ps-5">
        {/* A list item keeps its number only as a list item: each lays out its parts inside. */}
        {setUp.qr === undefined ? null : (
          <li>
            <div className="flex flex-col gap-3">
              <Text>{t('account.totp.set-up.scan')}</Text>
              <QrCode qr={setUp.qr} />
            </div>
          </li>
        )}
        <li>
          <div className="flex flex-col gap-2">
            <Text>{t('account.totp.set-up.key-intro')}</Text>
            {/* Wrapped anywhere, as the realm's set-up page shows it: read whole on a phone. */}
            <code
              className="rounded-control border-border bg-muted text-foreground block border px-3 py-2 font-mono text-base tracking-wider wrap-anywhere select-all"
              data-totp-key=""
            >
              {setUp.secret}
            </code>
            {hydrated && canCopy() ? (
              <Button
                type="button"
                variant="outline"
                className="self-start"
                onClick={() => copy(setUp.secret)}
              >
                {copied
                  ? t('account.totp.set-up.copied')
                  : t('account.totp.set-up.copy')}
              </Button>
            ) : null}
            <span role="status" className="sr-only">
              {copied ? t('account.totp.set-up.copied') : ''}
            </span>
          </div>
        </li>
        <li>
          <form
            id="totp-confirm"
            onSubmit={onSubmit}
            noValidate
            className="flex flex-col gap-1.5"
            data-totp-confirm=""
          >
            <Label htmlFor="totp-code">{t('account.totp.set-up.code')}</Label>
            <Input
              ref={fieldRef}
              id="totp-code"
              name="code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              spellCheck={false}
              required
              disabled={pending}
              className="max-w-48 font-mono tracking-widest"
              aria-describedby={
                fieldError === undefined
                  ? 'totp-code-hint'
                  : 'totp-code-hint totp-code-error'
              }
              {...(fieldError === undefined ? {} : { 'aria-invalid': true })}
            />
            <Text id="totp-code-hint" size="sm" tone="muted">
              {t('account.totp.set-up.hint', { digits: TOTP_DIGITS })}
            </Text>
            {fieldError === undefined ? null : (
              <Text id="totp-code-error" size="sm" className="text-destructive">
                {fieldError}
              </Text>
            )}
            <div className="mt-2 flex flex-wrap gap-3">
              <Button type="submit" loading={pending}>
                {t('account.totp.set-up.verify')}
              </Button>
              <Button
                type="button"
                variant="outline"
                disabled={pending}
                onClick={onCancel}
              >
                {t('account.totp.set-up.cancel')}
              </Button>
            </div>
          </form>
        </li>
      </ol>
      {result === undefined || result.kind === 'done' || refusedCode ? null : (
        <div className="flex flex-col gap-3">
          <RefusalMessage result={result} />
          {restart ? (
            <div>
              <Button
                ref={restartRef}
                type="button"
                variant="outline"
                onClick={onRestart}
              >
                {t('account.totp.set-up.restart')}
              </Button>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}

/**
 * The alert dialog that removes the account's app once the person confirms:
 * the `totp.remove` action. A removal the account API asks a new sign-in for
 * leaves the page, and the shell's resume finishes it.
 */
function RemoveDialog({
  csrf,
  onClose,
  onRemoved,
}: {
  readonly csrf: string;
  readonly onClose: () => void;
  /** The app is gone from the account: removed now (`true`), or before (`false`). */
  readonly onRemoved: (now: boolean) => void;
}) {
  const { t } = useTranslator();
  const { state, run } = useAccountAction(csrf);
  const result = state.kind === 'finished' ? state.result : undefined;
  const pending = state.kind === 'running' || result?.kind === 'signInAgain';

  const confirm = () => {
    void run(TOTP_REMOVE_ACTION).then((answer) => {
      if (answer.kind === 'done') onRemoved(true);
      else if (answer.kind === 'refused' && answer.code === 'not_found')
        onRemoved(false);
    });
  };

  return (
    <Dialog
      variant="alertdialog"
      title={t('account.totp.remove.title')}
      dismissible={!pending}
      onClose={onClose}
      footer={
        <>
          <Button
            type="button"
            variant="outline"
            onClick={onClose}
            disabled={pending}
          >
            {t('account.totp.remove.cancel')}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={confirm}
            loading={pending}
          >
            {t('account.totp.remove.confirm')}
          </Button>
        </>
      }
    >
      <p>{t('account.totp.remove.body')}</p>
      {result === undefined || result.kind === 'done' ? null : (
        <RefusalMessage result={result} />
      )}
    </Dialog>
  );
}

/** The newest set-up started while the page is open, by the page or by the shell's resume. */
interface NewestSetUp {
  /** When it lapses, ten minutes after its start: the later one is the newer. */
  readonly expiresAt?: string;
  /** Its key, until the page forgets it. */
  readonly setUp: TotpSetUp | null;
}

/**
 * The page's body: what the account has, the set-up or the removal, and the
 * recovery codes a first set-up answered.
 */
function AuthenticatorApp({
  app,
  csrf,
  preview,
}: {
  readonly app: ConsoleAuthenticatorApp;
  readonly csrf: string;
  readonly preview?: AuthenticatorAppView;
}) {
  const { t } = useTranslator();
  const hydrated = useHydrated();
  const resumedStart = useResumedResult(TOTP_ENROL_ACTION);
  const resumedRemoval = useResumedResult(TOTP_REMOVE_ACTION);
  const start = useAccountAction(csrf);
  // `undefined` until the page itself changes it: then the resumed answer and the preview no longer count.
  const [enabledNow, setEnabledNow] = useState<boolean | undefined>(undefined);
  const [newest, setNewest] = useState<NewestSetUp | undefined>(undefined);
  const [outcomeNow, setOutcomeNow] = useState<
    AuthenticatorAppOutcome | undefined
  >(undefined);
  const [codesNow, setCodesNow] = useState<RecoveryCodeSet | null | undefined>(
    undefined
  );
  const [removing, setRemoving] = useState(false);
  const outcomeRef = useRef<HTMLDivElement>(null);
  const startRef = useRef<HTMLDivElement>(null);
  const setUpRef = useRef<HTMLElement>(null);
  const focusNext = useRef<'outcome' | 'start' | 'set-up' | undefined>(
    undefined
  );
  const setUpHeadingId = useId();
  const removeHeadingId = useId();
  const [readStart, setReadStart] = useState<typeof resumedStart>(undefined);

  if (resumedStart !== readStart) {
    setReadStart(resumedStart);
    const started =
      resumedStart?.kind === 'done'
        ? totpSetUpOf(resumedStart.data)
        : undefined;
    // The shell's resume and the page's own button can both start a set-up:
    // the older key adds no app, so the page shows the newer in its place.
    if (
      started !== undefined &&
      !isReplaced(started.expiresAt, newest?.expiresAt)
    ) {
      setNewest({ expiresAt: started.expiresAt, setUp: started });
      setOutcomeNow(undefined);
    }
  }
  const resumedOutcome: AuthenticatorAppOutcome | undefined =
    resumedRemoval?.kind === 'done'
      ? { kind: 'removed' }
      : resumedRemoval?.kind === 'refused'
        ? { kind: 'result', result: resumedRemoval }
        : resumedStart?.kind === 'refused'
          ? { kind: 'result', result: resumedStart }
          : undefined;
  const enabled =
    enabledNow ??
    (resumedRemoval?.kind === 'done' ||
    (resumedRemoval?.kind === 'refused' && resumedRemoval.code === 'not_found')
      ? false
      : app.enabled);
  const setUp =
    newest === undefined ? preview?.setUp : (newest.setUp ?? undefined);
  const outcome = outcomeNow ?? resumedOutcome ?? preview?.outcome;
  const codes =
    codesNow === undefined
      ? preview?.outcome?.kind === 'added'
        ? preview.outcome.recoveryCodes
        : undefined
      : (codesNow ?? undefined);

  useEffect(() => {
    const target = focusNext.current;
    if (target === undefined) return;
    focusNext.current = undefined;
    if (target === 'outcome') outcomeRef.current?.focus();
    else if (target === 'set-up')
      setUpRef.current
        ?.querySelector<HTMLElement>('[data-totp-set-up-start]')
        ?.focus();
    else startRef.current?.querySelector('button')?.focus();
  });

  /** The key goes; when it was started stays, so an older answer never shows after it. */
  const forgetSetUp = useCallback(
    () => setNewest((last) => ({ ...last, setUp: null })),
    []
  );
  const settingUp = setUp !== undefined;
  useEffect(() => {
    if (!settingUp) return;
    // The key is forgotten before the back-forward cache keeps the page.
    const forget = () => flushSync(forgetSetUp);
    window.addEventListener('pagehide', forget);
    return () => window.removeEventListener('pagehide', forget);
  }, [settingUp, forgetSetUp]);

  const startResult =
    start.state.kind === 'finished' ? start.state.result : undefined;
  const starting =
    start.state.kind === 'running' || startResult?.kind === 'signInAgain';
  const begin = () => {
    setOutcomeNow(undefined);
    void start.run(TOTP_ENROL_ACTION).then((answer) => {
      // The set-up's first line takes the focus, or the button again with
      // what the page says of a refusal.
      const opened =
        answer.kind === 'done' ? totpSetUpOf(answer.data) : undefined;
      focusNext.current = opened === undefined ? 'start' : 'set-up';
      if (opened === undefined) return;
      setNewest((last) =>
        isReplaced(opened.expiresAt, last?.expiresAt)
          ? last
          : { expiresAt: opened.expiresAt, setUp: opened }
      );
    });
  };

  return (
    <div className="flex flex-col gap-6" data-authenticator-app="">
      {outcome === undefined ? null : (
        <div
          ref={outcomeRef}
          tabIndex={-1}
          data-totp-outcome=""
          className="outline-none"
        >
          <OutcomeMessage outcome={outcome} />
        </div>
      )}
      {codes === undefined ? null : (
        <RecoveryCodeSheet
          set={codes}
          onDone={() => {
            // The sheet and its Done go: the focus moves to what the page says.
            focusNext.current = 'outcome';
            setCodesNow(null);
          }}
        />
      )}
      <Text data-totp-status={enabled ? 'on' : 'off'}>
        {enabled ? t('account.totp.status.on') : t('account.totp.status.off')}
      </Text>
      {enabled ? (
        <section
          aria-labelledby={removeHeadingId}
          className="flex flex-col gap-3"
          data-totp-remove=""
        >
          <Heading level={2} id={removeHeadingId}>
            {t('account.totp.remove.heading')}
          </Heading>
          <Text tone="muted">{t('account.totp.remove.lead')}</Text>
          <div>
            <Button
              type="button"
              variant="outline"
              onClick={() => setRemoving(true)}
            >
              {t('account.totp.remove.button')}
            </Button>
          </div>
        </section>
      ) : (
        <section
          ref={setUpRef}
          aria-labelledby={setUpHeadingId}
          className="flex flex-col gap-3"
          data-totp-set-up=""
        >
          <Heading level={2} id={setUpHeadingId}>
            {t('account.totp.set-up.heading')}
          </Heading>
          {setUp === undefined ? (
            <>
              <Text tone="muted">{t('account.totp.set-up.lead')}</Text>
              <noscript>
                <p>{t('account.totp.set-up.needs-script')}</p>
              </noscript>
              <div ref={startRef}>
                <Button
                  type="button"
                  disabled={!hydrated}
                  loading={starting}
                  onClick={begin}
                >
                  {t('account.totp.set-up.button')}
                </Button>
              </div>
              {startResult === undefined ||
              startResult.kind === 'done' ? null : (
                <RefusalMessage result={startResult} />
              )}
            </>
          ) : (
            <SetUpPanel
              key={setUp.secret}
              setUp={setUp}
              csrf={csrf}
              wrongCode={preview?.wrongCode === true && newest === undefined}
              onConfirmed={(confirmed) => {
                focusNext.current =
                  confirmed.recoveryCodes === undefined ? 'outcome' : undefined;
                forgetSetUp();
                setEnabledNow(true);
                setCodesNow(confirmed.recoveryCodes ?? null);
                setOutcomeNow({
                  kind: 'added',
                  ...(confirmed.recoveryCodes === undefined
                    ? {}
                    : { recoveryCodes: confirmed.recoveryCodes }),
                });
              }}
              onCancel={() => {
                focusNext.current = 'start';
                forgetSetUp();
              }}
              onRestart={() => {
                // Set up takes the focus while the new set-up is on its way.
                focusNext.current = 'start';
                forgetSetUp();
                begin();
              }}
            />
          )}
        </section>
      )}
      {removing ? (
        <RemoveDialog
          csrf={csrf}
          onClose={() => setRemoving(false)}
          onRemoved={(now) => {
            // Closed first, so the focus returns to Remove before the button
            // leaves the page; then it moves to what the page says.
            flushSync(() => setRemoving(false));
            afterFocusReturns(() => {
              focusNext.current = 'outcome';
              setEnabledNow(false);
              // A removed app takes the codes that came with it, if they are
              // still shown: the realm deletes those of a credential still new.
              setCodesNow(null);
              setOutcomeNow(
                now
                  ? { kind: 'removed' }
                  : {
                      kind: 'result',
                      result: {
                        kind: 'refused',
                        status: 404,
                        code: 'not_found',
                        name: TOTP_REMOVE_ACTION,
                      },
                    }
              );
            });
          }}
        />
      ) : null}
    </div>
  );
}

/**
 * The authenticator app page, `/security/authenticator-app`: its heading, its
 * line and the way back (`MethodPage`), and its body. `preview` shows a state
 * with nothing sent, for the checks' build alone.
 */
export function AuthenticatorAppPage({
  app,
  csrf,
  preview,
}: {
  readonly app: ConsoleAuthenticatorApp;
  readonly csrf: string;
  /** A state the checks' build shows by `?state=`; nothing in any other. */
  readonly preview?: AuthenticatorAppView;
}) {
  return (
    <MethodPage method="authenticator-app">
      <AuthenticatorApp
        app={app}
        csrf={csrf}
        {...(preview === undefined ? {} : { preview })}
      />
    </MethodPage>
  );
}
