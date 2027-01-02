import {
  Alert,
  Button,
  Heading,
  Input,
  KeyValueList,
  Label,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { Dialog } from '@qauth-labs/ui/interactive';
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import type { ActionResult } from '../server/account-actions';
import {
  ActionOutcome,
  isUndecided,
  useAccountAction,
  useResumedRefusal,
} from './account-action';
import {
  ACCOUNT_DELETE_ACTION,
  type AccountDeletion,
  DELETION_CONFIRMATION,
  isTypedConfirmation,
} from './account-deletion-data';
import { afterFocusReturns } from './after-focus-returns';
import { useHydrated } from './sign-in-methods';

/**
 * THE ACCOUNT DELETION PAGE (#692, ACC-12; ADR-020 §3, ADR-018 §3):
 * `/security/delete-account`, which the sign-in and security section links to.
 *
 * - It says first what goes with the account: its sessions, its connected
 *   apps, its ways of signing in, for a developer the apps and API keys it
 *   owns, and its agents where it has any; and what stays.
 * - Then two steps, both the page's script: the person types a word, in the
 *   page's language, and confirms in an alert dialog, which keeps the focus
 *   inside while it is open, cannot be closed while the deletion is on its
 *   way, and gives the focus back to its button when it closes.
 * - The account API asks for a recent sign-in itself: the browser then goes to
 *   the sign-in and comes back, and the confirmed deletion runs without being
 *   asked for again (`components/account-action.tsx`), which the dialog says.
 * - Once it is done, the console's session is gone with the account and the
 *   browser goes to the signed-out page, which says so.
 * - An account its person cannot delete, because the realm keeps deletion for
 *   an admin or because only an admin deletes this one, shows no form but how
 *   to have it deleted. So does one with an active agent (#1715), which says
 *   how many there are and that each is deactivated first.
 */

/** What the checks' build shows by `?state=`, with nothing sent; nothing in any other build. */
export interface AccountDeletionView {
  /** The dialog is open. */
  readonly confirming?: boolean;
  /** The word typed is not the one asked for. */
  readonly mistyped?: boolean;
  /** What the deletion was answered. */
  readonly answer?: ActionResult;
}

/** Whether a refusal says that only an admin deletes this account. */
const onlyAnAdmin = (answer: ActionResult | undefined): boolean =>
  answer?.kind === 'refused' &&
  (answer.code === 'disabled_by_realm' || answer.code === 'conflict');

/** Whether a refusal says that an agent of the account is active (#1715). */
const agentsAreActive = (answer: ActionResult | undefined): boolean =>
  answer?.kind === 'refused' && answer.code === 'active_agents';

/** What goes with the account, by kind, and what stays. */
function WhatGoes({ deletion }: { readonly deletion: AccountDeletion }) {
  const { t } = useTranslator();
  const headingId = useId();
  const { sessions, consents, credentials, clients, apiKeys, agents } =
    deletion;
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-deletion-preview=""
    >
      <Heading level={2} id={headingId}>
        {t('account.deletion.goes.heading')}
      </Heading>
      <KeyValueList
        items={[
          {
            key: 'account',
            label: t('account.deletion.goes.account'),
            value: t('account.deletion.goes.account.value'),
          },
          {
            key: 'sessions',
            label: t('account.deletion.goes.sessions'),
            value: t('account.deletion.goes.sessions.value', {
              count: sessions,
            }),
          },
          {
            key: 'consents',
            label: t('account.deletion.goes.consents'),
            value: t('account.deletion.goes.consents.value', {
              count: consents,
            }),
          },
          {
            key: 'credentials',
            label: t('account.deletion.goes.credentials'),
            value: t('account.deletion.goes.credentials.value', {
              count: credentials,
            }),
          },
          // A developer's alone: most people own neither.
          ...(clients > 0 || apiKeys > 0
            ? [
                {
                  key: 'clients',
                  label: t('account.deletion.goes.clients'),
                  value: t('account.deletion.goes.clients.value', {
                    count: clients,
                  }),
                },
                {
                  key: 'api-keys',
                  label: t('account.deletion.goes.api-keys'),
                  value: t('account.deletion.goes.api-keys.value', {
                    count: apiKeys,
                  }),
                },
              ]
            : []),
          ...(agents > 0
            ? [
                {
                  key: 'agents',
                  label: t('account.deletion.goes.agents'),
                  value: t('account.deletion.goes.agents.value', {
                    count: agents,
                  }),
                },
              ]
            : []),
        ]}
      />
      <Text>{t('account.deletion.stays')}</Text>
      <Text>{t('account.deletion.mail')}</Text>
    </section>
  );
}

/** What the page says of a deletion that did not go through, or may not have. */
function DeletionAnswer({ answer }: { readonly answer: ActionResult }) {
  const { t } = useTranslator();
  if (answer.kind !== 'refused') return <ActionOutcome result={answer} />;
  return isUndecided(answer) ? (
    <Alert variant="warning">
      {t('account.deletion.undecided', { errorCode: answer.code })}
    </Alert>
  ) : (
    <Alert variant="error">
      {t('account.deletion.refused', { errorCode: answer.code })}
    </Alert>
  );
}

/** The alert dialog that asks once more before the account goes. */
function DeleteDialog({
  pending,
  onConfirm,
  onClose,
}: {
  readonly pending: boolean;
  readonly onConfirm: () => void;
  readonly onClose: () => void;
}) {
  const { t } = useTranslator();
  return (
    <Dialog
      variant="alertdialog"
      title={t('account.deletion.dialog.title')}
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
            {t('account.deletion.dialog.cancel')}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={onConfirm}
            loading={pending}
          >
            {t('account.deletion.dialog.confirm')}
          </Button>
        </>
      }
    >
      <p>{t('account.deletion.dialog.body')}</p>
      <p>{t('account.deletion.dialog.sign-in')}</p>
    </Dialog>
  );
}

/**
 * The typed confirmation and its dialog: the `account.delete` action. A
 * deletion that ended the account leaves the page, and so does one that waits
 * for a new sign-in; any other answer closes the dialog and is the page's to say.
 */
function DeleteForm({
  csrf,
  preview,
  onAnswer,
}: {
  readonly csrf: string;
  readonly preview?: AccountDeletionView;
  readonly onAnswer: (answer: ActionResult | undefined) => void;
}) {
  const { t, locale } = useTranslator();
  const hydrated = useHydrated();
  const { state, run } = useAccountAction(csrf);
  const [mistyped, setMistyped] = useState(preview?.mistyped === true);
  const [asking, setAsking] = useState(preview?.confirming === true);
  const fieldRef = useRef<HTMLInputElement>(null);
  const headingId = useId();
  const word = t('account.deletion.form.word');
  const result = state.kind === 'finished' ? state.result : undefined;
  // Following a sign-in, or gone with the account: the page is leaving, and nothing more is pressed.
  const leaving = result?.kind === 'signInAgain' || result?.kind === 'ended';
  const pending = state.kind === 'running' || leaving;

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (
      !isTypedConfirmation(
        new FormData(event.currentTarget).get('word'),
        word,
        locale
      )
    ) {
      setMistyped(true);
      fieldRef.current?.focus();
      return;
    }
    setMistyped(false);
    setAsking(true);
  };

  const confirm = () => {
    onAnswer(undefined);
    void run(ACCOUNT_DELETE_ACTION, {
      confirmation: DELETION_CONFIRMATION,
    }).then((answer) => {
      if (answer.kind === 'signInAgain' || answer.kind === 'ended') return;
      // Closed first, so the focus returns to the button; then it moves to what the page says.
      flushSync(() => setAsking(false));
      afterFocusReturns(() => onAnswer(answer));
    });
  };

  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-deletion-form=""
    >
      <Heading level={2} id={headingId}>
        {t('account.deletion.form.heading')}
      </Heading>
      <noscript>
        <p>{t('account.deletion.form.needs-script')}</p>
      </noscript>
      {/* Handled by script alone: without it the form posts to the action route, which takes JSON only. */}
      <form
        method="post"
        action="/actions/account"
        onSubmit={onSubmit}
        noValidate
        className="flex flex-col gap-1.5"
      >
        <Label htmlFor="deletion-word">
          {t('account.deletion.form.label', { word })}
        </Label>
        <Input
          ref={fieldRef}
          id="deletion-word"
          name="word"
          type="text"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          required
          maxLength={64}
          readOnly={pending}
          {...(mistyped
            ? {
                'aria-invalid': true,
                'aria-describedby': 'deletion-word-error',
              }
            : {})}
        />
        {mistyped ? (
          <Text id="deletion-word-error" size="sm" className="text-destructive">
            {t('account.deletion.form.mistyped', { word })}
          </Text>
        ) : null}
        <div className="mt-2">
          <Button type="submit" variant="destructive" disabled={!hydrated}>
            {t('account.deletion.form.submit')}
          </Button>
        </div>
      </form>
      {asking && hydrated ? (
        <DeleteDialog
          pending={pending}
          onConfirm={confirm}
          onClose={() => setAsking(false)}
        />
      ) : null}
    </section>
  );
}

/**
 * The page: its way back, its heading, and what goes with the account, the
 * typed confirmation and its dialog; or how to have an account deleted that
 * only an admin deletes, or that has an active agent. `preview` shows a state with nothing sent, for the
 * checks' build alone.
 */
export function AccountDeletionPage({
  deletion,
  csrf,
  preview,
}: {
  readonly deletion: AccountDeletion;
  readonly csrf: string;
  /** A state the checks' build shows by `?state=`; nothing in any other. */
  readonly preview?: AccountDeletionView;
}) {
  const { t } = useTranslator();
  const resumed = useResumedRefusal(ACCOUNT_DELETE_ACTION);
  // `undefined` until the page's own dialog was confirmed: then a resumed answer no longer counts.
  const [own, setOwn] = useState<
    { readonly answer: ActionResult | undefined } | undefined
  >(undefined);
  const answerRef = useRef<HTMLDivElement>(null);
  const said = own === undefined ? resumed : own.answer;
  const answer = said ?? (own === undefined ? preview?.answer : undefined);
  // An agent made active since the page was read is not in its count.
  const heldByAgents =
    agentsAreActive(answer) || (!deletion.allowed && deletion.activeAgents > 0);
  const blocked = !deletion.allowed || onlyAnAdmin(answer) || heldByAgents;

  // What the page says of an answer takes the focus: the dialog it was confirmed in is gone.
  useEffect(() => {
    if (said !== undefined) answerRef.current?.focus();
  }, [said]);

  return (
    <div
      className="flex flex-col gap-6"
      data-account-deletion={blocked ? 'blocked' : 'open'}
    >
      <div className="flex flex-col gap-4">
        <Link href="/security" className="self-start text-sm">
          {t('account.security.back')}
        </Link>
        <Heading level={1}>{t('account.deletion.title')}</Heading>
        {blocked ? null : <Text>{t('account.deletion.intro')}</Text>}
      </div>
      {blocked ? (
        <div
          ref={answerRef}
          tabIndex={-1}
          data-deletion-blocked=""
          className="outline-none"
        >
          <Alert variant="info">
            {heldByAgents
              ? t('account.deletion.agents-active')
              : t('account.deletion.blocked')}
          </Alert>
        </div>
      ) : (
        <>
          {answer === undefined ? null : (
            <div
              ref={answerRef}
              tabIndex={-1}
              data-deletion-answer=""
              className="outline-none"
            >
              <DeletionAnswer answer={answer} />
            </div>
          )}
          <WhatGoes deletion={deletion} />
          <DeleteForm
            csrf={csrf}
            {...(preview === undefined ? {} : { preview })}
            onAnswer={(next) => setOwn({ answer: next })}
          />
        </>
      )}
    </div>
  );
}
