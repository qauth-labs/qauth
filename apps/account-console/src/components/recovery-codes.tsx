import {
  Alert,
  Button,
  Heading,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { Dialog } from '@qauth-labs/ui/interactive';
import { useEffect, useId, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import type { ActionResult } from '../server/account-actions';
import {
  ActionOutcome,
  useAccountAction,
  useResumedResult,
} from './account-action';
import { afterFocusReturns } from './after-focus-returns';
import { RecoveryCodeSheet } from './recovery-code-sheet';
import {
  type ConsoleRecoveryCodes,
  isReplaced,
  RECOVERY_CODE_COUNT,
  RECOVERY_CODES_REGENERATE_ACTION,
  type RecoveryCodeSet,
  recoveryCodeSetOf,
} from './recovery-codes-data';
import { METHOD_PATHS, MethodPage, useHydrated } from './sign-in-methods';

/**
 * THE RECOVERY CODES PAGE (#687, ACC-07; ADR-020 §3, ADR-017 Decision 8):
 * `/security/recovery-codes`, how many recovery codes the account has left,
 * and a new set.
 *
 * - The page shows how many unused codes are left and when the set was made:
 *   never the codes, which the account API shows once and keeps only hashed.
 *   Few left, or none, is said with the way to a new set.
 * - An account with no passkey and no authenticator app has no codes: a code
 *   signs in in place of one. The page says the first set comes with the
 *   first of them, and links to both.
 * - "Make new codes" opens an alert dialog that says the old set stops at
 *   once. The account API asks for a recent sign-in with the account's
 *   strongest factor first (a recovery code does not count): the page goes
 *   to the sign-in and comes back to finish (`components/account-action.tsx`).
 *   The new set is shown once (`recovery-code-sheet.tsx`), and the count is
 *   the new set's.
 *
 * Every change runs on the console's server (`server/recovery-codes.ts`).
 */

/** Few enough codes left that the page suggests a new set. */
const FEW_LEFT = 3;

/** What the checks' build shows by `?state=`, with nothing sent; nothing in any other build. */
export interface RecoveryCodesView {
  /** A new set, shown once. */
  readonly regenerated?: RecoveryCodeSet;
}

/** A refusal of the regeneration, in the page's words where it has them. */
function RefusalMessage({ result }: { readonly result: ActionResult }) {
  const { t } = useTranslator();
  if (result.kind === 'refused' && result.code === 'conflict') {
    return (
      <Alert variant="error">{t('account.recovery-codes.conflict')}</Alert>
    );
  }
  return <ActionOutcome result={result} />;
}

/**
 * The alert dialog that makes a new set once the person confirms: the
 * `recoveryCodes.regenerate` action. A regeneration the account API asks a
 * new sign-in for leaves the page, and the shell's resume finishes it.
 */
function RegenerateDialog({
  csrf,
  onClose,
  onRegenerated,
}: {
  readonly csrf: string;
  readonly onClose: () => void;
  readonly onRegenerated: (set: RecoveryCodeSet) => void;
}) {
  const { t } = useTranslator();
  const { state, run } = useAccountAction(csrf);
  const result = state.kind === 'finished' ? state.result : undefined;
  const pending = state.kind === 'running' || result?.kind === 'signInAgain';

  const confirm = () => {
    void run(RECOVERY_CODES_REGENERATE_ACTION).then((answer) => {
      if (answer.kind !== 'done') return;
      const set = recoveryCodeSetOf(answer.data);
      if (set !== undefined) onRegenerated(set);
    });
  };

  return (
    <Dialog
      variant="alertdialog"
      title={t('account.recovery-codes.regenerate.title')}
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
            {t('account.recovery-codes.regenerate.cancel')}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={confirm}
            loading={pending}
          >
            {t('account.recovery-codes.regenerate.confirm')}
          </Button>
        </>
      }
    >
      <p>{t('account.recovery-codes.regenerate.body')}</p>
      {result === undefined || result.kind === 'done' ? null : (
        <RefusalMessage result={result} />
      )}
    </Dialog>
  );
}

/** When the set was made: a date, in the reader's own zone once the page runs, in UTC on the server. */
function IssuedAt({ at }: { readonly at: string }) {
  const { formatDate } = useTranslator();
  const hydrated = useHydrated();
  return (
    <time dateTime={at}>
      {formatDate(new Date(at), {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        ...(hydrated ? {} : { timeZone: 'UTC' }),
      })}
    </time>
  );
}

/** The newest set made while the page is open, by the page or by the shell's resume. */
interface NewestSet {
  readonly issuedAt: string;
  /** Its codes, until the person says they saved them. */
  readonly set: RecoveryCodeSet | null;
  /** How many sets the page showed: the key of the sheet that shows this one. */
  readonly sheet: number;
}

/** What the page shows once `set` is answered: `set`, or `last` when that one replaced it. */
function newestSet(
  last: NewestSet | undefined,
  set: RecoveryCodeSet
): NewestSet | undefined {
  return isReplaced(set.issuedAt, last?.issuedAt)
    ? last
    : { issuedAt: set.issuedAt, set, sheet: (last?.sheet ?? 0) + 1 };
}

/** The page's body: how many codes are left, a new set, and the set shown once. */
function RecoveryCodes({
  codes,
  csrf,
  preview,
}: {
  readonly codes: ConsoleRecoveryCodes;
  readonly csrf: string;
  readonly preview?: RecoveryCodesView;
}) {
  const { t } = useTranslator();
  const resumed = useResumedResult(RECOVERY_CODES_REGENERATE_ACTION);
  // `undefined` until a set is made: then the preview no longer counts.
  const [newest, setNewest] = useState<NewestSet | undefined>(undefined);
  const [confirming, setConfirming] = useState(false);
  const savedRef = useRef<HTMLDivElement>(null);
  const focusSaved = useRef(false);
  const headingId = useId();
  const [readResume, setReadResume] = useState<typeof resumed>(undefined);

  if (resumed !== readResume) {
    setReadResume(resumed);
    const made =
      resumed?.kind === 'done' ? recoveryCodeSetOf(resumed.data) : undefined;
    // The shell's resume and the page's own button can both make a set: the
    // older one stopped working, so the page shows the newer in its place.
    if (made !== undefined) setNewest((last) => newestSet(last, made));
  }

  const set =
    newest === undefined ? preview?.regenerated : (newest.set ?? undefined);
  const savedNow = newest?.set === null;
  // A new set made here or on the resume: the account holds its ten codes now.
  const newestAt = newest?.issuedAt ?? preview?.regenerated?.issuedAt;
  const remaining =
    newestAt === undefined ? codes.remaining : RECOVERY_CODE_COUNT;
  const issuedAt = newestAt ?? codes.issuedAt;

  useEffect(() => {
    if (savedNow && focusSaved.current) {
      focusSaved.current = false;
      savedRef.current?.focus();
    }
  }, [savedNow]);

  if (!codes.secondFactor) {
    return (
      <div className="flex flex-col gap-4" data-recovery-codes="none">
        <Text>{t('account.recovery-codes.none')}</Text>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          <Link href={METHOD_PATHS.passkeys}>
            {t('account.security.passkeys.add')}
          </Link>
          <Link href={METHOD_PATHS['authenticator-app']}>
            {t('account.security.totp.set-up')}
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6" data-recovery-codes="">
      {resumed?.kind === 'refused' && newest === undefined ? (
        <RefusalMessage result={resumed} />
      ) : null}
      {savedNow ? (
        <div
          ref={savedRef}
          tabIndex={-1}
          data-recovery-codes-saved=""
          className="outline-none"
        >
          <Alert variant="success">{t('account.recovery-codes.saved')}</Alert>
        </div>
      ) : null}
      {set === undefined ? null : (
        <RecoveryCodeSheet
          // Each set is a sheet of its own: its box unticked, its heading focused.
          key={newest?.sheet ?? 0}
          set={set}
          onDone={() => {
            focusSaved.current = true;
            setNewest((last) => ({
              issuedAt: last?.issuedAt ?? set.issuedAt,
              set: null,
              sheet: last?.sheet ?? 0,
            }));
          }}
        />
      )}
      <section
        aria-labelledby={headingId}
        className="flex flex-col gap-3"
        data-recovery-status=""
      >
        <Heading level={2} id={headingId}>
          {t('account.recovery-codes.status.heading')}
        </Heading>
        <KeyValueList
          items={[
            {
              key: 'remaining',
              label: t('account.recovery-codes.remaining'),
              value: t('account.security.recovery-codes.status', {
                count: remaining,
              }),
            },
            ...(issuedAt === null
              ? []
              : [
                  {
                    key: 'issued',
                    label: t('account.recovery-codes.issued'),
                    value: <IssuedAt at={issuedAt} />,
                  },
                ]),
          ]}
        />
        {set === undefined && remaining === 0 ? (
          <Alert variant="warning">{t('account.recovery-codes.used-up')}</Alert>
        ) : set === undefined && remaining <= FEW_LEFT ? (
          <Alert variant="warning">
            {t('account.recovery-codes.few-left', { count: remaining })}
          </Alert>
        ) : null}
      </section>
      <section
        aria-labelledby={`${headingId}-new`}
        className="flex flex-col gap-3"
        data-regenerate=""
      >
        <Heading level={2} id={`${headingId}-new`}>
          {t('account.recovery-codes.regenerate.heading')}
        </Heading>
        <Text tone="muted">{t('account.recovery-codes.regenerate.lead')}</Text>
        <div>
          <Button
            type="button"
            variant="outline"
            onClick={() => setConfirming(true)}
          >
            {t('account.recovery-codes.regenerate.button')}
          </Button>
        </div>
      </section>
      {confirming ? (
        <RegenerateDialog
          csrf={csrf}
          onClose={() => setConfirming(false)}
          onRegenerated={(made) => {
            // The dialog closes first and gives the focus back to its button;
            // then the sheet's heading takes it.
            flushSync(() => setConfirming(false));
            afterFocusReturns(() => setNewest((last) => newestSet(last, made)));
          }}
        />
      ) : null}
    </div>
  );
}

/**
 * The recovery codes page, `/security/recovery-codes`: its heading, its line
 * and the way back (`MethodPage`), and its body. `preview` shows a state with
 * nothing sent, for the checks' build alone.
 */
export function RecoveryCodesPage({
  codes,
  csrf,
  preview,
}: {
  readonly codes: ConsoleRecoveryCodes;
  readonly csrf: string;
  /** A state the checks' build shows by `?state=`; nothing in any other. */
  readonly preview?: RecoveryCodesView;
}) {
  return (
    <MethodPage method="recovery-codes">
      <RecoveryCodes
        codes={codes}
        csrf={csrf}
        {...(preview === undefined ? {} : { preview })}
      />
    </MethodPage>
  );
}
