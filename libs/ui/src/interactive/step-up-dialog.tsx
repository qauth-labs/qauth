import { type ReactNode, useId, useState } from 'react';

import { useTranslator } from '../i18n/context';
import { safeHref } from '../lib/href';
import { cn } from '../lib/utils';
import { Alert } from '../primitives/alert';
import { Button } from '../primitives/button';
import { Label } from '../primitives/label';
import { Link } from '../primitives/link';
import { Text } from '../primitives/text';
import { Dialog } from './dialog';

/** The most characters of a note to the approver: the admin console's step-up takes 500. */
export const STEP_UP_NOTE_MAX_LENGTH = 500;

/** The admin permission a security operation needs (ADR-019 Decision 7). */
const SECURITY_SCOPE = 'qauth:admin:security';

/** What the admin API's preview says an operation's approval needs (#589). */
export interface StepUpApproval {
  /** Whether a second admin's approval is recommended or mandatory; `null` when it needs none. */
  readonly twoAdmin: 'recommended' | 'mandatory' | null;
  /** How many other admins could approve it now; `0` is the cue for the single-admin warning. */
  readonly eligibleApprovers: number | null;
}

/**
 * Where the step-up stands. The page runs it (the admin console's step-up function, #677) and
 * hands the dialog each state: the dialog only shows it.
 */
export type StepUpState =
  /** Not started: the admin may write a note, then continue. */
  | { readonly kind: 'ready' }
  /** The approval is being filed. */
  | { readonly kind: 'pending' }
  /** The approval is filed and waits for its approvers, on the realm's approval page. */
  | { readonly kind: 'waiting'; readonly approvalUrl: string }
  /**
   * The operation did not run: refused, its approval declined or expired, or an error. With
   * `mayHaveRun`, no answer says whether it did, and the dialog does not say that it did not.
   */
  | {
      readonly kind: 'failed';
      readonly message: string;
      readonly traceId?: string;
      readonly mayHaveRun?: boolean;
    }
  /** The admin's sign-in is too old for a security operation: a fresh one asks for the passkey. */
  | { readonly kind: 'signInAgain'; readonly url: string };

export interface StepUpDialogProps {
  /** What the preview says the approval needs. */
  approval: StepUpApproval;
  state: StepUpState;
  /** Start the step-up, with the admin's note to the approvers, if they wrote one. */
  onStart: (note: string | undefined) => void;
  /** Close the dialog: Cancel, Close, or Escape while nothing runs. */
  onClose: () => void;
  /** The dialog's title; "Approve this change" by default. */
  title?: string;
  /** What the operation does, such as a summary of the change, above the note. */
  children?: ReactNode;
}

/**
 * The step-up of a security operation (ADR-020 §5, criterion 1; ADR-019 Decision 7; #678): it
 * says that the operation needs `qauth:admin:security`, a fresh passkey and an approval, whether a
 * second admin's approval is recommended or mandatory, and takes an optional note the approvers see
 * as a quote. Continue starts the step-up flow of the admin console (`onStart`); while the approval
 * waits, it links to the approval page and says whom it waits for: "Waiting for a second admin"
 * when the preview makes a second admin mandatory. The dialog decides nothing: the page hands it
 * the preview and the flow's state.
 *
 * **Role:** `dialog`, named by its title. A failure is an `alert`, the wait and the filing a
 * `status`.
 *
 * **Keyboard:** Tab and Shift+Tab cycle inside it; Escape closes it except while the approval is
 * being filed; focus returns to the control that opened it.
 *
 * **States:** ready; second admin mandatory; single admin; pending; waiting for approval; waiting
 * for a second admin; failed; sign in again.
 */
export function StepUpDialog({
  approval,
  state,
  onStart,
  onClose,
  title,
  children,
}: StepUpDialogProps) {
  const { t, rich } = useTranslator();
  const noteId = useId();
  const [note, setNote] = useState('');
  const pending = state.kind === 'pending';
  const mandatory = approval.twoAdmin === 'mandatory';
  const canStart = state.kind === 'ready' || state.kind === 'failed';
  const start = () => {
    const trimmed = note.trim();
    onStart(trimmed === '' ? undefined : trimmed);
  };
  const approvalHref =
    state.kind === 'waiting' ? safeHref(state.approvalUrl) : undefined;
  const signInHref =
    state.kind === 'signInAgain' ? safeHref(state.url) : undefined;

  return (
    <Dialog
      title={title ?? t('ui.step-up-dialog.title')}
      dismissible={!pending}
      onClose={onClose}
      footer={
        canStart || pending ? (
          <>
            <Button
              type="button"
              variant="outline"
              onClick={onClose}
              disabled={pending}
            >
              {t('ui.step-up-dialog.cancel')}
            </Button>
            <Button type="button" loading={pending} onClick={start}>
              {state.kind === 'failed'
                ? t('ui.step-up-dialog.retry')
                : t('ui.step-up-dialog.start')}
            </Button>
          </>
        ) : (
          // The Continue button the admin pressed is gone once the approval is filed: the focus goes
          // to Close, which its own key mounts afresh, so it does not fall to the page's body.
          <Button
            key="close"
            type="button"
            variant="outline"
            onClick={onClose}
            // oxlint-disable-next-line jsx-a11y/no-autofocus -- moves the focus off a removed button
            autoFocus
          >
            {t('ui.step-up-dialog.close')}
          </Button>
        )
      }
    >
      <Text size="sm">
        {rich('ui.step-up-dialog.body', {
          scope: SECURITY_SCOPE,
          code: (chunks) => <code className="font-mono">{chunks}</code>,
        })}
      </Text>
      {approval.twoAdmin === null ? null : (
        <Text size="sm">
          {mandatory
            ? t('ui.step-up-dialog.two-admin.mandatory')
            : t('ui.step-up-dialog.two-admin.recommended')}
        </Text>
      )}
      {approval.twoAdmin !== null && approval.eligibleApprovers === 0 ? (
        <Alert variant={mandatory ? 'warning' : 'info'}>
          <p>{t('ui.step-up-dialog.single-admin')}</p>
        </Alert>
      ) : null}
      {children}

      {state.kind === 'signInAgain' ? null : (
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={noteId}>{t('ui.step-up-dialog.note-label')}</Label>
          <textarea
            id={noteId}
            name="note"
            rows={3}
            maxLength={STEP_UP_NOTE_MAX_LENGTH}
            value={note}
            readOnly={!canStart}
            onChange={(event) => setNote(event.target.value)}
            aria-describedby={`${noteId}-help`}
            className={cn(
              'rounded-control border-input text-foreground w-full min-w-0 border bg-transparent px-3 py-2 text-base md:text-sm',
              'focus-visible:border-ring',
              'read-only:bg-muted'
            )}
          />
          <p id={`${noteId}-help`} className="text-muted-foreground text-sm">
            {t('ui.step-up-dialog.note-help', { max: STEP_UP_NOTE_MAX_LENGTH })}
          </p>
        </div>
      )}

      {state.kind === 'pending' ? (
        <p role="status" className="text-muted-foreground text-sm">
          {t('ui.step-up-dialog.pending')}
        </p>
      ) : null}
      {state.kind === 'waiting' ? (
        <Alert variant="info" data-step-up="waiting">
          <p>
            {mandatory
              ? t('ui.step-up-dialog.waiting-second')
              : t('ui.step-up-dialog.waiting-own')}
          </p>
          {approvalHref ? (
            <Link href={approvalHref} target="_blank" className="self-start">
              {t('ui.step-up-dialog.open')}
            </Link>
          ) : null}
        </Alert>
      ) : null}
      {state.kind === 'failed' ? (
        <Alert
          variant="error"
          title={
            state.mayHaveRun
              ? t('ui.step-up-dialog.may-have-run')
              : t('ui.step-up-dialog.failed')
          }
        >
          <p>{state.message}</p>
          {state.traceId ? (
            <p className="font-mono text-xs">
              {t('ui.failure.trace-id', { traceId: state.traceId })}
            </p>
          ) : null}
        </Alert>
      ) : null}
      {state.kind === 'signInAgain' ? (
        <Alert variant="warning">
          <p>{t('ui.step-up-dialog.sign-in-again')}</p>
          {signInHref ? (
            <Link href={signInHref} className="self-start">
              {t('ui.step-up-dialog.sign-in-again-action')}
            </Link>
          ) : null}
        </Alert>
      ) : null}
    </Dialog>
  );
}
