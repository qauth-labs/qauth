import { type ReactNode, useId, useState } from 'react';

import { useTranslator } from '../i18n/context';
import { Alert } from '../primitives/alert';
import { Button } from '../primitives/button';
import { Input } from '../primitives/input';
import { Label } from '../primitives/label';
import { Dialog } from './dialog';

export interface ConfirmDialogProps {
  /** The question, such as "Delete the realm example?": it names the dialog. */
  title: string;
  /** What the action does and what cannot be undone. */
  children: ReactNode;
  /**
   * The text the admin types to confirm, such as the realm's name. Spaces around it are ignored;
   * an empty phrase keeps the button off, so the dialog never confirms with nothing typed.
   */
  phrase: string;
  /** The confirm button, such as "Delete realm". */
  confirmLabel: string;
  /** Do the action: called only once the phrase is typed. */
  onConfirm: () => void;
  /** Close without doing it: Cancel, or Escape while nothing runs. */
  onCancel: () => void;
  /** The action runs: nothing closes the dialog, and the field takes no input. */
  pending?: boolean;
  /** Why the action failed; the admin may try again. */
  error?: { readonly message: string; readonly traceId?: string };
  /** The confirm button's look: `destructive` (default) for an action that cannot be undone. */
  tone?: 'destructive' | 'default';
}

/**
 * A confirmation that asks the admin to type a phrase before an action that cannot be undone,
 * such as deleting a realm or a user (ADR-020 §3; #678). The confirm button stays off until the
 * field holds the phrase exactly, so a stray Enter or click does nothing. Enter in the field
 * confirms once it does.
 *
 * **Role:** `alertdialog`, named by its title and described by its body; a failure is an `alert`.
 *
 * **Keyboard:** the field has the focus when it opens; Tab and Shift+Tab cycle inside it; Enter
 * confirms once the phrase is typed; Escape cancels except while the action runs; focus returns to
 * the control that opened it.
 *
 * **States:** ready (the button off); typed (the button on); pending; failed.
 */
export function ConfirmDialog({
  title,
  children,
  phrase,
  confirmLabel,
  onConfirm,
  onCancel,
  pending = false,
  error,
  tone = 'destructive',
}: ConfirmDialogProps) {
  const { t, rich } = useTranslator();
  const id = useId();
  const [typed, setTyped] = useState('');
  const expected = phrase.trim();
  const matches = expected !== '' && typed.trim() === expected;
  const confirm = () => {
    if (matches && !pending) onConfirm();
  };
  return (
    <Dialog
      variant="alertdialog"
      title={title}
      dismissible={!pending}
      onClose={onCancel}
      footer={
        <>
          <Button
            type="button"
            variant="outline"
            onClick={onCancel}
            disabled={pending}
          >
            {t('ui.confirm-dialog.cancel')}
          </Button>
          <Button
            type="submit"
            form={`${id}-form`}
            variant={tone === 'destructive' ? 'destructive' : 'default'}
            disabled={!matches}
            loading={pending}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {children}
      <form
        id={`${id}-form`}
        className="flex flex-col gap-1.5"
        onSubmit={(event) => {
          event.preventDefault();
          confirm();
        }}
      >
        <Label htmlFor={`${id}-phrase`}>
          {rich('ui.confirm-dialog.type-label', {
            phrase,
            code: (chunks) => <code className="font-mono">{chunks}</code>,
          })}
        </Label>
        <Input
          id={`${id}-phrase`}
          name="confirmation"
          autoComplete="off"
          spellCheck={false}
          value={typed}
          readOnly={pending}
          onChange={(event) => setTyped(event.target.value)}
          // oxlint-disable-next-line jsx-a11y/no-autofocus -- the dialog's one task is this field
          autoFocus
        />
      </form>
      {error ? (
        <Alert variant="error" title={t('ui.confirm-dialog.failed')}>
          <p>{error.message}</p>
          {error.traceId ? (
            <p className="font-mono text-xs">
              {t('ui.failure.trace-id', { traceId: error.traceId })}
            </p>
          ) : null}
        </Alert>
      ) : null}
    </Dialog>
  );
}
