import { type ReactNode, useId } from 'react';
import {
  Dialog as AriaDialog,
  Heading as AriaHeading,
  Modal,
  ModalOverlay,
} from 'react-aria-components';

export interface DialogProps {
  /** The heading at the top, which also names the dialog. */
  title: string;
  /** The body. */
  children: ReactNode;
  /** The actions (buttons), at the bottom right. */
  footer?: ReactNode;
  /**
   * Called when the user dismisses the dialog: Escape, or a click on the backdrop. The parent then
   * unmounts it.
   */
  onClose: () => void;
  /**
   * When false, neither Escape nor the backdrop closes it: the user must choose an action. Use it
   * while an action runs, and for a value shown once. Default true.
   */
  dismissible?: boolean;
  /**
   * `dialog` (default), or `alertdialog` for a message that needs an answer, such as a
   * confirmation before a deletion. An alert dialog is described by its body, and a click on the
   * backdrop never closes it; Escape still does while it is `dismissible`.
   */
  variant?: 'dialog' | 'alertdialog';
}

/**
 * A modal dialog on React Aria Components (ADR-020 §6). It is open while it is mounted: render it
 * to open it, and unmount it in `onClose` and after its actions. On open it moves focus into
 * itself (to the dialog, so its title is read first, or to a child with `autoFocus`), keeps Tab
 * and Shift+Tab cycling inside it, hides the page behind it from screen readers, and on close
 * returns focus to the element that had it.
 *
 * It renders nothing on the server: a dialog opens on a user's action, which needs JavaScript.
 *
 * **Role:** `dialog` or `alertdialog`, with `aria-modal`, named by its title.
 *
 * **Keyboard:** Tab and Shift+Tab cycle through its controls; Escape closes it while it is
 * `dismissible`.
 *
 * **States:** default (`dialog`, `alertdialog`); not dismissible. Focus, disabled, invalid and
 * loading belong to the controls inside it.
 */
export function Dialog({
  title,
  children,
  footer,
  onClose,
  dismissible = true,
  variant = 'dialog',
}: DialogProps) {
  const bodyId = useId();
  const isAlert = variant === 'alertdialog';
  return (
    <ModalOverlay
      isOpen
      isDismissable={dismissible && !isAlert}
      isKeyboardDismissDisabled={!dismissible}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      className="bg-scrim fixed inset-0 z-50 flex items-center justify-center p-4"
    >
      <Modal className="flex max-h-full w-full max-w-lg">
        <AriaDialog
          role={variant}
          aria-describedby={isAlert ? bodyId : undefined}
          className="rounded-surface border-border bg-card text-card-foreground flex max-h-full w-full flex-col gap-4 overflow-y-auto border p-6 outline-none"
        >
          <AriaHeading
            slot="title"
            className="font-display text-foreground text-2xl leading-tight"
          >
            {title}
          </AriaHeading>
          <div id={bodyId} className="text-body flex flex-col gap-3 text-sm">
            {children}
          </div>
          {footer ? (
            <div className="flex flex-wrap justify-end gap-3 pt-2">
              {footer}
            </div>
          ) : null}
        </AriaDialog>
      </Modal>
    </ModalOverlay>
  );
}
