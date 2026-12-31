import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import {
  STEP_UP_NOTE_MAX_LENGTH,
  type StepUpApproval,
  StepUpDialog,
  type StepUpState,
} from './step-up-dialog';

const RECOMMENDED: StepUpApproval = {
  twoAdmin: 'recommended',
  eligibleApprovers: 2,
};
const MANDATORY: StepUpApproval = {
  twoAdmin: 'mandatory',
  eligibleApprovers: 2,
};

/** A page with an opener: the dialog is open while it is mounted. */
function Page({
  approval = RECOMMENDED,
  state = { kind: 'ready' },
  onStart = () => undefined,
  onClose,
}: {
  approval?: StepUpApproval;
  state?: StepUpState;
  onStart?: (note: string | undefined) => void;
  onClose?: () => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        Save
      </button>
      {open ? (
        <StepUpDialog
          approval={approval}
          state={state}
          onStart={onStart}
          onClose={() => {
            onClose?.();
            setOpen(false);
          }}
        />
      ) : null}
    </>
  );
}

const dialog = page.getByRole('dialog');
const textbox = page.getByRole('textbox');
const status = page.getByRole('status');
const continueButton = page.getByRole('button', {
  name: 'Continue to approval',
});
const closeButton = page.getByRole('button', { name: 'Close' });

async function openDialog(props: Parameters<typeof Page>[0] = {}) {
  const view = await render(<Page {...props} />);
  const opener = page.getByRole('button', { name: 'Save' }).element();
  await userEvent.click(opener);
  await expect.element(dialog).toBeVisible();
  return { opener, view };
}

describe('StepUpDialog', () => {
  it('is a dialog with a label, that says what the operation needs', async () => {
    await openDialog();
    const named = page.getByRole('dialog', { name: 'Approve this change' });
    await expect.element(named).toMatchTextContent('qauth:admin:security');
    await expect.element(named).toMatchTextContent('a fresh passkey');
    await expect
      .element(named)
      .toMatchTextContent("A second admin's approval is recommended.");
  });

  it('traps the focus inside, and returns it to the opener on close', async () => {
    const { opener } = await openDialog();
    for (let press = 0; press < 6; press += 1) {
      await userEvent.tab();
      expect(dialog.element().contains(document.activeElement)).toBe(true);
    }
    await userEvent.tab({ shift: true });
    expect(dialog.element().contains(document.activeElement)).toBe(true);
    await userEvent.keyboard('{Escape}');
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
  });

  it('starts with the note, trimmed, or with none', async () => {
    const onStart = vi.fn();
    await openDialog({ onStart });
    const note = page.getByRole('textbox', {
      name: 'Note to the approver (optional)',
    });
    await expect
      .element(note)
      .toHaveAttribute('maxlength', String(STEP_UP_NOTE_MAX_LENGTH));
    await userEvent.click(continueButton);
    expect(onStart).toHaveBeenLastCalledWith(undefined);
    await userEvent.type(note, ' Needed for the audit. ');
    await userEvent.click(continueButton);
    expect(onStart).toHaveBeenLastCalledWith('Needed for the audit.');
  });

  it('cannot be closed while the approval is filed', async () => {
    const onClose = vi.fn();
    await openDialog({ state: { kind: 'pending' }, onClose });
    await expect.element(status).toHaveTextContent('Filing the approval…');
    await expect.element(continueButton).toHaveAttribute('aria-busy', 'true');
    await expect.element(textbox).toHaveAttribute('readonly');
    await userEvent.keyboard('{Escape}');
    expect(onClose).not.toHaveBeenCalled();
    await expect.element(dialog).toBeVisible();
  });

  it('waits for the admin’s own approval when a second admin is only recommended', async () => {
    await openDialog({
      state: {
        kind: 'waiting',
        approvalUrl: 'https://auth.example.com/approvals/r/a1',
      },
    });
    await expect
      .element(status)
      .toMatchTextContent('Waiting for your approval.');
    await expect.element(status).not.toMatchTextContent('second admin');
    const link = status.getByRole('link', { name: 'Open the approval page' });
    await expect
      .element(link)
      .toHaveAttribute('href', 'https://auth.example.com/approvals/r/a1');
    await expect.element(link).toHaveAttribute('target', '_blank');
    await expect.element(closeButton).toHaveFocus();
  });

  it('gives the focus to Close once the approval it filed waits, not to the page', async () => {
    const { view } = await openDialog();
    await userEvent.click(continueButton);
    await view.rerender(<Page state={{ kind: 'pending' }} />);
    await view.rerender(
      <Page
        state={{
          kind: 'waiting',
          approvalUrl: 'https://auth.example.com/approvals/r/a1',
        }}
      />
    );
    await expect.element(closeButton).toHaveFocus();
  });

  it('shows "waiting for a second admin" when the preview says a second admin is mandatory', async () => {
    await openDialog({
      approval: MANDATORY,
      state: {
        kind: 'waiting',
        approvalUrl: 'https://auth.example.com/approvals/r/a1',
      },
    });
    await expect
      .element(dialog)
      .toMatchTextContent('A second admin must approve it too.');
    await expect
      .element(status)
      .toMatchTextContent('Waiting for a second admin.');
  });

  it('warns when no other admin can approve', async () => {
    await openDialog({
      approval: { twoAdmin: 'mandatory', eligibleApprovers: 0 },
    });
    await expect
      .element(page.getByRole('alert'))
      .toHaveTextContent('No other admin can approve it now.');
  });

  it('shows a failure, and lets the admin try again with the same note', async () => {
    const onStart = vi.fn();
    await openDialog({
      state: {
        kind: 'failed',
        message: 'The approval was declined.',
        traceId: 'tr-9',
      },
      onStart,
    });
    const alert = page.getByRole('alert');
    await expect.element(alert).toMatchTextContent('The change was not made.');
    await expect
      .element(alert)
      .toMatchTextContent('The approval was declined.');
    await expect.element(alert).toMatchTextContent('Trace ID: tr-9');
    await userEvent.click(page.getByRole('button', { name: 'Try again' }));
    expect(onStart).toHaveBeenCalledOnce();
  });

  it('does not say that the change was not made when nobody can tell', async () => {
    await openDialog({
      state: { kind: 'failed', message: 'No answer came.', mayHaveRun: true },
    });
    const alert = page.getByRole('alert');
    await expect
      .element(alert)
      .toMatchTextContent('The change may have been made.');
    await expect.element(alert).toMatchTextContent('No answer came.');
    await expect
      .element(page.getByText('The change was not made.'))
      .not.toBeInTheDocument();
  });

  it('links to a fresh sign-in when the sign-in is too old', async () => {
    await openDialog({
      state: {
        kind: 'signInAgain',
        url: '/auth/login?fresh&returnTo=%2Fsettings',
      },
    });
    await expect.element(textbox).not.toBeInTheDocument();
    await expect
      .element(page.getByRole('link', { name: 'Sign in again' }))
      .toHaveAttribute('href', '/auth/login?fresh&returnTo=%2Fsettings');
  });

  it('draws no link that would run a script', async () => {
    await openDialog({
      state: { kind: 'waiting', approvalUrl: 'javascript:alert(1)' },
    });
    await expect
      .element(status)
      .toMatchTextContent('Waiting for your approval.');
    await expect.element(page.getByRole('link')).not.toBeInTheDocument();
  });
});
