// @vitest-environment jsdom
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import {
  STEP_UP_NOTE_MAX_LENGTH,
  type StepUpApproval,
  StepUpDialog,
  type StepUpState,
} from './step-up-dialog';

const RECOMMENDED: StepUpApproval = { twoAdmin: 'recommended', eligibleApprovers: 2 };
const MANDATORY: StepUpApproval = { twoAdmin: 'mandatory', eligibleApprovers: 2 };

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

async function openDialog(props: Parameters<typeof Page>[0] = {}) {
  const user = userEvent.setup();
  const view = render(<Page {...props} />);
  const opener = screen.getByRole('button', { name: 'Save' });
  opener.focus();
  await user.click(opener);
  return { user, opener, view };
}

describe('StepUpDialog', () => {
  it('is a dialog with a label, that says what the operation needs', async () => {
    await openDialog();
    const dialog = screen.getByRole('dialog', { name: 'Approve this change' });
    expect(dialog.textContent).toContain('qauth:admin:security');
    expect(dialog.textContent).toContain('a fresh passkey');
    expect(dialog.textContent).toContain("A second admin's approval is recommended.");
  });

  it('traps the focus inside, and returns it to the opener on close', async () => {
    const { user, opener } = await openDialog();
    const dialog = screen.getByRole('dialog');
    for (let press = 0; press < 6; press += 1) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    await user.tab({ shift: true });
    expect(dialog.contains(document.activeElement)).toBe(true);
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it('starts with the note, trimmed, or with none', async () => {
    const onStart = vi.fn();
    const { user } = await openDialog({ onStart });
    const note = screen.getByRole('textbox', { name: 'Note to the approver (optional)' });
    expect(note.getAttribute('maxlength')).toBe(String(STEP_UP_NOTE_MAX_LENGTH));
    await user.click(screen.getByRole('button', { name: 'Continue to approval' }));
    expect(onStart).toHaveBeenLastCalledWith(undefined);
    await user.type(note, ' Needed for the audit. ');
    await user.click(screen.getByRole('button', { name: 'Continue to approval' }));
    expect(onStart).toHaveBeenLastCalledWith('Needed for the audit.');
  });

  it('cannot be closed while the approval is filed', async () => {
    const onClose = vi.fn();
    const { user } = await openDialog({ state: { kind: 'pending' }, onClose });
    expect(screen.getByRole('status').textContent).toBe('Filing the approval…');
    expect(
      screen.getByRole('button', { name: 'Continue to approval' }).getAttribute('aria-busy')
    ).toBe('true');
    expect((screen.getByRole('textbox') as HTMLTextAreaElement).readOnly).toBe(true);
    await user.keyboard('{Escape}');
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('dialog')).toBeTruthy();
  });

  it('waits for the admin’s own approval when a second admin is only recommended', async () => {
    await openDialog({
      state: { kind: 'waiting', approvalUrl: 'https://auth.example.com/approvals/r/a1' },
    });
    const waiting = screen.getByRole('status');
    expect(waiting.textContent).toContain('Waiting for your approval.');
    expect(waiting.textContent).not.toContain('second admin');
    const link = within(waiting).getByRole('link', { name: 'Open the approval page' });
    expect(link.getAttribute('href')).toBe('https://auth.example.com/approvals/r/a1');
    expect(link.getAttribute('target')).toBe('_blank');
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close' }));
  });

  it('gives the focus to Close once the approval it filed waits, not to the page', async () => {
    const { user, view } = await openDialog();
    await user.click(screen.getByRole('button', { name: 'Continue to approval' }));
    view.rerender(<Page state={{ kind: 'pending' }} />);
    view.rerender(
      <Page state={{ kind: 'waiting', approvalUrl: 'https://auth.example.com/approvals/r/a1' }} />
    );
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close' }));
  });

  it('shows "waiting for a second admin" when the preview says a second admin is mandatory', async () => {
    await openDialog({
      approval: MANDATORY,
      state: { kind: 'waiting', approvalUrl: 'https://auth.example.com/approvals/r/a1' },
    });
    expect(screen.getByRole('dialog').textContent).toContain('A second admin must approve it too.');
    expect(screen.getByRole('status').textContent).toContain('Waiting for a second admin.');
  });

  it('warns when no other admin can approve', async () => {
    await openDialog({ approval: { twoAdmin: 'mandatory', eligibleApprovers: 0 } });
    expect(screen.getByRole('alert').textContent).toBe('No other admin can approve it now.');
  });

  it('shows a failure, and lets the admin try again with the same note', async () => {
    const onStart = vi.fn();
    const { user } = await openDialog({
      state: { kind: 'failed', message: 'The approval was declined.', traceId: 'tr-9' },
      onStart,
    });
    const alert = screen.getByRole('alert');
    expect(alert.textContent).toContain('The change was not made.');
    expect(alert.textContent).toContain('The approval was declined.');
    expect(alert.textContent).toContain('Trace ID: tr-9');
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onStart).toHaveBeenCalledOnce();
  });

  it('links to a fresh sign-in when the sign-in is too old', async () => {
    await openDialog({
      state: { kind: 'signInAgain', url: '/auth/login?fresh&returnTo=%2Fsettings' },
    });
    expect(screen.queryByRole('textbox')).toBeNull();
    expect(screen.getByRole('link', { name: 'Sign in again' }).getAttribute('href')).toBe(
      '/auth/login?fresh&returnTo=%2Fsettings'
    );
  });

  it('draws no link that would run a script', async () => {
    await openDialog({ state: { kind: 'waiting', approvalUrl: 'javascript:alert(1)' } });
    expect(screen.queryByRole('link')).toBeNull();
  });
});
