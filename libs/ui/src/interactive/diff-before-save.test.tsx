// @vitest-environment jsdom
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import {
  type ChangePreviewData,
  DiffBeforeSave,
  type DiffBeforeSaveProps,
} from './diff-before-save';
import { type StepUpState } from './step-up-dialog';

/** A loosening change, as the admin API's preview answers it: security, with an approval. */
const LOOSENING: ChangePreviewData = {
  class: 'security',
  approvalRequired: true,
  twoAdmin: 'recommended',
  eligibleApprovers: 2,
  changes: [
    {
      path: 'password.minLength',
      before: 15,
      after: 10,
      direction: 'loosening',
      class: 'security',
      secret: false,
    },
  ],
};

/** A tightening change: a write, with no approval. */
const TIGHTENING: ChangePreviewData = {
  class: 'write',
  approvalRequired: false,
  twoAdmin: null,
  eligibleApprovers: null,
  changes: [
    {
      path: 'password.minLength',
      before: 15,
      after: 20,
      direction: 'tightening',
      class: 'write',
      secret: false,
    },
  ],
};

const LABELS: Record<string, string> = {
  'password.minLength': 'Minimum password length',
  'mail.fromName': 'Sender name',
  'mail.smtp.password': 'SMTP password',
};

function renderDiff(preview: ChangePreviewData, props: Partial<DiffBeforeSaveProps> = {}) {
  const onSave = vi.fn();
  const onStart = vi.fn();
  const onCancel = vi.fn();
  const state: StepUpState = { kind: 'ready' };
  render(
    <DiffBeforeSave
      preview={preview}
      labelOf={(path) => LABELS[path]}
      onSave={onSave}
      onCancel={onCancel}
      stepUp={{ state, onStart }}
      {...props}
    />
  );
  return { onSave, onStart, onCancel, user: userEvent.setup() };
}

describe('DiffBeforeSave', () => {
  it('lists only the changed fields, masks secret values and marks each class', () => {
    renderDiff({
      class: 'security',
      approvalRequired: true,
      twoAdmin: 'mandatory',
      eligibleApprovers: 1,
      changes: [
        {
          path: 'password.minLength',
          before: 15,
          after: 20,
          direction: 'tightening',
          class: 'write',
          secret: false,
        },
        {
          path: 'mail.fromName',
          before: 'QAuth',
          after: 'Example',
          direction: 'neutral',
          class: 'write',
          secret: false,
        },
        {
          path: 'mail.smtp.password',
          // A preview never carries a secret's value; one passed by mistake is masked all the same.
          before: 'set',
          after: 'the-new-smtp-password',
          direction: 'loosening',
          class: 'security',
          secret: true,
        },
      ],
    });
    const table = screen.getByRole('table', { name: 'The changes this save makes' });
    // Only the changed fields: one row each, none for the settings the preview does not list.
    expect(
      within(table)
        .getAllByRole('rowheader')
        .map((header) => header.textContent)
    ).toEqual(['Minimum password length', 'Sender name', 'SMTP password']);
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((row) => row.getAttribute('data-direction'))).toEqual([
      'tightening',
      'neutral',
      'loosening',
    ]);
    expect(rows.map((row) => row.getAttribute('data-class'))).toEqual([
      'write',
      'write',
      'security',
    ]);
    const cells = rows.map((row) =>
      within(row)
        .getAllByRole('cell')
        .map((cell) => cell.textContent)
    );
    expect(cells).toEqual([
      ['15', '20', 'TightensOrdinary change'],
      ['QAuth', 'Example', 'NeitherOrdinary change'],
      ['Set', 'Set', 'LoosensSecurity change'],
    ]);
    expect(document.body.textContent).not.toContain('the-new-smtp-password');
    expect(screen.getByRole('status').textContent).toContain('A second admin must approve it too.');
  });

  it('shows a field with no label by its path', () => {
    renderDiff({
      ...TIGHTENING,
      changes: [{ ...TIGHTENING.changes[0], path: 'bruteForce.maxAttempts' }],
    });
    expect(screen.getByRole('rowheader').textContent).toBe('bruteForce.maxAttempts');
  });

  it('opens the step-up dialog for a loosening change, and saves nothing itself', async () => {
    const { user, onSave } = renderDiff(LOOSENING);
    expect(screen.getByRole('status').textContent).toContain('This save is a security change.');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(screen.getByRole('dialog', { name: 'Approve this change' })).toBeTruthy();
    expect(onSave).not.toHaveBeenCalled();
  });

  it('saves a tightening change at once, with no step-up dialog', async () => {
    const { user, onSave } = renderDiff(TIGHTENING);
    expect(screen.getByRole('status').textContent).toBe('This save needs no approval.');
    await user.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(onSave).toHaveBeenCalledOnce();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('takes the server’s word: a security change of any direction steps up, a loosening write does not', async () => {
    // A tightening the server classes as security (an any-change setting) steps up …
    const first = renderDiff({
      ...TIGHTENING,
      class: 'security',
      approvalRequired: true,
      twoAdmin: 'recommended',
      eligibleApprovers: 1,
    });
    await first.user.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(screen.getByRole('dialog')).toBeTruthy();
    expect(first.onSave).not.toHaveBeenCalled();
    cleanup();

    // … and a loosening the server classes as an ordinary write saves at once.
    const second = renderDiff({
      ...TIGHTENING,
      changes: [{ ...TIGHTENING.changes[0], direction: 'loosening' }],
    });
    await second.user.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(second.onSave).toHaveBeenCalledOnce();
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('closes the dialog once the operation ran, and opens a fresh step-up on the next Save', async () => {
    const user = userEvent.setup();
    const onOpen = vi.fn();
    function Page() {
      // The last step-up failed: the page starts a fresh one when Save opens the dialog.
      const [state, setState] = useState<StepUpState | null>({
        kind: 'failed',
        message: 'The approval was declined.',
      });
      return (
        <DiffBeforeSave
          preview={LOOSENING}
          onSave={() => undefined}
          onCancel={() => undefined}
          stepUp={{
            state,
            onStart: () => setState(null),
            onOpen: () => {
              onOpen();
              setState({ kind: 'ready' });
            },
          }}
        />
      );
    }
    render(<Page />);
    const save = screen.getByRole('button', { name: 'Save changes' });
    save.focus();
    await user.click(save);
    expect(onOpen).toHaveBeenCalledOnce();
    expect(screen.queryByRole('alert')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Continue to approval' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(save));
    await user.click(save);
    expect(onOpen).toHaveBeenCalledTimes(2);
    expect(screen.getByRole('button', { name: 'Continue to approval' })).toBeTruthy();
  });

  it('starts the step-up with the note, and gives the focus back to Save when it closes', async () => {
    const { user, onStart } = renderDiff(LOOSENING);
    const save = screen.getByRole('button', { name: 'Save changes' });
    save.focus();
    await user.click(save);
    await user.type(
      screen.getByRole('textbox', { name: 'Note to the approver (optional)' }),
      '  Ticket OPS-12: the vendor’s app cannot meet 15.  '
    );
    await user.click(screen.getByRole('button', { name: 'Continue to approval' }));
    expect(onStart).toHaveBeenCalledWith('Ticket OPS-12: the vendor’s app cannot meet 15.');
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(save));
  });

  it('says when nothing changed, and offers no save', () => {
    renderDiff({ ...TIGHTENING, changes: [] });
    expect(screen.queryByRole('table')).toBeNull();
    expect(document.body.textContent).toContain('Nothing to save: no setting changed.');
    expect(
      (screen.getByRole('button', { name: 'Save changes' }) as HTMLButtonElement).disabled
    ).toBe(true);
  });

  it('shows a save in progress and a failed save', () => {
    renderDiff(TIGHTENING, {
      saving: true,
      error: { message: 'The realm changed meanwhile.', traceId: 't-1' },
    });
    const save = screen.getByRole('button', { name: 'Save changes' });
    expect(save.getAttribute('aria-busy')).toBe('true');
    const alert = screen.getByRole('alert');
    expect(alert.textContent).toContain('The changes were not saved.');
    expect(alert.textContent).toContain('The realm changed meanwhile.');
    expect(alert.textContent).toContain('Trace ID: t-1');
  });
});
