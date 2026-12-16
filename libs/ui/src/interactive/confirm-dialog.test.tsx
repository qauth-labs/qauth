// @vitest-environment jsdom
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { ConfirmDialog, type ConfirmDialogProps } from './confirm-dialog';
import { Tabs } from './tabs';

function Page({
  onConfirm = () => undefined,
  ...props
}: Partial<Omit<ConfirmDialogProps, 'onCancel' | 'title' | 'children'>>) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        Delete realm
      </button>
      {open ? (
        <ConfirmDialog
          title="Delete the realm example?"
          phrase="example"
          confirmLabel="Delete realm"
          onConfirm={onConfirm}
          onCancel={() => setOpen(false)}
          {...props}
        >
          <p>Its users, clients and keys are deleted. This cannot be undone.</p>
        </ConfirmDialog>
      ) : null}
    </>
  );
}

async function openDialog(props: Parameters<typeof Page>[0] = {}) {
  const user = userEvent.setup();
  render(<Page {...props} />);
  const opener = screen.getByRole('button', { name: 'Delete realm' });
  opener.focus();
  await user.click(opener);
  return { user, opener };
}

describe('ConfirmDialog', () => {
  it('is an alert dialog with a label, described by its body, the field focused', async () => {
    await openDialog();
    const dialog = screen.getByRole('alertdialog', { name: 'Delete the realm example?' });
    const describedBy = dialog.getAttribute('aria-describedby') ?? '';
    expect(document.getElementById(describedBy)?.textContent).toContain('cannot be undone');
    expect(document.activeElement).toBe(
      screen.getByRole('textbox', { name: 'Type example to confirm' })
    );
  });

  it('confirms only once the phrase is typed exactly', async () => {
    const onConfirm = vi.fn();
    const { user } = await openDialog({ onConfirm });
    const confirm = () =>
      screen.getAllByRole('button', { name: 'Delete realm' }).at(-1) as HTMLButtonElement;
    const field = screen.getByRole('textbox', { name: 'Type example to confirm' });
    expect(confirm().disabled).toBe(true);
    await user.type(field, 'exampl{Enter}');
    expect(onConfirm).not.toHaveBeenCalled();
    expect(confirm().disabled).toBe(true);
    await user.type(field, 'e');
    expect(confirm().disabled).toBe(false);
    await user.type(field, '{Enter}');
    expect(onConfirm).toHaveBeenCalledOnce();
  });

  it('never confirms with an empty phrase, and ignores spaces around one', async () => {
    const onConfirm = vi.fn();
    const { user } = await openDialog({ onConfirm, phrase: '  ' });
    const confirm = () =>
      screen.getAllByRole('button', { name: 'Delete realm' }).at(-1) as HTMLButtonElement;
    expect(confirm().disabled).toBe(true);
    await user.keyboard('{Enter}');
    await user.type(screen.getByRole('textbox'), '   {Enter}');
    expect(onConfirm).not.toHaveBeenCalled();
    expect(confirm().disabled).toBe(true);
  });

  it('traps the focus, and returns it to the opener on Cancel', async () => {
    const { user, opener } = await openDialog();
    const dialog = screen.getByRole('alertdialog');
    for (let press = 0; press < 4; press += 1) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it('holds while the action runs, and shows why it failed', async () => {
    const { user } = await openDialog({
      pending: true,
      error: { message: 'The realm has live sessions.', traceId: 'tr-2' },
    });
    await user.keyboard('{Escape}');
    expect(screen.getByRole('alertdialog')).toBeTruthy();
    expect((screen.getByRole('textbox') as HTMLInputElement).readOnly).toBe(true);
    const alert = screen.getByRole('alert');
    expect(alert.textContent).toContain('It was not done.');
    expect(alert.textContent).toContain('The realm has live sessions.');
    expect(alert.textContent).toContain('Trace ID: tr-2');
  });
});

describe('Tabs', () => {
  it('shows the chosen panel and moves between tabs with the arrows', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(
      <Tabs
        label="Client"
        onChange={onChange}
        tabs={[
          { id: 'settings', label: 'Settings', content: <p>The settings panel</p> },
          { id: 'secrets', label: 'Secrets', content: <p>The secrets panel</p> },
          { id: 'sessions', label: 'Sessions', content: <p>The sessions panel</p>, disabled: true },
        ]}
      />
    );
    expect(screen.getByRole('tablist', { name: 'Client' })).toBeTruthy();
    expect(screen.getByRole('tabpanel', { name: 'Settings' }).textContent).toBe(
      'The settings panel'
    );
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('tab', { name: 'Settings' }));
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('tab', { name: 'Secrets' }).getAttribute('aria-selected')).toBe('true');
    expect(screen.getByRole('tabpanel', { name: 'Secrets' }).textContent).toBe('The secrets panel');
    expect(onChange).toHaveBeenLastCalledWith('secrets');
    expect(screen.getByRole('tab', { name: 'Sessions' }).getAttribute('aria-disabled')).toBe(
      'true'
    );
  });
});
