import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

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

const dialog = page.getByRole('alertdialog');
const confirm = dialog.getByRole('button', { name: 'Delete realm' });
const field = page.getByRole('textbox', { name: 'Type example to confirm' });

async function openDialog(props: Parameters<typeof Page>[0] = {}) {
  await render(<Page {...props} />);
  const opener = page.getByRole('button', { name: 'Delete realm' }).element();
  await userEvent.click(opener);
  return { opener };
}

describe('ConfirmDialog', () => {
  it('is an alert dialog with a label, described by its body, the field focused', async () => {
    await openDialog();
    const named = page.getByRole('alertdialog', {
      name: 'Delete the realm example?',
    });
    await expect.element(named).toBeVisible();
    const describedBy = named.element().getAttribute('aria-describedby') ?? '';
    expect(document.getElementById(describedBy)?.textContent).toContain(
      'cannot be undone'
    );
    await expect.element(field).toHaveFocus();
  });

  it('confirms only once the phrase is typed exactly', async () => {
    const onConfirm = vi.fn();
    await openDialog({ onConfirm });
    await expect.element(confirm).toBeDisabled();
    await userEvent.type(field, 'exampl{Enter}');
    await expect.element(field).toHaveValue('exampl');
    expect(onConfirm).not.toHaveBeenCalled();
    await expect.element(confirm).toBeDisabled();
    await userEvent.type(field, 'e');
    await expect.element(confirm).toBeEnabled();
    await userEvent.type(field, '{Enter}');
    expect(onConfirm).toHaveBeenCalledOnce();
  });

  it('never confirms with an empty phrase, and ignores spaces around one', async () => {
    const onConfirm = vi.fn();
    await openDialog({ onConfirm, phrase: '  ' });
    await expect.element(confirm).toBeDisabled();
    await userEvent.keyboard('{Enter}');
    await userEvent.type(page.getByRole('textbox'), '   {Enter}');
    await expect.element(page.getByRole('textbox')).toHaveValue('   ');
    expect(onConfirm).not.toHaveBeenCalled();
    await expect.element(confirm).toBeDisabled();
  });

  it('traps the focus, and returns it to the opener on Cancel', async () => {
    const { opener } = await openDialog();
    await expect.element(field).toHaveFocus();
    for (let press = 0; press < 4; press += 1) {
      await userEvent.tab();
      expect(dialog.element().contains(document.activeElement)).toBe(true);
    }
    await userEvent.click(page.getByRole('button', { name: 'Cancel' }));
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(opener).toHaveFocus();
  });

  it('holds while the action runs, and shows why it failed', async () => {
    await openDialog({
      pending: true,
      error: { message: 'The realm has live sessions.', traceId: 'tr-2' },
    });
    await userEvent.keyboard('{Escape}');
    await expect.element(dialog).toBeVisible();
    await expect.element(page.getByRole('textbox')).toHaveAttribute('readonly');
    const alert = page.getByRole('alert');
    await expect.element(alert).toMatchTextContent('It was not done.');
    await expect
      .element(alert)
      .toMatchTextContent('The realm has live sessions.');
    await expect.element(alert).toMatchTextContent('Trace ID: tr-2');
  });
});

describe('Tabs', () => {
  it('shows the chosen panel and moves between tabs with the arrows', async () => {
    const onChange = vi.fn();
    await render(
      <Tabs
        label="Client"
        onChange={onChange}
        tabs={[
          {
            id: 'settings',
            label: 'Settings',
            content: <p>The settings panel</p>,
          },
          {
            id: 'secrets',
            label: 'Secrets',
            content: <p>The secrets panel</p>,
          },
          {
            id: 'sessions',
            label: 'Sessions',
            content: <p>The sessions panel</p>,
            disabled: true,
          },
        ]}
      />
    );
    await expect
      .element(page.getByRole('tablist', { name: 'Client' }))
      .toBeVisible();
    await expect
      .element(page.getByRole('tabpanel', { name: 'Settings' }))
      .toHaveTextContent('The settings panel');
    await userEvent.tab();
    await expect
      .element(page.getByRole('tab', { name: 'Settings' }))
      .toHaveFocus();
    await userEvent.keyboard('{ArrowRight}');
    await expect
      .element(page.getByRole('tab', { name: 'Secrets' }))
      .toHaveAttribute('aria-selected', 'true');
    await expect
      .element(page.getByRole('tabpanel', { name: 'Secrets' }))
      .toHaveTextContent('The secrets panel');
    expect(onChange).toHaveBeenLastCalledWith('secrets');
    await expect
      .element(page.getByRole('tab', { name: 'Sessions' }))
      .toHaveAttribute('aria-disabled', 'true');
  });
});
