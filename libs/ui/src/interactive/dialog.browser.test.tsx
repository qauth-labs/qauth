import { type ReactNode, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { Dialog, type DialogProps } from './dialog';

/** A page with an opener: the dialog is open while it is mounted, as the portal uses it. */
function Page({
  children = <button type="button">Inside</button>,
  ...props
}: Partial<DialogProps> & { children?: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        Opener
      </button>
      {open ? (
        <Dialog
          title="Test dialog"
          onClose={() => {
            props.onClose?.();
            setOpen(false);
          }}
          dismissible={props.dismissible}
          variant={props.variant}
          footer={props.footer}
        >
          {children}
        </Dialog>
      ) : null}
    </>
  );
}

const opener = page.getByRole('button', { name: 'Opener' });

async function openPage(props: Parameters<typeof Page>[0] = {}) {
  await render(<Page {...props} />);
  await userEvent.click(opener);
}

/** A press beside the dialog, on what covers the page behind it. */
async function pressBackdrop() {
  const backdrop = document.querySelector('.bg-scrim');
  if (!backdrop) throw new Error('no backdrop');
  await userEvent.click(backdrop, { position: { x: 5, y: 5 } });
}

describe('Dialog', () => {
  it('is a modal dialog named by its title', async () => {
    await openPage();
    await expect
      .element(page.getByRole('dialog', { name: 'Test dialog' }))
      .toBeVisible();
    await expect
      .element(page.getByRole('heading', { name: 'Test dialog' }))
      .toBeVisible();
    // Nothing behind it takes a press or the focus.
    expect(opener.element().closest('[inert]')).not.toBeNull();
  });

  it('moves focus into the dialog on open', async () => {
    await openPage();
    await expect.element(page.getByRole('dialog')).toHaveFocus();
  });

  it('focuses a control that asks for it', async () => {
    await openPage({
      children: (
        <>
          <button type="button">First</button>
          {/* oxlint-disable-next-line jsx-a11y/no-autofocus -- the behaviour under test */}
          <button type="button" autoFocus>
            Second
          </button>
        </>
      ),
    });
    await expect
      .element(page.getByRole('button', { name: 'Second' }))
      .toHaveFocus();
  });

  it('cycles Tab and Shift+Tab inside it', async () => {
    await openPage({
      children: (
        <>
          <button type="button">First</button>
          <button type="button">Last</button>
        </>
      ),
    });
    const first = page.getByRole('button', { name: 'First' });
    const last = page.getByRole('button', { name: 'Last' });
    await userEvent.tab();
    await expect.element(first).toHaveFocus();
    await userEvent.tab();
    await expect.element(last).toHaveFocus();
    await userEvent.tab();
    await expect.element(first).toHaveFocus();
    await userEvent.tab({ shift: true });
    await expect.element(last).toHaveFocus();
  });

  it('closes on Escape when dismissible, and focus returns to the opener', async () => {
    const onClose = vi.fn();
    await openPage({ onClose });
    await userEvent.keyboard('{Escape}');
    await expect.element(page.getByRole('dialog')).not.toBeInTheDocument();
    expect(onClose).toHaveBeenCalledOnce();
    await expect.element(opener).toHaveFocus();
  });

  it('closes on a click on the backdrop when dismissible', async () => {
    const onClose = vi.fn();
    await openPage({ onClose });
    await pressBackdrop();
    await expect.element(page.getByRole('dialog')).not.toBeInTheDocument();
    expect(onClose).toHaveBeenCalledOnce();
  });

  it('does not close on Escape or the backdrop when not dismissible (a one-time secret)', async () => {
    const onClose = vi.fn();
    await openPage({ onClose, dismissible: false });
    await userEvent.keyboard('{Escape}');
    await pressBackdrop();
    expect(onClose).not.toHaveBeenCalled();
    await expect.element(page.getByRole('dialog')).toBeVisible();
  });

  it('restores focus to the opener when its parent closes it', async () => {
    await openPage({
      children: <span>Body</span>,
      footer: <button type="button">Done</button>,
    });
    await userEvent.keyboard('{Escape}');
    await expect.element(opener).toHaveFocus();
  });

  describe('alertdialog', () => {
    it('is an alert dialog named by its title and described by its body', async () => {
      await openPage({
        variant: 'alertdialog',
        children: <p>This cannot be undone.</p>,
      });
      await expect
        .element(page.getByRole('alertdialog', { name: 'Test dialog' }))
        .toHaveAccessibleDescription('This cannot be undone.');
    });

    it('never closes on the backdrop, and closes on Escape while dismissible', async () => {
      const onClose = vi.fn();
      await openPage({ variant: 'alertdialog', onClose });
      await pressBackdrop();
      expect(onClose).not.toHaveBeenCalled();
      const dialog = page.getByRole('alertdialog');
      await expect.element(dialog).toBeVisible();
      // The press took focus off the dialog; its focus scope brings it back.
      await expect
        .poll(() => dialog.element().contains(document.activeElement))
        .toBe(true);
      await userEvent.keyboard('{Escape}');
      await expect.element(dialog).not.toBeInTheDocument();
      expect(onClose).toHaveBeenCalledOnce();
    });
  });
});
