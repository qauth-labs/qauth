// @vitest-environment jsdom
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { type ReactNode, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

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

async function openPage(props: Parameters<typeof Page>[0] = {}) {
  const user = userEvent.setup();
  render(<Page {...props} />);
  const opener = screen.getByRole('button', { name: 'Opener' });
  await user.click(opener);
  return { user, opener };
}

describe('Dialog', () => {
  it('is a modal dialog named by its title', async () => {
    await openPage();
    const dialog = screen.getByRole('dialog', { name: 'Test dialog' });
    expect(screen.getByRole('heading', { name: 'Test dialog' })).toBeTruthy();
    expect(dialog.closest('[aria-modal="true"], [role="dialog"]')).toBeTruthy();
  });

  it('moves focus into the dialog on open', async () => {
    await openPage();
    const dialog = screen.getByRole('dialog');
    expect(dialog.contains(document.activeElement)).toBe(true);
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
    expect(document.activeElement?.textContent).toBe('Second');
  });

  it('cycles Tab and Shift+Tab inside it', async () => {
    const { user } = await openPage({
      children: (
        <>
          <button type="button">First</button>
          <button type="button">Last</button>
        </>
      ),
    });
    await user.tab();
    expect(document.activeElement?.textContent).toBe('First');
    await user.tab();
    expect(document.activeElement?.textContent).toBe('Last');
    await user.tab();
    expect(document.activeElement?.textContent).toBe('First');
    await user.tab({ shift: true });
    expect(document.activeElement?.textContent).toBe('Last');
  });

  it('closes on Escape when dismissible, and focus returns to the opener', async () => {
    const onClose = vi.fn();
    const { user, opener } = await openPage({ onClose });
    await user.keyboard('{Escape}');
    expect(onClose).toHaveBeenCalledOnce();
    expect(screen.queryByRole('dialog')).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it('closes on a click on the backdrop when dismissible', async () => {
    const onClose = vi.fn();
    const { user } = await openPage({ onClose });
    const backdrop = document.querySelector<HTMLElement>('.bg-scrim');
    if (!backdrop) throw new Error('no backdrop');
    await user.click(backdrop);
    expect(onClose).toHaveBeenCalledOnce();
  });

  it('does not close on Escape or the backdrop when not dismissible (a one-time secret)', async () => {
    const onClose = vi.fn();
    const { user } = await openPage({ onClose, dismissible: false });
    await user.keyboard('{Escape}');
    const backdrop = document.querySelector<HTMLElement>('.bg-scrim');
    if (backdrop) await user.click(backdrop);
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('dialog')).toBeTruthy();
  });

  it('restores focus to the opener when its parent closes it', async () => {
    const { user, opener } = await openPage({
      children: <span>Body</span>,
      footer: <button type="button">Done</button>,
    });
    await user.keyboard('{Escape}');
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  describe('alertdialog', () => {
    it('is an alert dialog named by its title and described by its body', async () => {
      await openPage({ variant: 'alertdialog', children: <p>This cannot be undone.</p> });
      const dialog = screen.getByRole('alertdialog', { name: 'Test dialog' });
      const describedBy = dialog.getAttribute('aria-describedby');
      expect(describedBy && document.getElementById(describedBy)?.textContent).toBe(
        'This cannot be undone.'
      );
    });

    it('never closes on the backdrop, and closes on Escape while dismissible', async () => {
      const onClose = vi.fn();
      const { user } = await openPage({ variant: 'alertdialog', onClose });
      const backdrop = document.querySelector<HTMLElement>('.bg-scrim');
      if (!backdrop) throw new Error('no backdrop');
      await user.click(backdrop);
      expect(onClose).not.toHaveBeenCalled();
      // The click took focus off the dialog; its focus scope brings it back.
      const dialog = screen.getByRole('alertdialog');
      await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
      await user.keyboard('{Escape}');
      expect(onClose).toHaveBeenCalledOnce();
    });
  });
});
