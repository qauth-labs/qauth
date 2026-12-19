// @vitest-environment jsdom
import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { CopyField } from './copy-field';

afterEach(() => {
  vi.useRealTimers();
});

describe('CopyField', () => {
  it('is a group named by its label, holding the value and a copy button', () => {
    render(<CopyField label="Client ID" value="client-123" />);
    const group = screen.getByRole('group', { name: 'Client ID' });
    expect(group.querySelector('code')?.textContent).toBe('client-123');
    expect(screen.getByRole('button', { name: 'Copy Client ID' })).toBeTruthy();
  });

  it('copies the value on Enter and announces it', async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText');
    render(<CopyField label="Client ID" value="client-123" />);
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Copy Client ID' }));
    await user.keyboard('{Enter}');
    expect(writeText).toHaveBeenCalledWith('client-123');
    expect(screen.getByRole('status').textContent).toBe('Client ID copied');
    expect(screen.getByRole('button', { name: 'Copy Client ID' }).textContent).toBe('Copied');
  });

  it('goes back to "Copy" after two seconds', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime.bind(vi) });
    render(<CopyField label="Client ID" value="client-123" />);
    await user.click(screen.getByRole('button', { name: 'Copy Client ID' }));
    expect(screen.getByRole('status').textContent).toBe('Client ID copied');
    act(() => {
      vi.advanceTimersByTime(2000);
    });
    expect(screen.getByRole('status').textContent).toBe('');
    expect(screen.getByRole('button', { name: 'Copy Client ID' }).textContent).toBe('Copy');
  });

  it('keeps the value selectable when the clipboard refuses', async () => {
    const user = userEvent.setup();
    vi.spyOn(navigator.clipboard, 'writeText').mockRejectedValue(new Error('insecure context'));
    render(<CopyField label="Client secret" value="s3cret" />);
    await user.click(screen.getByRole('button', { name: 'Copy Client secret' }));
    expect(screen.getByRole('status').textContent).toBe('');
    expect(screen.getByText('s3cret').tagName).toBe('CODE');
  });

  it('keeps a multi-line value whole, in a block, and copies it whole', async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, 'writeText');
    const code =
      "import { createClient } from '@qauth-labs/node';\n\n  const qauth = createClient({});";
    render(<CopyField label="Sign in" value={code} multiline />);
    const value = screen.getByTestId('copy-field-value');
    expect(value.textContent).toBe(code);
    expect(value.parentElement?.tagName).toBe('PRE');
    await user.click(screen.getByRole('button', { name: 'Copy Sign in' }));
    expect(writeText).toHaveBeenCalledWith(code);
  });

  it('takes the focus only when its value scrolls sideways, so a keyboard can scroll it', () => {
    // jsdom lays nothing out: every box is 0 wide, so a value fits until it is said not to.
    const { unmount } = render(<CopyField label="Sign in" value="short" multiline />);
    expect(
      screen.getByTestId('copy-field-value').parentElement?.getAttribute('tabindex')
    ).toBeNull();
    unmount();

    const scrollWidth = vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(900);
    try {
      render(<CopyField label="Sign in" value={'x'.repeat(200)} multiline />);
      const block = screen.getByTestId('copy-field-value').parentElement as HTMLElement;
      expect(block.tagName).toBe('PRE');
      expect(block.getAttribute('tabindex')).toBe('0');
    } finally {
      scrollWidth.mockRestore();
    }
  });

  it('renders the label and value on the server', () => {
    const html = renderToString(<CopyField label="Client ID" value="client-123" />);
    expect(html).toContain('Client ID');
    expect(html).toContain('client-123');
    expect(html).toContain('aria-label="Copy Client ID"');
  });
});
