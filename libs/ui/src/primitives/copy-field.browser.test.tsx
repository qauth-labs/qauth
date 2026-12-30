import { renderToString } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { CopyField } from './copy-field';

afterEach(() => {
  vi.useRealTimers();
});

const copyButton = (label: string) =>
  page.getByRole('button', { name: `Copy ${label}` });
const status = page.getByRole('status');
const value = page.getByTestId('copy-field-value');

const spyOnClipboard = () =>
  vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue();

describe('CopyField', () => {
  it('is a group named by its label, holding the value and a copy button', async () => {
    await render(<CopyField label="Client ID" value="client-123" />);
    const group = page.getByRole('group', { name: 'Client ID' });
    await expect.element(group).toBeVisible();
    expect(group.element().querySelector('code')?.textContent).toBe(
      'client-123'
    );
    await expect.element(copyButton('Client ID')).toBeVisible();
  });

  it('copies the value on Enter and announces it', async () => {
    const writeText = spyOnClipboard();
    await render(<CopyField label="Client ID" value="client-123" />);
    await userEvent.tab();
    await expect.element(copyButton('Client ID')).toHaveFocus();
    await userEvent.keyboard('{Enter}');
    await expect.element(status).toHaveTextContent('Client ID copied');
    expect(writeText).toHaveBeenCalledWith('client-123');
    // The name follows the visible text (WCAG 2.5.3, Label in Name).
    const copied = page.getByRole('button', {
      name: 'Copied Client ID',
      exact: true,
    });
    await expect.element(copied).toHaveTextContent('Copied');
  });

  it('goes back to "Copy" after two seconds', async () => {
    vi.useFakeTimers();
    spyOnClipboard();
    await render(<CopyField label="Client ID" value="client-123" />);
    await userEvent.click(copyButton('Client ID'));
    await expect.element(status).toHaveTextContent('Client ID copied');
    await vi.advanceTimersByTimeAsync(2000);
    await expect.poll(() => status.element().textContent).toBe('');
    await expect.element(copyButton('Client ID')).toHaveTextContent('Copy');
  });

  it('keeps the value selectable when the clipboard refuses', async () => {
    const writeText = vi
      .spyOn(navigator.clipboard, 'writeText')
      .mockRejectedValue(new Error('insecure context'));
    await render(<CopyField label="Client secret" value="s3cret" />);
    await userEvent.click(copyButton('Client secret'));
    await expect.poll(() => writeText.mock.calls.length).toBe(1);
    expect(status.element().textContent).toBe('');
    expect(page.getByText('s3cret').element().tagName).toBe('CODE');
  });

  it('keeps a multi-line value whole, in a block, and copies it whole', async () => {
    const writeText = spyOnClipboard();
    const code =
      "import { createClient } from '@qauth-labs/node';\n\n  const qauth = createClient({});";
    await render(<CopyField label="Sign in" value={code} multiline />);
    expect(value.element().textContent).toBe(code);
    expect(value.element().parentElement?.tagName).toBe('PRE');
    await userEvent.click(copyButton('Sign in'));
    await expect.poll(() => writeText.mock.calls).toEqual([[code]]);
  });

  it('takes the focus only when its value scrolls sideways, so a keyboard can scroll it', async () => {
    const narrow = (text: string) => (
      <div style={{ width: 200 }}>
        <CopyField label="Sign in" value={text} multiline />
      </div>
    );
    const short = await render(narrow('short'));
    expect(value.element().parentElement?.getAttribute('tabindex')).toBeNull();
    await short.unmount();

    await render(narrow('x'.repeat(200)));
    const block = value.element().parentElement as HTMLElement;
    expect(block.tagName).toBe('PRE');
    await expect.element(block).toHaveAttribute('tabindex', '0');
    await userEvent.tab();
    await expect.element(block).toHaveFocus();
  });

  it('renders the label and value on the server', () => {
    const html = renderToString(
      <CopyField label="Client ID" value="client-123" />
    );
    expect(html).toContain('Client ID');
    expect(html).toContain('client-123');
    const [, buttonId, labelId] =
      /aria-labelledby="([^\s"]+) ([^\s"]+)"/.exec(html) ?? [];
    expect(html).toContain(`id="${buttonId}"`);
    expect(html).toContain(`<span id="${labelId}"`);
  });
});
