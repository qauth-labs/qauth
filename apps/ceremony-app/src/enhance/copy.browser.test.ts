import { afterEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import SOURCE from './copy.js?raw';

/**
 * The error pages' copy script (`copy.js`), run on a trace line shaped as
 * `ErrorPage` renders it with `copyable`, with the Clipboard API's answer stubbed.
 */

const TRACE_ID = '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b';

const HTML = `
  <div>
    <p>Trace ID: <code data-trace-id="">${TRACE_ID}</code></p>
    <button type="button" hidden data-copy-trace-id="" data-copied="Trace ID copied" id="copy"
      aria-labelledby="copy copy-label">Copy</button>
    <span id="copy-label" hidden>Trace ID</span>
    <span role="status" data-copy-status=""></span>
  </div>`;

const button = () => document.querySelector('button') as HTMLButtonElement;
const copy = () =>
  userEvent.click(page.getByRole('button', { name: 'Copy Trace ID' }));
const status = () =>
  document.querySelector('[data-copy-status]') as HTMLElement;
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

function run(): void {
  document.body.innerHTML = HTML;
  new Function(SOURCE)();
}

afterEach(() => {
  vi.useRealTimers();
  document.body.innerHTML = '';
});

describe('the copy script (#708)', () => {
  it('leaves the button hidden where there is no Clipboard API', () => {
    vi.stubGlobal('navigator', {});
    run();
    expect(button().hidden).toBe(true);
  });

  it('shows the button, copies the trace id of its line and says so for a while', async () => {
    const writeText = vi
      .spyOn(navigator.clipboard, 'writeText')
      .mockResolvedValue();
    run();
    expect(button().hidden).toBe(false);
    vi.useFakeTimers();
    await copy();
    await vi.waitFor(() =>
      expect(status().textContent).toBe('Trace ID copied')
    );
    expect(writeText).toHaveBeenCalledWith(TRACE_ID);
    vi.advanceTimersByTime(5000);
    expect(status().textContent).toBe('');
  });

  it('says nothing when the browser refuses the copy', async () => {
    const writeText = vi
      .spyOn(navigator.clipboard, 'writeText')
      .mockRejectedValue(new Error('NotAllowedError'));
    run();
    await copy();
    expect(writeText).toHaveBeenCalledWith(TRACE_ID);
    await settle();
    expect(status().textContent).toBe('');
  });
});
