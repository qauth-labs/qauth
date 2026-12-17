// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

/**
 * The error pages' copy script (`copy.js`), run on a trace line shaped as
 * `ErrorPage` renders it with `copyable`, with the Clipboard API stubbed.
 */

const SOURCE = readFileSync(join(import.meta.dirname, 'copy.js'), 'utf8');
const TRACE_ID = '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b';

const PAGE = `
  <div>
    <p>Trace ID: <code data-trace-id="">${TRACE_ID}</code></p>
    <button type="button" hidden data-copy-trace-id="" data-copied="Trace ID copied" id="copy"
      aria-labelledby="copy copy-label">Copy</button>
    <span id="copy-label" hidden>Trace ID</span>
    <span role="status" data-copy-status=""></span>
  </div>`;

const button = () => document.querySelector('button') as HTMLButtonElement;
const status = () => document.querySelector('[data-copy-status]') as HTMLElement;
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

function run(clipboard: unknown): void {
  document.body.innerHTML = PAGE;
  vi.stubGlobal('navigator', { clipboard });
  new Function(SOURCE)();
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  document.body.innerHTML = '';
});

describe('the copy script (#708)', () => {
  it('leaves the button hidden where there is no Clipboard API', () => {
    run(undefined);
    expect(button().hidden).toBe(true);
  });

  it('shows the button, copies the trace id of its line and says so for a while', async () => {
    const writeText = vi.fn(async () => undefined);
    run({ writeText });
    expect(button().hidden).toBe(false);
    vi.useFakeTimers();
    button().click();
    await vi.waitFor(() => expect(status().textContent).toBe('Trace ID copied'));
    expect(writeText).toHaveBeenCalledWith(TRACE_ID);
    vi.advanceTimersByTime(5000);
    expect(status().textContent).toBe('');
  });

  it('says nothing when the browser refuses the copy', async () => {
    run({ writeText: vi.fn(async () => Promise.reject(new Error('NotAllowedError'))) });
    button().click();
    await settle();
    expect(status().textContent).toBe('');
  });
});
