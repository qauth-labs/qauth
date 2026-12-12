// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * The recovery codes page's script (`recovery-codes.js`, #650), run on a page
 * shaped as the screen renders it, with `fetch` stubbed.
 */

const SOURCE = readFileSync(join(import.meta.dirname, 'recovery-codes.js'), 'utf8');
const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const ANSWER = `/interaction/v1-rc.0/${ID}/answer`;
const PERSONAL = `/interaction/v1-rc.0/${ID}/personal`;
const DOWNLOAD = `/interaction/v1-rc.0/${ID}/recovery-codes`;
const RECOVERY_CODES = 'urn:qauth:ia:recovery_codes:v1-rc.0';
const CODES = Array.from({ length: 10 }, (_, index) => `k7q${index}-2mvw-x4ra-p6tn`);

const PAGE = `
  <div data-codes-unshown>
    <div data-print-area hidden><ol data-codes></ol></div>
    <button type="button" data-copy-codes data-copied="Codes copied" hidden>Copy the codes</button>
    <button type="button" data-print-codes hidden>Print the codes</button>
    <a href="${DOWNLOAD}" download="recovery-codes.txt" data-download-codes>Download the codes</a>
    <span role="status" data-codes-status></span>
  </div>
  <div data-codes-shown hidden>Your codes were already shown once.</div>
  <form method="post" action="${ANSWER}">
    <input type="hidden" name="type" value="${RECOVERY_CODES}">
    <input type="hidden" name="csrf" value="csrf-1">
    <input type="checkbox" name="acknowledged" value="true" required>
    <button type="submit">Continue</button>
  </form>
  <div data-codes-shown hidden><form method="post" action="/cancel"></form></div>`;

let calls: Request[];
let blobs: Blob[];
/** The window listeners a run's script added, taken off after each test. */
let listeners: [string, EventListenerOrEventListenerObject][] = [];
/** The window's own `addEventListener`, which the spy below calls. */
const addListener = window.addEventListener.bind(window);

/** Run the script on the page, the personal read answering `status` with `body`. */
function run(body: unknown, status = 200): void {
  document.body.innerHTML = PAGE;
  calls = [];
  blobs = [];
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    calls.push(new Request(new URL(input, 'http://realm.test'), init));
    return Response.json(body, { status });
  });
  URL.createObjectURL = vi.fn((blob: Blob) => {
    blobs.push(blob);
    return 'blob:http://realm.test/1';
  });
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(window, 'addEventListener').mockImplementation((type, listener, options) => {
    if (listener !== null) listeners.push([type, listener]);
    addListener(type, listener, options);
  });
  new Function(SOURCE)();
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
const $ = (selector: string) => document.querySelector(selector) as HTMLElement;
const listed = () =>
  [...document.querySelectorAll('ol[data-codes] li')].map((li) => li.textContent);
const shownParts = () =>
  [...document.querySelectorAll<HTMLElement>('[data-codes-shown]')].map((el) => el.hidden);
const set = () => ({ step: RECOVERY_CODES, data: { [RECOVERY_CODES]: { codes: CODES } } });

beforeEach(() => {
  window.history.replaceState(null, '', `/ui/interaction/${ID}`);
});

afterEach(() => {
  for (const [type, listener] of listeners) window.removeEventListener(type, listener);
  listeners = [];
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
});

describe('the recovery codes script (#650)', () => {
  it('reads the codes once and shows them as a list, with copy and print', async () => {
    vi.stubGlobal('navigator', { clipboard: { writeText: vi.fn(async () => undefined) } });
    run(set());
    await settle();
    expect(calls).toHaveLength(1);
    expect(new URL(calls[0]?.url ?? '').pathname).toBe(PERSONAL);
    expect(calls[0]?.headers.get('accept')).toBe('application/json');
    expect(listed()).toEqual(CODES);
    expect($('[data-print-area]').hidden).toBe(false);
    expect($('[data-copy-codes]').hidden).toBe(false);
    expect($('[data-print-codes]').hidden).toBe(false);
    expect(shownParts()).toEqual([true, true]);
  });

  it('copies the codes one per line, and says so', async () => {
    const writeText = vi.fn(async () => undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    run(set());
    await settle();
    $('[data-copy-codes]').click();
    await settle();
    expect(writeText).toHaveBeenCalledWith(CODES.map((code) => `${code}\n`).join(''));
    expect($('[data-codes-status]').textContent).toBe('Codes copied');
  });

  it('keeps "Copy the codes" hidden without the Clipboard API', async () => {
    vi.stubGlobal('navigator', {});
    run(set());
    await settle();
    expect($('[data-copy-codes]').hidden).toBe(true);
    expect(listed()).toEqual(CODES);
  });

  it('prints the page, whose print rule shows the codes alone', async () => {
    const print = vi.fn();
    vi.stubGlobal('print', print);
    run(set());
    await settle();
    $('[data-print-codes]').click();
    expect(print).toHaveBeenCalledTimes(1);
  });

  it('points the download at the codes it read, since the server keeps them no longer', async () => {
    run(set());
    await settle();
    expect($('[data-download-codes]').getAttribute('href')).toBe('blob:http://realm.test/1');
    expect(blobs).toHaveLength(1);
    expect(await blobs[0]?.text()).toBe(CODES.map((code) => `${code}\n`).join(''));
    expect(blobs[0]?.type).toBe('text/plain');
  });

  it('says the codes were shown when its read is refused as already shown', async () => {
    run({ code: 'already_shown', trace_id: 't' }, 410);
    await settle();
    expect(listed()).toEqual([]);
    expect($('[data-codes-unshown]').hidden).toBe(true);
    expect(shownParts()).toEqual([false, false]);
  });

  it('leaves the page as the server drew it, with the download, on any other failure', async () => {
    for (const [body, status] of [
      [{ code: 'interaction_expired' }, 410],
      [{ code: 'service_unavailable' }, 503],
      [{ step: RECOVERY_CODES, data: {} }, 200],
    ] as const) {
      run(body, status);
      await settle();
      expect(listed()).toEqual([]);
      expect($('[data-codes-unshown]').hidden).toBe(false);
      expect($('[data-download-codes]').getAttribute('href')).toBe(DOWNLOAD);
      expect(shownParts()).toEqual([true, true]);
    }
  });

  it('keeps the download on a page left after a failed read, whose codes the server holds', async () => {
    run({ code: 'service_unavailable' }, 503);
    await settle();
    window.dispatchEvent(new Event('pagehide'));
    expect($('[data-codes-unshown]').hidden).toBe(false);
    expect($('[data-download-codes]').getAttribute('href')).toBe(DOWNLOAD);
    expect(shownParts()).toEqual([true, true]);
    expect(URL.revokeObjectURL).not.toHaveBeenCalled();
  });

  it('drops the codes when the page is left, so a page kept for "back" holds none', async () => {
    run(set());
    await settle();
    window.dispatchEvent(new Event('pagehide'));
    expect(listed()).toEqual([]);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:http://realm.test/1');
    expect(shownParts()).toEqual([false, false]);
  });
});
