import { walletStatusPath } from '@qauth-labs/shared-interaction-contract';
import { holdNavigations } from '@qauth-labs/ui/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import SOURCE from './wallet.js?raw';

/**
 * The wallet pages' script (`wallet.js`, #620), run on pages shaped as the
 * screens render them, after the sign-in script's personal read
 * (`window.qauthPersonal`), with `fetch` and the clock stubbed.
 */

const ID = 'aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU';
const ANSWER = `/interaction/v1-rc.0/${ID}/answer`;
const INVOCATION_URI =
  'openid4vp://?client_id=realm.test&request_uri=https%3A%2F%2Frealm.test%2Fr';

/** The wait's form, as `presentation-screen.tsx` draws it. */
const WAIT_FORM = `
  <form method="post" action="${ANSWER}" data-answer data-wallet="waiting" data-poll="3">
    <input type="hidden" name="csrf" value="csrf-1">
    <div data-wallet-check><button type="submit">Check whether your wallet has responded</button></div>
  </form>`;

const HERE_PAGE = `
  <a data-wallet-link hidden>Open my wallet</a>
  <div role="alert" data-wallet-no-link>This page cannot open your wallet</div>
  ${WAIT_FORM}`;

const DONE_PAGE = `
  <form method="post" action="${ANSWER}" data-answer data-wallet="done">
    <button type="submit">Continue</button>
  </form>`;

type Status = { status: string } | number | Error;

let answers: Status[];
let asked: string[];
let held: ReturnType<typeof holdNavigations>;
/** The forms the script sent, and the times it read the page again. */
const submitted = () => held.filter(({ formData }) => formData !== null).length;
const reloads = () =>
  held.filter(
    ({ type, url }) => type === 'reload' && url === `/ui/interaction/${ID}`
  ).length;
/** A real turn of the event loop, the clock being faked: a form sent is a navigation by then. */
let tick: () => Promise<unknown>;
const $ = (selector: string) => document.querySelector(selector) as HTMLElement;

/** Draw `html`, then run the script after a personal read that brought `personal`, `null` for none. */
async function run(html: string, personal: unknown = {}): Promise<void> {
  document.body.innerHTML = html;
  Object.assign(window, { qauthPersonal: Promise.resolve(personal) });
  new Function(SOURCE)();
  await vi.advanceTimersByTimeAsync(0);
  await tick();
}

/** Let `seconds` pass, and every read they start. */
const pass = async (seconds: number) => {
  await vi.advanceTimersByTimeAsync(seconds * 1000);
  await tick();
};

beforeEach(() => {
  const { setTimeout: realTimeout } = window;
  tick = () => new Promise((resolve) => realTimeout(resolve, 0));
  window.history.replaceState(null, '', `/ui/interaction/${ID}`);
  held = holdNavigations();
  vi.useFakeTimers();
  answers = [];
  asked = [];
  vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
    const request = new Request(new URL(input, 'http://realm.test'), init);
    asked.push(`${request.method} ${new URL(request.url).pathname}`);
    const answer = answers.shift() ?? { status: 'pending' };
    if (answer instanceof Error) throw answer;
    const status = typeof answer === 'number' ? answer : 200;
    const body = typeof answer === 'number' ? { code: 'refused' } : answer;
    // Read at once: a body streamed in real time would outlast the faked clock's steps.
    return Object.assign(Response.json(body, { status }), {
      json: async () => body,
    });
  });
});

afterEach(() => {
  vi.useRealTimers();
  Reflect.deleteProperty(window, 'qauthPersonal');
  sessionStorage.clear();
  document.body.innerHTML = '';
});

describe('the wait for a wallet (#620)', () => {
  it('asks only the Interaction API how the presentation stands, at the interval the read names', async () => {
    await run(WAIT_FORM);
    expect(asked).toEqual([]);
    await pass(3);
    await pass(3);
    expect(asked).toEqual([
      `GET ${walletStatusPath(ID)}`,
      `GET ${walletStatusPath(ID)}`,
    ]);
    expect(submitted()).toBe(0);
    expect(reloads()).toBe(0);
  });

  it('hides the button that checks by hand', async () => {
    await run(WAIT_FORM);
    expect($('[data-wallet-check]').hidden).toBe(true);
  });

  it('answers the step once the status is ready, and asks again only later', async () => {
    answers = [{ status: 'pending' }, { status: 'ready' }];
    await run(WAIT_FORM);
    await pass(3);
    expect(submitted()).toBe(0);
    await pass(3);
    await expect.poll(submitted).toBe(1);
    await pass(14);
    expect(asked).toHaveLength(2);
    await pass(1);
    expect(asked).toHaveLength(3);
  });

  it('reads the page again once the interaction moved on, and stops asking', async () => {
    answers = [{ status: 'moved' }];
    await run(WAIT_FORM);
    await pass(3);
    await expect.poll(reloads).toBe(1);
    expect(submitted()).toBe(0);
    await pass(60);
    expect(asked).toHaveLength(1);
  });

  it('keeps asking after a lost connection, a throttled read and an answer in progress', async () => {
    answers = [new TypeError('offline'), 429, 410, { status: 'pending' }, 410];
    await run(WAIT_FORM);
    await pass(15);
    expect(asked).toHaveLength(5);
    expect(reloads()).toBe(0);
  });

  it('reads the page again when the interaction ended', async () => {
    answers = [410, 410];
    await run(WAIT_FORM);
    await pass(6);
    await expect.poll(reloads).toBe(1);
  });
});

describe('the link that opens a wallet on this device (#620)', () => {
  it('takes its address from the personal read, and replaces the note', async () => {
    await run(HERE_PAGE, { invocation_uri: INVOCATION_URI });
    expect($('[data-wallet-link]').getAttribute('href')).toBe(INVOCATION_URI);
    expect($('[data-wallet-link]').hidden).toBe(false);
    expect($('[data-wallet-no-link]').hidden).toBe(true);
  });

  it('stays hidden when the read brought no address', async () => {
    await run(HERE_PAGE, {});
    expect($('[data-wallet-link]').hidden).toBe(true);
    expect($('[data-wallet-no-link]').hidden).toBe(false);
    // The request may have ended: the page still asks how it stands.
    await pass(3);
    expect(asked).toHaveLength(1);
  });

  it.each([
    'javascript:alert(1)',
    'java\nscript:alert(1)',
    'data:text/html,x',
    'vbscript:x',
  ])('never takes %j for an address', async (uri) => {
    await run(HERE_PAGE, { invocation_uri: uri });
    expect($('[data-wallet-link]').hasAttribute('href')).toBe(false);
    expect($('[data-wallet-link]').hidden).toBe(true);
  });
});

describe('a sign-in the wallet completed in another tab (#620)', () => {
  it('goes on by itself', async () => {
    await run(DONE_PAGE);
    await expect.poll(submitted).toBe(1);
    await pass(60);
    expect(asked).toEqual([]);
  });

  it('goes on once: drawn again after a refused answer, the page waits for a press', async () => {
    await run(DONE_PAGE);
    await run(DONE_PAGE);
    await expect.poll(submitted).toBe(1);
    // Another interaction in the same tab goes on by itself again.
    await run(DONE_PAGE.replace(ID, ID.toUpperCase()));
    await expect.poll(submitted).toBe(2);
  });

  it('leaves the press to the person where nothing can be stored', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new DOMException('denied', 'SecurityError');
    });
    await run(DONE_PAGE);
    expect(submitted()).toBe(0);
  });
});

describe('a browser that did not start the interaction (#620)', () => {
  it.each([
    ['the wait', HERE_PAGE],
    ['a completed sign-in', DONE_PAGE],
  ])('keeps the buttons of %s, and answers nothing', async (_page, html) => {
    await run(html, null);
    await pass(60);
    expect(asked).toEqual([]);
    expect(submitted()).toBe(0);
    expect(reloads()).toBe(0);
    expect(
      document.querySelector('[data-wallet-check]')?.hasAttribute('hidden') ??
        false
    ).toBe(false);
  });

  it('does nothing on a page with no wallet form', async () => {
    await run('<form method="post" action="/x"></form>');
    await pass(60);
    expect(asked).toEqual([]);
  });
});
